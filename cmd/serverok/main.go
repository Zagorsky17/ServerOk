// Программа serverok — бенчмарк и сетевая диагностика сервера: шапка с
// характеристиками железа и ОС, тесты процессора, памяти и диска, замер
// скорости канала, геолокация адреса вместе с регистрационной записью RDAP,
// репутация в чёрных списках, проверка доступности сервисов и диагностика
// маршрутизации.
//
// Этот файл отвечает за запуск: разбор флагов, выбор тестов (через меню или
// флагом), обработка сигналов и сохранение отчёта. Сами тесты объявлены в
// tests.go, их выполнение — в пакете runner.
//
// Порядок работы:
//  1. разбираем флаги, настраиваем цвет и подавляем лишние логи;
//  2. строим реестр тестов;
//  3. если тесты заданы флагом (-test, -all) — один прогон
//     и выход;
//  4. иначе крутим меню: прогон, снова меню, и так пока пользователь не
//     выберет 0 или не нажмёт Ctrl+C;
//  5. сохраняем JSON/Markdown, если их запросили флагами.
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/Zagorsky17/ServerOk/internal/ipinfo"
	"io"
	"log"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Zagorsky17/ServerOk/internal/netcheck"
	"github.com/Zagorsky17/ServerOk/internal/report"
	"github.com/Zagorsky17/ServerOk/internal/runner"
	"github.com/Zagorsky17/ServerOk/internal/ui"
	"github.com/Zagorsky17/ServerOk/internal/whois"
)

// version подставляется при сборке через -ldflags "-X main.version=..."
// (см. Makefile). В обычной сборке остаётся "dev".
var version = "dev"

// runConfig — всё, что нужно одному прогону, кроме списка тестов. Собирается
// один раз из флагов и переиспользуется на каждой итерации меню.
type runConfig struct {
	share, menu bool
	opts        runner.Options
	timeout     time.Duration
	jsonPath    string
	mdPath      string
	quiet       bool
}

func main() {
	var (
		profile   = flag.String("profile", "", "quick, standard or full test profile")
		all       = flag.Bool("all", false, "run every test without showing the menu")
		testList  = flag.String("test", "", "comma-separated tests to run (see -list)")
		nodes     = flag.String("nodes", "default", "speedtest node sets: nearest, fast, default, full, us, eu, asia (combinable: -nodes eu,asia) or server IDs")
		speedWith = flag.String("speed-method", "ookla", "how to measure speed: ookla (speedtest.net servers) or cloudflare (nearest edge)")
		traffic   = flag.String("traffic-limit", "", "maximum speed test payload per run (e.g. 512M)")
		diskSize  = flag.String("disk-size", "1G", "disk test size, e.g. 512M or 2G")
		diskPath  = flag.String("disk-path", "", "directory for the disk test (default: working directory)")
		domain    = flag.String("domain", "", "domain for the whois test, e.g. example.com (asked in the menu otherwise)")
		cpuTime   = flag.Float64("cpu-time", 2.5, "seconds spent per CPU workload and mode")
		jsonOut   = flag.String("json", "", "write the report as JSON to this file")
		mdOut     = flag.String("md", "", "write the report as Markdown to this file")
		ascii     = flag.Bool("ascii", false, "use ASCII symbols in the terminal")
		share     = flag.Bool("share", false, "print only anonymous numeric results for an explicit run")
		noColor   = flag.Bool("no-color", false, "disable ANSI colors")
		noIPv6    = flag.Bool("no-ipv6", false, "skip IPv6 probes and AAAA checks")
		quiet     = flag.Bool("quiet", false, "suppress terminal output (use with -json/-md)")
		timeout   = flag.Duration("timeout", 30*time.Minute, "overall time budget per run")
		testTmo   = flag.Duration("test-timeout", 20*time.Minute, "per-test time limit")
		traceHops = flag.Int("trace-hops", 15, "maximum traceroute hops")
		listTests = flag.Bool("list", false, "list available tests and exit")
		showVer   = flag.Bool("version", false, "print the version and exit")
	)
	flag.Usage = printUsage
	flag.Parse()
	// Дальше порядок важен: -version и -list завершают работу до того, как
	// программа успеет что-либо измерить или запросить.

	if *showVer {
		fmt.Println("serverok " + version)
		return
	}

	// net/http и некоторые зависимости пишут о сетевых неурядицах в
	// стандартный логгер. Эти строки ломали бы рамку отчёта, поэтому логгер
	// глушится: свои сообщения программа печатает сама, через пакет ui.
	log.SetOutput(io.Discard)

	ui.AutoDetectColor()
	ui.SetASCII(*ascii || os.Getenv("TERM") == "dumb")
	if *share && (*jsonOut != "" || *mdOut != "" || *quiet) {
		fail(fmt.Errorf("-share cannot be combined with -json, -md or -quiet"))
	}
	if *noColor {
		ui.SetColor(false)
	}

	registry := buildRegistry()
	if *listTests {
		for i, t := range registry.All() {
			fmt.Printf("%d) %-12s %s\n", i+1, t.ID, t.Title)
		}
		return
	}

	if flag.NArg() != 0 || *traceHops < 1 || *traceHops > 255 || *timeout < 0 || *testTmo < 0 || math.IsNaN(*cpuTime) || *cpuTime < 0.01 || *cpuTime > 3600 {
		fail(fmt.Errorf("expected flags only, 1..255 hops, nonnegative timeouts and 0.01..3600 CPU seconds"))
	}
	if err := checkOutputs(*jsonOut, *mdOut); err != nil {
		fail(err)
	}
	size, err := parseSize(*diskSize)
	if err != nil {
		fail(err)
	}
	// Настройки speedtest проверяются здесь, а не в тесте: узнать об опечатке
	// в -nodes через двадцать минут прогона — обиднее всего.
	method := netcheck.NormalizeMethod(*speedWith)
	if method == "" {
		fail(fmt.Errorf("unknown speed method %q (want one of %s)", *speedWith, strings.Join(netcheck.Methods(), ", ")))
	}
	if err := netcheck.ValidateSet(*nodes); err != nil {
		fail(err)
	}
	// Домен проверяется здесь по той же причине, что и настройки speedtest:
	// об опечатке лучше узнать сразу, а не после всех остальных тестов.
	lookupDomain := ""
	if *domain != "" {
		name, _, err := whois.Normalize(*domain)
		if err != nil {
			fail(err)
		}
		lookupDomain = name
	}

	var limit uint64
	if *traffic != "" {
		limit, err = parseSize(*traffic)
		if err != nil || limit < 3<<20 {
			fail(fmt.Errorf("traffic limit must be at least 3M"))
		}
	}
	cfg := runConfig{
		opts: runner.Options{
			TrafficLimit: int64(limit),
			DiskSize:     size,
			DiskPath:     *diskPath,
			SpeedMethod:  method,
			Nodes:        *nodes,
			Timeout:      *testTmo,
			Quiet:        *quiet || *share,
			SkipIPv6:     *noIPv6,
			CPUSecs:      *cpuTime,
			TraceHops:    *traceHops,
			Domain:       lookupDomain,
		},
		timeout:  *timeout,
		jsonPath: *jsonOut,
		mdPath:   *mdOut,
		quiet:    *quiet, share: *share,
	}

	// flag.Visit обходит только те флаги, что пользователь действительно
	// написал в командной строке, — значения по умолчанию сюда не попадают.
	explicit := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	testSet := explicit["test"]
	speedFlagsSet := explicit["nodes"] || explicit["speed-method"]
	if explicit["profile"] {
		ids, err := applyProfile(&cfg.opts, strings.ToLower(strings.TrimSpace(*profile)), explicit)
		if err != nil {
			fail(err)
		}
		if !testSet && !*all {
			*testList = strings.Join(ids, ",")
		}
	}
	if testSet && len(splitList(*testList)) == 0 {
		fail(fmt.Errorf("empty -test selection"))
	}
	var in *os.File
	if !testSet && !*all && !explicit["profile"] {
		if *quiet || *share {
			fail(fmt.Errorf("-quiet and -share require -profile, -all or -test"))
		}
		var interactive bool
		in, interactive = ui.Input()
		if !interactive {
			fail(fmt.Errorf("no terminal: select -profile, -test or -all, or use ssh -t for the menu"))
		}
	}
	if testSet || *all || explicit["profile"] {
		sel := selectByFlags(registry, *testList)
		// «Прогнать всё» без -domain: спрашивать домен негде (терминала может
		// не быть вовсе), а тест без домена только добавил бы в отчёт строку
		// неудачи. Явный «-test whois» — другое дело: там пользователь сам
		// назвал тест и должен увидеть, чего не хватает.
		if !testSet && lookupDomain == "" {
			sel = without(sel, "whois")
		}
		if len(sel) == 0 || (includes(sel, "whois") && lookupDomain == "") {
			fail(fmt.Errorf("select tests and supply -domain for whois"))
		}
		if includes(sel, "speedtest") {
			if err := netcheck.ValidateTraffic(cfg.opts.SpeedMethod, cfg.opts.Nodes, cfg.opts.TrafficLimit); err != nil {
				fail(err)
			}
		}
		os.Exit(runTests(sel, cfg))
	}

	items := make([]ui.MenuItem, 0, len(registry.All()))
	for _, t := range registry.All() {
		items = append(items, ui.MenuItem{ID: t.ID, Title: t.Title})
	}
	if !*quiet {
		report.Banner(version)
	}
	// Программа живёт, пока её не остановит сам пользователь: после каждого
	// прогона возвращаемся в меню, а выходим только по пункту 0 (или Ctrl+C).
	for {
		ids, ok := ui.Menu(items, in)
		if !ok {
			return
		}
		run := cfg
		run.menu = true
		if len(ids) == 1 && (ids[0] == "quick" || ids[0] == "standard" || ids[0] == "full") {
			ids, err = applyProfile(&run.opts, ids[0], explicit)
			if err != nil {
				ui.Warn(err.Error())
				continue
			}
		}
		sel, err := registry.Select(ids)
		if err != nil {
			// Опечатка в выборе не повод завершать работу — спрашиваем снова.
			ui.Warn(err.Error())
			continue
		}

		// Способ замера и регион спрашиваются, только если пользователь не
		// задал их флагами: явный флаг всегда сильнее подменю. Вопрос задаётся
		// на каждой итерации меню — один и тот же сервер часто хочется
		// померить сначала до Европы, потом до Азии.
		if includes(sel, "speedtest") && !speedFlagsSet && run.opts.Profile == "" {
			run.opts.SpeedMethod, run.opts.Nodes = askSpeedProfile(in)
		}
		if includes(sel, "speedtest") {
			if err := netcheck.ValidateTraffic(run.opts.SpeedMethod, run.opts.Nodes, run.opts.TrafficLimit); err != nil {
				ui.Warn(err.Error())
				continue
			}
		}
		// Домен спрашивается тут же, до прогона: тест whois — единственный,
		// которому нужны данные от пользователя. Отказ (пустой ввод) убирает
		// тест из набора, а не проваливает его.
		if includes(sel, "whois") && run.opts.Domain == "" {
			if run.opts.Domain = askDomain(in); run.opts.Domain == "" {
				sel = without(sel, "whois")
			}
		}
		if len(sel) == 0 {
			continue
		}
		if code := runTests(sel, run); code == 130 {
			os.Exit(code)
		}
	}
}

// speedProfiles — варианты подменю «чем и куда мерить скорость». Порядок
// сверху вниз: сначала то, что выбирают чаще всего.
//
// Регион здесь нужен ровно затем, чтобы не гонять девять точек по всему миру,
// когда интересно только одно направление; Cloudflare стоит последним, потому
// что это другой способ измерения, а не другой регион (см. netcheck/speedcf.go).
var speedProfiles = []struct {
	choice ui.Choice
	method string
	nodes  string
}{
	{ui.Choice{Label: "Ookla · worldwide", Note: "9 nodes, as in bench.sh"}, netcheck.MethodOokla, "default"},
	{ui.Choice{Label: "Ookla · quick", Note: "3 nodes, ~1 min"}, netcheck.MethodOokla, "fast"},
	{ui.Choice{Label: "Ookla · Europe", Note: "London … Stockholm"}, netcheck.MethodOokla, "eu"},
	{ui.Choice{Label: "Ookla · North America", Note: "Los Angeles … New York"}, netcheck.MethodOokla, "us"},
	{ui.Choice{Label: "Ookla · Asia", Note: "Hong Kong … Mumbai"}, netcheck.MethodOokla, "asia"},
	{ui.Choice{Label: "Ookla · full", Note: "16 nodes, slow"}, netcheck.MethodOokla, "full"},
	{ui.Choice{Label: "Cloudflare · nearest edge", Note: "one node, ~20 s"}, netcheck.MethodCloudflare, ""},
}

// askSpeedProfile спрашивает способ замера перед прогоном speedtest.
// При закрытом вводе возвращает вариант по умолчанию: подменю уточняет
// настройку, а не решает, запускать ли тест.
func askSpeedProfile(in io.Reader) (method, nodes string) {
	items := make([]ui.Choice, 0, len(speedProfiles))
	for _, p := range speedProfiles {
		items = append(items, p.choice)
	}
	idx, _ := ui.Choose("Speedtest: how and where to measure", items, 0, in)
	return speedProfiles[idx].method, speedProfiles[idx].nodes
}

// askDomain спрашивает домен перед тестом whois и проверяет введённое сразу:
// человек чаще всего вставляет ссылку целиком, и Normalize приводит её к
// имени домена. Пустой ответ означает «пропустить тест».
func askDomain(in io.Reader) string {
	return ui.Ask("Domain WHOIS lookup", "Domain (e.g. example.com), empty to skip",
		func(s string) (string, error) {
			name, _, err := whois.Normalize(s)
			return name, err
		}, in)
}

// without возвращает набор без теста с указанным ID.
func without(sel []runner.Test, id string) []runner.Test {
	out := sel[:0:0]
	for _, t := range sel {
		if t.ID != id {
			out = append(out, t)
		}
	}
	return out
}

// includes сообщает, попал ли тест с таким ID в выбранный набор.
func includes(sel []runner.Test, id string) bool {
	for _, t := range sel {
		if t.ID == id {
			return true
		}
	}
	return false
}

// selectByFlags выбирает тесты, когда меню не показывается: явный -test имеет
// приоритет, иначе (-all) выполняются все тесты.
func selectByFlags(reg *runner.Registry, testList string) []runner.Test {
	if testList == "" {
		return reg.All()
	}
	sel, err := reg.Select(splitList(testList))
	if err != nil {
		fail(err)
	}
	return sel
}

// runTests выполняет один прогон: печатает шапку, заполняет отчёт, показывает
// итог и сохраняет файлы, если их запросили флагами.
//
// Возвращает код завершения для неинтерактивного запуска.
//
// Обработчик сигналов ставится только на время прогона: пока программа ждёт
// ввод в меню, Ctrl+C должен завершать процесс штатным образом.
func runTests(sel []runner.Test, c runConfig) int {
	ipinfo.ResetCache()
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// После первого сигнала возвращаем обработчик по умолчанию: второй Ctrl+C
	// должен убивать процесс сразу, даже если тест завис в системном вызове
	// (например, в системном traceroute с собственным таймаутом).
	go func() {
		<-sigCtx.Done()
		stop()
	}()
	ctx := sigCtx
	if c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(sigCtx, c.timeout)
		defer cancel()
	}

	// С этого момента начинается собственно прогон.
	rep := &report.Report{Profile: c.opts.Profile, Version: version, Generated: time.Now()}
	start := time.Now()
	if !c.quiet && !c.menu {
		report.Banner(version)
	}
	if c.opts.Profile != "" && !c.quiet {
		ui.KV("Profile", c.opts.Profile)
	}
	runner.Run(ctx, sel, rep, c.opts)
	rep.Duration = time.Since(start).Round(time.Second).String()

	if !c.quiet {
		report.PrintSummary(rep, c.share)
		if !c.share {
			report.PrintFailures(rep)
		}
		ui.Blank()
		ui.Divider()
		ui.KV("Finished in", rep.Duration)
		if ctx.Err() != nil {
			ui.Warn("run interrupted — the report above is partial")
		}
	}
	saved := saveOutputs(rep, c.jsonPath, c.mdPath, c.quiet)
	switch {
	case sigCtx.Err() != nil:
		return 130
	case ctx.Err() != nil || rep.TimedOut:
		return 124
	case !saved || len(rep.Failures) > 0:
		return 1
	}
	return 0
}

// saveOutputs сохраняет отчёт в форматы, запрошенные флагами -json и -md.
// Без этих флагов ничего не пишется: отчёт рассчитан на чтение в терминале.
//
// В режиме -quiet в stdout не уходит ничего: этот режим существует ради
// машинного использования (cron, мониторинг), и любая лишняя строка ломала бы
// разбор. Ошибки записи при этом всё равно сообщаются — в stderr.
func saveOutputs(rep *report.Report, jsonPath, mdPath string, quiet bool) bool {
	ok := true
	// Общая обёртка для обоих форматов: пишем файл и сообщаем о результате.
	write := func(kind, path string, save func(*report.Report, string) error) {
		if path == "" {
			return
		}
		if err := save(rep, path); err != nil {
			// Об ошибке сообщаем всегда, даже в quiet, — но в stderr.
			ok = false
			fmt.Fprintf(os.Stderr, "serverok: cannot write %s: %s\n", kind, ui.Clean(err.Error()))
			return
		}
		if !quiet {
			ui.KV(kind+" report", path)
		}
	}
	write("JSON", jsonPath, report.WriteJSON)
	write("Markdown", mdPath, report.WriteMarkdown)
	return ok
}

// splitList разбирает список, разделённый запятыми или пробелами.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseSize понимает и голое число байт, и суффиксы K/M/G (в том числе KB,
// MB, GB). Суффикс отрезается именно как суффикс, а не как набор символов.
func parseSize(s string) (uint64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult := uint64(1)
	for _, u := range []struct {
		suffix string
		factor uint64
	}{{"KB", 1 << 10}, {"K", 1 << 10}, {"MB", 1 << 20}, {"M", 1 << 20}, {"GB", 1 << 30}, {"G", 1 << 30}} {
		if trimmed, ok := strings.CutSuffix(s, u.suffix); ok {
			mult, s = u.factor, trimmed
			break
		}
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	n := v * float64(mult)
	if math.IsNaN(n) || n < 1 || n > 1<<50 {
		return 0, fmt.Errorf("size must be between 1 byte and 1 PiB")
	}
	return uint64(n), nil
}

// printUsage печатает справку: примеры запуска и список флагов.
func printUsage() {
	fmt.Fprintf(os.Stderr, `serverok %s — VPS benchmark and network diagnostics

Usage:
  serverok [flags]

  With no flags and a terminal attached it shows the test menu and keeps
  returning to it after every run; it exits when you pick 0 or press Ctrl+C.
  Without a terminal, choose -profile, -test or -all explicitly.

  Picking the speedtest from the menu asks how and where to measure —
  worldwide, one region (Europe / North America / Asia), or Cloudflare's
  nearest edge. Passing -nodes or -speed-method skips that question.

  Picking the WHOIS lookup asks which domain to look up; -domain answers it
  in advance. Without a domain the lookup is left out of a "run everything"
  pass — it has nothing to query.

Examples:
  serverok                        # interactive menu
  serverok -profile quick         # short run with one nearby node
  serverok -all                   # run everything
  serverok -test cpu,disk,ip      # pick tests
  serverok -all -nodes fast       # quick speedtest set
  serverok -test speedtest -nodes eu          # Europe only (also: us, asia)
  serverok -test speedtest -nodes us,asia     # two regions in one run
  serverok -test speedtest -speed-method cloudflare
  serverok -test whois -domain example.com      # domain registration + DNS
  serverok -all -quiet -json r.json

Flags:
`, version)
	flag.PrintDefaults()
}

// fail печатает ошибку разбора аргументов и завершает программу с кодом 2 —
// как принято для неверного использования утилиты.
func fail(err error) {
	fmt.Fprintln(os.Stderr, "serverok: "+ui.Clean(err.Error()))
	os.Exit(2)
}

func checkOutputs(a, b string) error {
	if a == "" || b == "" {
		return nil
	}
	resolve := func(p string) (string, error) {
		dir, err := filepath.EvalSymlinks(filepath.Dir(p))
		if err != nil {
			return "", err
		}
		return filepath.Abs(filepath.Join(dir, filepath.Base(p)))
	}
	x, err := resolve(a)
	if err != nil {
		return err
	}
	y, err := resolve(b)
	if err != nil {
		return err
	}
	sa, ea := os.Stat(a)
	sb, eb := os.Stat(b)
	if x == y || (ea == nil && eb == nil && os.SameFile(sa, sb)) {
		return fmt.Errorf("-json and -md need different files")
	}
	return nil
}

func applyProfile(o *runner.Options, name string, explicit map[string]bool) ([]string, error) {
	ids := []string{"system", "cpu", "memory", "disk", "speedtest", "ip", "network"}
	nodes, seconds, size, limit := "fast", 2.5, uint64(1<<30), int64(1<<30)
	switch name {
	case "quick":
		nodes, seconds, size, limit = "nearest", 0.5, 128<<20, 128<<20
	case "standard", "full":
		ids = append(ids, "blacklist", "unblock", "blocking")
		if name == "full" {
			nodes, limit = "full", 0
		}
	default:
		return nil, fmt.Errorf("unknown profile, choose quick, standard or full")
	}
	if o.Domain != "" {
		ids = append(ids, "whois")
	}
	o.Profile = name
	o.TraceRequested = explicit["trace-hops"]
	if !explicit["nodes"] {
		o.Nodes = nodes
	}
	if !explicit["cpu-time"] {
		o.CPUSecs = seconds
	}
	if !explicit["disk-size"] {
		o.DiskSize = size
	}
	if !explicit["traffic-limit"] {
		o.TrafficLimit = limit
	}
	return ids, nil
}
