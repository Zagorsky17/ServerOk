package main

// main_test.go — тесты разбора аргументов и реестра тестов.

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Zagorsky17/ServerOk/internal/netcheck"
	"github.com/Zagorsky17/ServerOk/internal/report"
	"github.com/Zagorsky17/ServerOk/internal/runner"
	"github.com/Zagorsky17/ServerOk/internal/ui"
)

func TestSpeedSummaryLocations(t *testing.T) {
	tests := []runner.Test{{ID: "speedtest", Title: "Speedtest", Run: func(c *runner.Context) error {
		c.Rep.Speedtest = &report.Speedtest{Nodes: []report.SpeedNode{
			{Name: "London, United Kingdom", Requested: "London, UK", DownMbps: 838.63, UploadMbps: 578.79},
			{Name: "Amsterdam, Netherlands", Failed: true},
			{Name: "Paris, France", DownMbps: 875.47, UploadMbps: 824.10},
		}}
		return nil
	}}}
	out := ui.Out
	defer func() { ui.Out = out }()
	for _, share := range []bool{false, true} {
		var b strings.Builder
		ui.Out = &b
		if code := runTests(tests, runConfig{share: share, opts: runner.Options{Quiet: share}}); code != 0 {
			t.Fatal(code)
		}
		got := ui.Strip(b.String())
		for _, name := range []string{"London, United Kingdom", "Amsterdam, Netherlands", "Paris, France"} {
			if strings.Contains(got, name) == share {
				t.Errorf("share=%t, unexpected location output for %q:\n%s", share, name, got)
			}
		}
		_, summary, _ := strings.Cut(got, "skipped\n")
		summary, _, _ = strings.Cut(summary, "Speed test payload")
		blocks := strings.Split(summary, "\n\n")
		if len(blocks) != 3 || !strings.Contains(blocks[0], "838.63 Mbps\n") || !strings.HasSuffix(blocks[0], "578.79 Mbps") ||
			!strings.HasSuffix(blocks[1], "failed") || !strings.Contains(blocks[2], "875.47 Mbps\n") || !strings.HasSuffix(blocks[2], "824.10 Mbps\n") {
			t.Fatalf("want one block per server (share=%t):\n%s", share, got)
		}
	}
}

// Проверяем разбор размера с суффиксами. Кейс "1.5G" важен: дробные размеры
// используются, чтобы уместить тест на почти полном диске.
func TestParseSize(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
	}{
		{"1G", 1 << 30},
		{"512M", 512 << 20},
		{"2048K", 2048 << 10},
		{"1024", 1024},
		{"1.5G", 1610612736},
	}
	for _, c := range cases {
		got, err := parseSize(c.in)
		if err != nil {
			t.Fatalf("parseSize(%q): %v", c.in, err)
		}
		if got != c.want {
			t.Errorf("parseSize(%q) = %d, want %d", c.in, got, c.want)
		}
	}
	if _, err := parseSize("huge"); err == nil {
		t.Error("expected an error for an unparsable size")
	}
}

// Реестр обязан возвращать тесты в порядке отчёта, а не в порядке, в котором
// их перечислил пользователь, и распознавать как ID, так и номера пунктов меню.
func TestRegistrySelect(t *testing.T) {
	reg := buildRegistry()
	sel, err := reg.Select([]string{"disk", "cpu"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) != 2 || sel[0].ID != "cpu" || sel[1].ID != "disk" {
		t.Errorf("Select must return tests in report order, got %+v", sel)
	}
	if _, err := reg.Select([]string{"nope"}); err == nil {
		t.Error("expected an error for an unknown test id")
	}
	// Номера пунктов меню тоже должны разрешаться.
	if sel, err := reg.Select([]string{"1"}); err != nil || sel[0].ID != "system" {
		t.Errorf("index selection failed: %+v %v", sel, err)
	}
}

// Подменю speedtest должно давать флагам ровно те же значения, что и
// командная строка: каждый вариант обязан быть разрешимым набором точек.
func TestSpeedProfiles(t *testing.T) {
	for _, p := range speedProfiles {
		if netcheck.NormalizeMethod(p.method) == "" {
			t.Errorf("%q: unknown method %q", p.choice.Label, p.method)
		}
		if p.method == netcheck.MethodOokla {
			if err := netcheck.ValidateSet(p.nodes); err != nil {
				t.Errorf("%q: %v", p.choice.Label, err)
			}
		}
	}
}

// Ответ пользователя должен попадать в настройки прогона, а закрытый ввод —
// давать первый (он же рекомендованный) вариант.
func TestAskSpeedProfile(t *testing.T) {
	method, nodes := askSpeedProfile(strings.NewReader("3\n"))
	if method != netcheck.MethodOokla || nodes != "eu" {
		t.Errorf("third option = (%q, %q), want ookla/eu", method, nodes)
	}
	method, nodes = askSpeedProfile(strings.NewReader(""))
	if method != speedProfiles[0].method || nodes != speedProfiles[0].nodes {
		t.Errorf("closed input = (%q, %q), want the default profile", method, nodes)
	}
}

// includes отвечает на вопрос «просили ли speedtest» — от него зависит, будет
// ли задан вопрос о способе замера.
func TestIncludes(t *testing.T) {
	sel, err := buildRegistry().Select([]string{"cpu", "speedtest"})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if !includes(sel, "speedtest") || includes(sel, "disk") {
		t.Errorf("includes misreports the selection: %v", sel)
	}
}

// Тест whois стоит последним пунктом меню и снимается с прогона «всё
// подряд», если домен не задан: спрашивать его в неинтерактивном режиме
// негде, а без домена тест только добавил бы в отчёт строку неудачи.
func TestWhoisEntry(t *testing.T) {
	reg := buildRegistry()
	all := reg.All()
	if last := all[len(all)-1]; last.ID != "whois" {
		t.Errorf("whois must be the last menu item, got %q", last.ID)
	}
	// Номер пункта берётся из длины реестра: новые тесты встают перед whois,
	// и зашитая цифра ломалась бы с каждым из них.
	n := fmt.Sprint(len(all))
	if sel, err := reg.Select([]string{n}); err != nil || sel[0].ID != "whois" {
		t.Errorf("menu item %s = %+v %v", n, sel, err)
	}
	left := without(all, "whois")
	if len(left) != len(all)-1 {
		t.Fatalf("without() removed %d tests", len(all)-len(left))
	}
	for _, tst := range left {
		if tst.ID == "whois" {
			t.Error("whois survived without()")
		}
	}
	// Порядок остальных тестов не должен меняться: от него зависит отчёт.
	if left[0].ID != all[0].ID || left[len(left)-1].ID != all[len(all)-2].ID {
		t.Error("without() reordered the remaining tests")
	}
}

// Без домена тест обязан сказать, чего ему не хватает, а не молча вернуть
// пустую секцию.
func TestWhoisWithoutDomain(t *testing.T) {
	sel, err := buildRegistry().Select([]string{"whois"})
	if err != nil {
		t.Fatal(err)
	}
	rep := &report.Report{}
	err = sel[0].Run(&runner.Context{Context: context.Background(), Rep: rep})
	if err == nil || !strings.Contains(err.Error(), "-domain") {
		t.Errorf("error = %v, want a hint about -domain", err)
	}
	if rep.Domain != nil {
		t.Error("the report must stay empty")
	}
}

func TestDistinctReports(t *testing.T) {
	dir := t.TempDir()
	if checkOutputs(dir+"/a", dir+"/./a") == nil || checkOutputs(dir+"/a", dir+"/b") != nil {
		t.Fatal("destination check")
	}
}
func TestBadSizes(t *testing.T) {
	for _, s := range []string{"", "NaN", "-2G", "Inf", "0", "0.1", "1e30G"} {
		if _, err := parseSize(s); err == nil {
			t.Error(s)
		}
	}
}
func TestExitCodes(t *testing.T) {
	cfg := runConfig{quiet: true, opts: runner.Options{Quiet: true}}
	cfg.timeout = 1
	if n := runTests([]runner.Test{{ID: "demo", Title: "Demo", Run: func(c *runner.Context) error { <-c.Done(); return nil }}}, cfg); n != 124 {
		t.Fatal(n)
	}
	cfg.timeout = 0
	cfg.jsonPath = t.TempDir() + "/missing/file"
	if n := runTests(nil, cfg); n != 1 {
		t.Fatal(n)
	}
}

func TestProfileSelection(t *testing.T) {
	for _, p := range []struct {
		name, nodes            string
		disk, limit            uint64
		tests, runs            int
		randomRead, read, skip bool
	}{
		{"quick", "nearest", 128 << 20, 128 << 20, 7, 1, false, false, true},
		{"standard", "fast", 1 << 30, 1 << 30, 10, 1, false, true, false},
		{"full", "full", 1 << 30, 0, 10, 3, true, true, false},
	} {
		var o runner.Options
		ids, err := applyProfile(&o, p.name, nil)
		sel, e := buildRegistry().Select(ids)
		d := diskOptions(o.Profile)
		if err != nil || e != nil || len(sel) != p.tests || o.Nodes != p.nodes || o.DiskSize != p.disk || uint64(o.TrafficLimit) != p.limit || d.Runs != p.runs || d.RandomRead != p.randomRead || d.Read != p.read || d.SkipRandom != p.skip {
			t.Fatal(p, ids, o, d, err, e)
		}
		if includes(sel, "whois") || !includes(sel, "ip") || !includes(sel, "network") {
			t.Fatal(ids)
		}
	}
	o := runner.Options{Domain: "example.com", DiskSize: 7, CPUSecs: 9, TrafficLimit: 42 << 20, Nodes: "us", SpeedMethod: "cloudflare"}
	ids, err := applyProfile(&o, "quick", map[string]bool{"disk-size": true, "cpu-time": true, "nodes": true, "traffic-limit": true, "trace-hops": true})
	if err != nil || o.Nodes != "us" || o.CPUSecs != 9 || o.DiskSize != 7 || o.TrafficLimit != 42<<20 || !o.TraceRequested || ids[len(ids)-1] != "whois" {
		t.Fatal(o, ids, err)
	}
	if _, err := applyProfile(&o, "custom", nil); err == nil {
		t.Fatal("bad profile")
	}
	if netcheck.ValidateTraffic("ookla", "fast", 8<<20) == nil || netcheck.ValidateTraffic("ookla", "fast", 9<<20) != nil || netcheck.ValidateTraffic("cloudflare", "full", 3<<20) != nil {
		t.Fatal("traffic validation")
	}
}
