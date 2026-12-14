package netcheck

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/showwin/speedtest-go/speedtest"

	"github.com/Zagorsky17/ServerOk/internal/netutil"
	"github.com/Zagorsky17/ServerOk/internal/report"
)

// speedtest.go — выбор точек и серверов для замера через инфраструктуру
// speedtest.net. Список серверов, выбор сервера и пинг берутся из библиотеки
// speedtest-go (чистый Go, без внешних бинарников), сам замер скорости —
// в speedookla.go, там же объяснено почему.
//
// Главное отличие от bench.sh и его клонов: серверы ищутся по названию города,
// а не по «зашитым» числовым ID. Идентификаторы устаревают — спонсоры уходят,
// серверы отключают, и такие скрипты годами показывают «Test failed» для
// половины строк. Здесь на каждый город берётся до трёх кандидатов, заведомо
// мёртвые отсеиваются HTTP-пробой, а сервер, отдавший нулевую скорость,
// считается сломанным, и берётся следующий.

// Способ замера выбирается пользователем: у Ookla и Cloudflare разные
// сильные стороны, и подменять один другим нельзя (см. speedcf.go).
const (
	MethodOokla      = report.MethodOokla
	MethodCloudflare = report.MethodCloudflare
)

// Methods возвращает поддерживаемые способы замера — для справки по флагам и
// для меню выбора.
func Methods() []string { return []string{MethodOokla, MethodCloudflare} }

// NormalizeMethod приводит значение флага к каноническому виду и возвращает
// пустую строку, если способ неизвестен. Проверять значение нужно сразу при
// разборе флагов: узнать об опечатке через двадцать минут прогона — плохо.
func NormalizeMethod(method string) string {
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "", MethodOokla, "speedtest", "speedtest.net":
		return MethodOokla
	case MethodCloudflare, "cf":
		return MethodCloudflare
	}
	return ""
}

// node — одна точка измерения.
type node struct {
	Label   string
	Search  string // ключевое слово для поиска; пусто — «ближайший сервер»
	Country string // ожидаемая страна, ею фильтруются результаты поиска
}

// Наборы точек: fast — быстрая проверка (3 точки), default — как в bench.sh
// (9 точек по миру), full — расширенный, включая Китай и Индию. Отдельно
// заданы региональные наборы: гонять все девять точек ради одного вопроса
// «как канал до Европы» долго и незачем.
//
// В региональных наборах нет пункта «ближайший сервер»: он выбирается по
// расстоянию и к запрошенному региону отношения не имеет.
var (
	fastSet = []node{
		{"Speedtest.net", "", ""},
		{"Los Angeles, US", "Los Angeles", "United States"},
		{"Amsterdam, NL", "Amsterdam", "Netherlands"},
	}
	defaultSet = []node{
		{"Speedtest.net", "", ""},
		{"Los Angeles, US", "Los Angeles", "United States"},
		{"Dallas, US", "Dallas", "United States"},
		{"Montreal, CA", "Montreal", "Canada"},
		{"Paris, FR", "Paris", "France"},
		{"Amsterdam, NL", "Amsterdam", "Netherlands"},
		{"Hong Kong", "Hong Kong", "Hong Kong"},
		{"Singapore, SG", "Singapore", "Singapore"},
		{"Tokyo, JP", "Tokyo", "Japan"},
	}
	usSet = []node{
		{"Los Angeles, US", "Los Angeles", "United States"},
		{"Seattle, US", "Seattle", "United States"},
		{"Dallas, US", "Dallas", "United States"},
		{"Chicago, US", "Chicago", "United States"},
		{"New York, US", "New York", "United States"},
		{"Miami, US", "Miami", "United States"},
	}
	euSet = []node{
		{"London, UK", "London", "United Kingdom"},
		{"Amsterdam, NL", "Amsterdam", "Netherlands"},
		{"Frankfurt, DE", "Frankfurt", "Germany"},
		{"Paris, FR", "Paris", "France"},
		{"Warsaw, PL", "Warsaw", "Poland"},
		{"Stockholm, SE", "Stockholm", "Sweden"},
	}
	asiaSet = []node{
		{"Hong Kong", "Hong Kong", "Hong Kong"},
		{"Singapore, SG", "Singapore", "Singapore"},
		{"Tokyo, JP", "Tokyo", "Japan"},
		{"Seoul, KR", "Seoul", "Korea"},
		{"Mumbai, IN", "Mumbai", "India"},
	}
	fullSet = append(append([]node{}, defaultSet...), []node{
		{"Frankfurt, DE", "Frankfurt", "Germany"},
		{"London, UK", "London", "United Kingdom"},
		{"Shanghai, CN", "Shanghai", "China"},
		{"Guangzhou, CN", "Guangzhou", "China"},
		{"Mumbai, IN", "Mumbai", "India"},
		{"Sydney, AU", "Sydney", "Australia"},
		{"Sao Paulo, BR", "Sao Paulo", "Brazil"},
	}...)
)

// nodeSets — наборы, доступные по имени во флаге -nodes. Синонимы нужны для
// удобства: «europe» и «eu» — одно и то же, промахнуться нельзя.
var nodeSets = map[string][]node{
	"nearest":       fastSet[:1],
	"fast":          fastSet,
	"default":       defaultSet,
	"full":          fullSet,
	"us":            usSet,
	"usa":           usSet,
	"america":       usSet,
	"north-america": usSet,
	"eu":            euSet,
	"europe":        euSet,
	"asia":          asiaSet,
}

// SetNames возвращает канонические имена наборов в порядке «от быстрого к
// подробному» — для справки по флагам и для меню выбора региона.
func SetNames() []string {
	return []string{"nearest", "fast", "default", "full", "us", "eu", "asia"}
}

// nodeTimeout — потолок времени на одну точку, включая перебор запасных
// серверов. Произведение этого значения на число точек не должно превышать
// -test-timeout, иначе тест оборвётся на середине.
const nodeTimeout = 90 * time.Second

// Speedtest измеряет отдачу, приём и задержку выбранным способом: method —
// ookla или cloudflare, set — набор точек (для Cloudflare не применяется,
// туда всегда идёт ближайший edge-узел).
//
// onResult вызывается после каждой точки — благодаря этому строки таблицы
// появляются на экране по мере измерения, а не спустя минуты молчания.
// Если время вышло, возвращается уже измеренное: частичная таблица полезнее
// пустой.
func Speedtest(ctx context.Context, method, set string, limitBytes int64, onResult func(report.SpeedNode), status func(string, ...any)) (*report.Speedtest, error) {
	switch NormalizeMethod(method) {
	case MethodOokla:
		return ooklaSpeedtest(ctx, set, limitBytes, onResult, status)
	case MethodCloudflare:
		return cloudflareSpeedtest(ctx, limitBytes, onResult, status)
	}
	return nil, fmt.Errorf("unknown speedtest method %q (want one of %s)", method, strings.Join(Methods(), ", "))
}

// ooklaSpeedtest — замер по набору городов через инфраструктуру speedtest.net.
func ooklaSpeedtest(ctx context.Context, set string, limitBytes int64, onResult func(report.SpeedNode), status func(string, ...any)) (*report.Speedtest, error) {
	nodes, err := resolveSet(set)
	if err != nil {
		return nil, err
	}

	perNode := int64(ooklaMaxUpload + ooklaMaxDownload)
	if limitBytes > 0 {
		perNode = min(perNode, limitBytes/int64(len(nodes)))
	}
	if perNode < 3<<20 {
		return nil, errors.New("traffic limit requires at least 3 MiB per node")
	}
	status("speedtest: locating the nearest server")
	base := speedClient(ctx, "")
	// Сведения о пользователе нужны только для расстояния. speedtest.net
	// нередко ограничивает этот запрос по частоте, но список серверов при этом
	// продолжает работать, поэтому ошибка не фатальна.
	_, _ = base.FetchUserInfoContext(ctx)

	out := &report.Speedtest{Method: MethodOokla, Set: strings.ToLower(strings.TrimSpace(set))}
	failed := 0
	for _, n := range nodes {
		if ctx.Err() != nil {
			// Время вышло: отдаём уже измеренные строки, а не теряем весь тест.
			return out, nil
		}
		status("speedtest: %s", n.Label)
		out.Nodes = append(out.Nodes, measureNode(ctx, base, n, perNode, status))
		if out.Nodes[len(out.Nodes)-1].Failed {
			failed++
		}
		if onResult != nil {
			onResult(out.Nodes[len(out.Nodes)-1])
		}
	}
	if len(out.Nodes) == 0 {
		return nil, errors.New("no speedtest nodes were measured")
	}
	if failed > 0 {
		return out, fmt.Errorf("%d of %d nodes failed", failed, len(out.Nodes))
	}
	return out, nil
}

// measureNode измеряет одну точку: задержка, отдача, приём — в этом порядке.
// Задержка первой: она дешёвая и сразу отсеивает нерабочий сервер.
func measureNode(ctx context.Context, base *speedtest.Speedtest, n node, budget int64, status func(string, ...any)) report.SpeedNode {
	row := report.SpeedNode{Name: n.Label}
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()

	candidates, err := pickServers(ctx, base, n)
	if err != nil {
		row.Failed, row.Err = true, report.Truncate(err.Error(), 60)
		return row
	}

	// Перебираем кандидатов: если сервер не отвечает или отдаёт мусор, пробуем
	// следующий в том же городе, и только исчерпав всех, помечаем точку как
	// неудачную.
	var lastErr error
	for _, srv := range candidates {
		if ctx.Err() != nil {
			break
		}
		if err := srv.PingTestContext(ctx, nil); err != nil {
			lastErr = err
			continue
		}
		row.Name = report.JoinNonEmpty(", ", srv.Name, srv.Country)
		row.Requested, row.Sponsor, row.ID = n.Label, srv.Sponsor, srv.ID
		row.LatencyMs = float64(srv.Latency.Microseconds()) / 1000
		up, down, err := ooklaMeasure(ctx, srv, status, n.Label, budget, &row)
		if err != nil {
			lastErr = err
			if errors.Is(err, errRateLimit) {
				break
			}
			continue
		}
		row.UploadMbps, row.DownMbps = up, down

		// Сервер ответил, но не передал ничего — это поломка, а не медленный
		// канал; такой результат в отчёт пускать нельзя.
		if row.UploadMbps <= 0 || row.DownMbps <= 0 {
			lastErr = errors.New("server reported zero throughput")
			continue
		}
		return row
	}

	row.Failed = true
	if lastErr != nil {
		row.Err = report.Truncate(lastErr.Error(), 60)
	} else {
		row.Err = "no usable server"
	}
	return row
}

// pickServers подбирает до трёх кандидатов для точки: ближайший сервер,
// совпадение по названию города или конкретный ID, если он задан явно.
func pickServers(ctx context.Context, base *speedtest.Speedtest, n node) ([]*speedtest.Server, error) {
	if n.Search == "" {
		servers, err := fetchServerList(ctx, base)
		if err != nil {
			return nil, err
		}
		targets := matchServers(servers, n)
		if len(targets) == 0 {
			return nil, errors.New("no nearby server")
		}
		alive := reachable(ctx, targets, 2)
		if len(alive) == 0 {
			return nil, errors.New("no reachable nearby server")
		}
		return alive, nil
	}
	if isServerID(n.Search) {
		srv, err := base.FetchServerByIDContext(ctx, n.Search)
		if err != nil {
			return nil, fmt.Errorf("server %s unavailable", n.Search)
		}
		return []*speedtest.Server{srv}, nil
	}

	client := speedClient(ctx, n.Search)
	servers, err := fetchServerList(ctx, client)
	if err != nil {
		return nil, err
	}
	matched := reachable(ctx, matchServers(servers, n), 3)
	if len(matched) == 0 {
		return nil, fmt.Errorf("no reachable server near %s", n.Label)
	}
	// Пинг идёт клиентом библиотеки, и ему нужен тот же контекст, в котором
	// сервер был найден.
	for _, s := range matched {
		s.Context = client
	}
	return matched, nil
}

// Список серверов запрашивается один раз на город, и при наборе из шести
// городов эти запросы идут почти подряд. speedtest.net на такой темп отвечает
// HTML-страницей вместо JSON, и половина точек падала с бессмысленным
// «invalid character '<'». Поэтому запросы списка сериализованы, разнесены во
// времени и повторяются с возрастающей паузой.
var (
	listMu   sync.Mutex
	lastList time.Time
)

const listGap = 2 * time.Second

// fetchServerList запрашивает список серверов, соблюдая паузу между
// запросами и повторяя попытку, если speedtest.net ответил не JSON.
func fetchServerList(ctx context.Context, c *speedtest.Speedtest) (speedtest.Servers, error) {
	listMu.Lock()
	defer listMu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		delay := time.Until(lastList.Add(listGap))
		if attempt > 0 {
			delay = time.Duration(attempt) * 3 * time.Second
		}
		if delay > 0 {
			t := time.NewTimer(delay)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			}
		}
		servers, err := c.FetchServerListContext(ctx)
		lastList = time.Now()
		if err == nil {
			return servers, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if strings.Contains(err.Error(), "429") {
			return nil, errRateLimit
		}
	}
	if strings.Contains(lastErr.Error(), "invalid character") {
		return nil, errors.New("invalid server list from speedtest.net")
	}
	return nil, lastErr
}

func matchServers(servers speedtest.Servers, n node) []*speedtest.Server {
	if n.Search == "" {
		// FindServer(nil) оставляет только один узел, даже если на пинг быстрее всех ответила страница ошибки.
		return limit(*servers.Available(), 6)
	}
	var matched []*speedtest.Server
	for _, s := range servers {
		city, _, _ := strings.Cut(s.Name, ",")
		city = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(city)), "ã", "a")
		if city == "frankfurt am main" {
			city = "frankfurt"
		}
		country := strings.TrimSpace(s.Country)
		if country == "South Korea" || country == "Korea, Republic of" {
			country = "Korea"
		}
		if strings.EqualFold(city, n.Search) && strings.EqualFold(country, n.Country) {
			matched = append(matched, s)
		}
	}
	return limit(matched, 6)
}

func PayloadLimit(method, set string, limit int64) uint64 {
	total := int64(cfMaxDownload + cfMaxUpload)
	if NormalizeMethod(method) == MethodOokla {
		nodes, _ := resolveSet(set)
		total = int64(len(nodes)) * (ooklaMaxDownload + ooklaMaxUpload)
	}
	if limit > 0 {
		total = min(total, limit)
	}
	return uint64(total)
}

func reachable(ctx context.Context, candidates []*speedtest.Server, want int) []*speedtest.Server {
	type probe struct {
		idx int
		ok  bool
	}
	// Своя отмена — ради раннего выхода ниже: недоделанные пробы нужно
	// прекратить, а не бросить висеть до конца их таймаута.
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Буфер на всех: горутина, чей результат уже не нужен, должна суметь
	// отправить его и завершиться, а не залипнуть на отправке навсегда.
	results := make(chan probe, len(candidates))
	for i, s := range candidates {
		go func(i int, uploadURL string) {
			// Рабочий upload.php может отвечать 404 на GET. Для пробы у Ookla есть latency.txt.
			target, err := url.JoinPath(uploadURL, "..", "latency.txt")
			if err != nil {
				results <- probe{i, false}
				return
			}
			client := netutil.Client(netutil.Any, 5*time.Second)
			defer client.CloseIdleConnections()
			r, err := netutil.Get(pctx, client, target, 64, nil)
			results <- probe{i, err == nil && r.Status == 200 && strings.TrimSpace(r.Text()) == "test=test"}
		}(i, s.URL)
	}

	picker := newPrefixPicker(len(candidates), want)
	for pending := len(candidates); pending > 0 && !picker.full(); pending-- {
		p := <-results
		picker.mark(p.idx, p.ok)
	}
	var out []*speedtest.Server
	for _, i := range picker.chosen {
		out = append(out, candidates[i])
	}
	return out
}

// prefixPicker набирает первых want живых кандидатов, сохраняя их исходный
// порядок: он же порядок приоритета (сначала серверы нужного города, потом
// страны, потом всё остальное), поэтому «первый ответивший» и «лучший» — не
// одно и то же, и брать кандидатов в порядке прихода проб нельзя.
//
// Отсюда же берётся ранний выход. Решение про кандидата принимается, как
// только известен весь префикс до него, поэтому набрать want удаётся обычно
// задолго до того, как ответят все пробы. Ждать остальных незачем: мёртвый
// спонсор держит соединение все пять секунд таймаута, и на наборе из шести
// городов это полминуты пустого ожидания.
type prefixPicker struct {
	state  []int8 // 0 — ещё неизвестно, 1 — отвечает, -1 — молчит
	next   int    // граница разобранного префикса
	want   int
	chosen []int // индексы выбранных кандидатов, в исходном порядке
}

func newPrefixPicker(n, want int) *prefixPicker {
	return &prefixPicker{state: make([]int8, n), want: want}
}

// mark учитывает результат одной пробы и продвигает границу префикса
// настолько, насколько позволяет уже известное.
func (p *prefixPicker) mark(idx int, alive bool) {
	if alive {
		p.state[idx] = 1
	} else {
		p.state[idx] = -1
	}
	for p.next < len(p.state) && p.state[p.next] != 0 && !p.full() {
		if p.state[p.next] == 1 {
			p.chosen = append(p.chosen, p.next)
		}
		p.next++
	}
}

// full сообщает, что нужное количество набрано и оставшиеся пробы не важны.
func (p *prefixPicker) full() bool { return len(p.chosen) >= p.want }

// limit обрезает список кандидатов.
func limit(in []*speedtest.Server, n int) []*speedtest.Server {
	if len(in) > n {
		return in[:n]
	}
	return in
}

// isServerID отличает числовой идентификатор сервера от названия города.
func isServerID(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ValidateSet проверяет значение флага -nodes, ничего не измеряя, — чтобы
// опечатка вскрылась при разборе флагов, а не в середине прогона.
func ValidateSet(set string) error {
	_, err := resolveSet(set)
	return err
}

// resolveSet превращает значение флага -nodes в список точек. Значение —
// перечисленные через запятую имена наборов (fast/default/full/us/eu/asia) и
// числовые ID серверов speedtest.net; их можно смешивать, например
// «eu,asia» или «us,12345».
//
// Повторы отбрасываются: «eu,europe» или пересекающиеся наборы не должны
// приводить к тому, что один и тот же город меряется дважды.
func resolveSet(set string) ([]node, error) {
	set = strings.TrimSpace(set)
	if set == "" {
		set = "default"
	}
	var out []node
	seen := map[string]bool{}
	add := func(n node) {
		key := n.Label + "|" + n.Search
		if !seen[key] {
			seen[key] = true
			out = append(out, n)
		}
	}
	for _, part := range strings.Split(set, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if nodes, ok := nodeSets[strings.ToLower(part)]; ok {
			for _, n := range nodes {
				add(n)
			}
			continue
		}
		if isServerID(part) {
			add(node{Label: "Server " + part, Search: part})
			continue
		}
		return nil, fmt.Errorf("unknown speedtest node set %q (want one of %s, or a server ID)",
			part, strings.Join(SetNames(), ", "))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("unknown speedtest node set %q", set)
	}
	return out, nil
}

func speedClient(ctx context.Context, keyword string) *speedtest.Speedtest {
	cfg := &speedtest.UserConfig{Keyword: keyword}
	if netutil.Network(ctx) == "tcp4" {
		cfg.DialerControl = func(network, _ string, _ syscall.RawConn) error {
			if strings.HasSuffix(network, "6") {
				return syscall.EAFNOSUPPORT
			}
			return nil
		}
	}
	return speedtest.New(speedtest.WithUserConfig(cfg))
}

func ValidateTraffic(method, set string, limit int64) error {
	if limit == 0 || method == MethodCloudflare {
		return nil
	}
	nodes, err := resolveSet(set)
	if err != nil {
		return err
	}
	if limit/int64(len(nodes)) < 3<<20 {
		return fmt.Errorf("%d nodes need at least %d MiB of payload", len(nodes), 3*len(nodes))
	}
	return nil
}
