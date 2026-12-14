package netcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Zagorsky17/ServerOk/internal/netutil"
	"github.com/Zagorsky17/ServerOk/internal/report"
)

// speedcf.go — второй способ замера скорости: против ближайшего edge-узла
// Cloudflare (тот же бэкенд, что у speed.cloudflare.com).
//
// Зачем он нужен рядом с Ookla. Ookla меряет канал до сервера конкретного
// провайдера в конкретном городе — это ответ на вопрос «как мой сервер видит
// мир». Cloudflare отвечает на другой вопрос: «какую скорость получит
// пользователь, качая с CDN», и заодно не зависит от того, жив ли сегодня
// спонсор в нужном городе. Именно на серверах, где половина строк Ookla
// падает в «Test failed», этот способ и выручает.
//
// Регион здесь не выбирается: адрес anycast, и трафик всегда идёт в
// ближайший дата-центр Cloudflare. Поэтому строка в отчёте всегда одна, а её
// имя содержит код колонии (colo), в которую попали — по нему видно, куда
// именно мерили.

const (
	cfBase = "https://speed.cloudflare.com"
	// cfStreams — сколько параллельных потоков (зачем они — см. speedwindow.go).
	// Четыре: до ближайшего edge-узла плечо короткое, а нагружать чужой сервис
	// сильнее незачем.
	cfStreams = 4
	// Длительность окна и разгон — см. measureWindow: замер идёт фиксированное
	// время, первые cfWarmup секунд не считаются.
	cfDownWindow = 5 * time.Second
	cfUpWindow   = 5 * time.Second
	cfWarmup     = 1500 * time.Millisecond
	// Потолки трафика: на гигабитном канале шесть секунд — это под гигабайт
	// чужого трафика. Достигнув потолка, замер останавливается раньше срока.
	cfMaxDownload = 300 << 20
	cfMaxUpload   = 150 << 20
	// Размер одного запроса внутри окна. Поток повторяет запросы, пока окно
	// не закончится: соединение остаётся тем же (keep-alive), поэтому разгон
	// TCP между запросами не сбрасывается.
	//
	// Куски намеренно крупные: чем их меньше, тем меньше пауз на ожидание
	// ответа внутри окна и тем дальше сервис от своего лимита по частоте
	// запросов (он отвечает 429, и замер обрывается целиком).
	//
	// Увеличивать дальше нельзя без проверки: __down отвечает 403 на запросы
	// больше примерно 80 МиБ (64 МиБ ещё отдаются, 100 МиБ уже нет), и такой
	// ответ выглядел бы как «канал не работает».
	cfDownChunk = 64 << 20
	cfUpChunk   = 25 << 20
)

// cloudflareSpeedtest выполняет полный замер через Cloudflare и возвращает
// отчёт из одной строки.
func cloudflareSpeedtest(ctx context.Context, limitBytes int64, onResult func(report.SpeedNode), status func(string, ...any)) (*report.Speedtest, error) {
	ctx, cancel := context.WithTimeout(ctx, nodeTimeout)
	defer cancel()

	// Один клиент на весь замер: keep-alive избавляет от повторных
	// TLS-рукопожатий, которые иначе попали бы в измеренное время.
	budget := int64(cfMaxDownload + cfMaxUpload)
	if limitBytes > 0 {
		budget = min(budget, limitBytes)
	}
	client := netutil.StreamClient(netutil.Any, nodeTimeout, cfStreams)
	defer client.CloseIdleConnections()

	status("speedtest: locating the nearest Cloudflare edge")
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	row := report.SpeedNode{Name: "Cloudflare"}
	finish := func(err error) (*report.Speedtest, error) {
		if err != nil {
			row.Failed = true
			row.Err = err.Error()
		}
		if onResult != nil {
			onResult(row)
		}
		return &report.Speedtest{Method: MethodCloudflare, Nodes: []report.SpeedNode{row}}, err
	}
	if colo, loc := cfEdge(ctx, client); colo != "" {
		row.Name = "Cloudflare · " + colo
		row.Sponsor = report.JoinNonEmpty(" ", "Cloudflare", loc)
		row.ID = colo
	}

	status("speedtest: %s latency", row.Name)
	latency, err := cfLatency(ctx, client)
	if err != nil {
		return finish(err)
	}
	row.LatencyMs = float64(latency.Microseconds()) / 1000

	status("speedtest: %s download", row.Name)
	down, err := cfMeasure(ctx, client, false, cfDownWindow, cfDownChunk, budget-budget/3, &row.DownBytes, &row.Down)
	if err != nil {
		return finish(err)
	}
	row.DownMbps = down

	status("speedtest: %s upload", row.Name)
	up, err := cfMeasure(ctx, client, true, cfUpWindow, cfUpChunk, budget/3, &row.UploadBytes, &row.Up)
	if err != nil {
		return finish(err)
	}
	row.UploadMbps = up

	return finish(nil)
}

// cfEdge спрашивает у Cloudflare, в какой дата-центр мы попали. Ответ —
// текст вида «colo=FRA», в формате key=value по строке. Неудача не фатальна:
// без кода колонии строка просто называется «Cloudflare».
func cfEdge(ctx context.Context, client *http.Client) (colo, loc string) {
	resp, err := netutil.Get(ctx, client, cfBase+"/cdn-cgi/trace", 4<<10, nil)
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(resp.Text(), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "colo":
			colo = v
		case "loc":
			loc = v
		}
	}
	return colo, loc
}

// cfLatency берёт минимум из нескольких пустых запросов. Именно минимум, а не
// среднее: единичная задержка на чужой стороне завышает среднее, а нам нужна
// нижняя граница RTT до edge-узла.
func cfLatency(ctx context.Context, client *http.Client) (time.Duration, error) {
	best := time.Duration(0)
	for i := 0; i < 5; i++ {
		if ctx.Err() != nil {
			break
		}
		start := time.Now()
		if _, err := cfTransfer(ctx, client, 0, false, nil); err != nil {
			if errors.Is(err, errRateLimit) {
				return 0, err
			}
			continue
		}
		if d := time.Since(start); best == 0 || d < best {
			best = d
		}
	}
	if best == 0 {
		return 0, errors.New("speed.cloudflare.com is unreachable")
	}
	return best, nil
}

// cfDownload и cfUpload меряют приём и отдачу за фиксированное окно.
func cfMeasure(ctx context.Context, client *http.Client, upload bool, length time.Duration, chunk, budget int64, used *int64, stats *report.TransferStats) (float64, error) {
	w := window{target: cfBase, stats: stats, upload: upload, streams: cfStreams, length: length, warmup: cfWarmup, budget: budget, used: used}
	return measureWindow(ctx, w, func(ctx context.Context, moved *atomic.Int64, remaining int64) (int64, error) {
		return cfTransfer(ctx, client, min(remaining, chunk), upload, moved)
	})
}

// cfTransfer выполняет одну передачу и возвращает число прошедших байт,
// попутно прибавляя их к общему счётчику по мере движения — замер за
// фиксированное время должен видеть прогресс, а не только итог.
//
// Тело ответа уходит в io.Discard, а не в память: на 512 МБ VPS буфер на
// десятки мегабайт — это OOM.
func cfTransfer(ctx context.Context, client *http.Client, size int64, upload bool, moved *atomic.Int64) (int64, error) {
	method, url := http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", cfBase, size)
	if upload {
		method, url = http.MethodPost, cfBase+"/__up"
	}
	return transferHTTP(ctx, client, method, url, size, moved, size)
}

type countingWriter struct{ n *atomic.Int64 }

func (w countingWriter) Write(p []byte) (int, error) {
	if w.n != nil {
		w.n.Add(int64(len(p)))
	}
	return len(p), nil
}

// zeroReader отдаёт left нулевых байт, ни разу не выделяя буфер под весь
// объём: тело запроса на десятки мегабайт иначе целиком лежало бы в памяти.
type zeroReader struct {
	mu     sync.Mutex
	closed bool
	left   int64
	moved  *atomic.Int64
}

func (z *zeroReader) Read(p []byte) (int, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.closed || z.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.left {
		p = p[:z.left]
	}
	for i := range p {
		p[i] = 0
	}
	z.left -= int64(len(p))
	if z.moved != nil {
		z.moved.Add(int64(len(p)))
	}
	return len(p), nil
}

func (z *zeroReader) Close() error {
	z.mu.Lock()
	z.closed = true
	z.mu.Unlock()
	return nil
}
