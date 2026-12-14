package netcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"

	"github.com/showwin/speedtest-go/speedtest"

	"github.com/Zagorsky17/ServerOk/internal/netutil"
	"github.com/Zagorsky17/ServerOk/internal/report"
)

// speedookla.go — сам замер против сервера speedtest.net.
//
// Библиотека speedtest-go умеет мерить сама, но её замер здесь не используется,
// и вот почему. Число параллельных соединений она берёт от числа ядер
// (runtime.NumCPU), а этот инструмент запускают в основном на VPS с одним
// ядром — то есть качает она в одно соединение. Плюс кусок в её цикле около
// 2 МБ: на быстром канале он проходит за миллисекунды, и между кусками канал
// простаивает целый RTT. Итог измерялся: на том же плече библиотека показывала
// 53 Мбит/с там, где канал давал 185, а на отдаче 57 против 300 — расхождение
// в 3–5 раз, ровно то, из-за чего цифры не сходились с официальным клиентом.
//
// Поэтому от библиотеки берутся только список серверов, выбор сервера и пинг,
// а приём с отдачей меряются тем же движком, что и Cloudflare
// (см. speedwindow.go): фиксированное окно, отброшенный разгон, несколько
// потоков.

const (
	// ooklaStreams — сколько соединений открывается к серверу. Официальный
	// клиент Ookla качает так же в несколько потоков; на дальних плечах
	// (Токио, Сидней) одно соединение упирается в окно перегрузки задолго до
	// потолка канала.
	ooklaStreams = 8
	// Окна замера. Отдача короче: исходящий трафик VPS обычно тарифицируется,
	// и лить полгигабайта на каждый из девяти городов — перебор.
	ooklaDownWindow = 8 * time.Second
	ooklaUpWindow   = 6 * time.Second
	ooklaWarmup     = 1500 * time.Millisecond
	// Потолки трафика на одну точку. Ограничение нужно ради серверов
	// speedtest.net: их держат добровольцы, и на канале 10 Гбит/с окно в
	// восемь секунд означало бы десяток гигабайт с чужой машины.
	ooklaMaxDownload = 768 << 20
	ooklaMaxUpload   = 384 << 20
	// Размер одной передачи внутри окна.
	//
	// На приём берётся random4000x4000.jpg — файл на 31,6 МБ, который есть на
	// каждом сервере Ookla, от старых PHP-сборок до нынешних. Более новый
	// эндпоинт /download?size= отвечает не везде одинаково: один из проверенных
	// серверов отдавал по нему вдвое меньше запрошенного и вшестеро медленнее,
	// чем тот же файл. Размер выбирать нельзя, но 31,6 МБ и так достаточно,
	// чтобы пауза между запросами не портила замер.
	ooklaDownFile = "random4000x4000.jpg"
	// На отдачу — 16 МиБ за запрос: проверено на серверах в четырёх городах,
	// принимают. Класть больше рискованно, часть сборок обрывает соединение.
	ooklaUpChunk = 16 << 20
)

// ooklaMeasure меряет отдачу и приём против выбранного сервера.
//
// Порядок «сначала отдача» сохранён с прежней реализации: она чаще упирается в
// ограничения сервера, и провал на ней позволяет перейти к следующему
// кандидату, не потратив время на приём.
func ooklaMeasure(ctx context.Context, srv *speedtest.Server, status func(string, ...any), label string, budget int64, row *report.SpeedNode) (up, down float64, err error) {
	client := netutil.StreamClient(netutil.Any, nodeTimeout, ooklaStreams)
	defer client.CloseIdleConnections()

	upURL, downURL, err := ooklaEndpoints(ctx, client, srv)
	if err != nil {
		return 0, 0, err
	}

	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	status("speedtest: %s upload", label)
	up, err = measureWindow(ctx,
		window{stats: &row.Up, target: upURL, upload: true, streams: ooklaStreams, length: ooklaUpWindow, warmup: ooklaWarmup, budget: budget / 3, used: &row.UploadBytes},
		func(ctx context.Context, moved *atomic.Int64, remaining int64) (int64, error) {
			return ooklaTransfer(ctx, client, upURL, min(ooklaUpChunk, remaining), moved, remaining)
		})
	if err != nil {
		return 0, 0, err
	}

	status("speedtest: %s download", label)
	down, err = measureWindow(ctx,
		window{stats: &row.Down, target: downURL, streams: ooklaStreams, length: ooklaDownWindow, warmup: ooklaWarmup, budget: budget - budget/3, used: &row.DownBytes},
		func(ctx context.Context, moved *atomic.Int64, remaining int64) (int64, error) {
			return ooklaTransfer(ctx, client, downURL, 0, moved, remaining)
		})
	if err != nil {
		return 0, 0, err
	}
	return up, down, nil
}

// ooklaEndpoints выясняет, куда лить и откуда качать.
//
// Адрес из списка серверов — это не обязательно тот адрес, который принимает
// данные: сборки на ooklaserver.net отвечают на него редиректом 307 на свой
// HTTPS-хост. Редирект надо разрешить заранее, запросом HEAD: тело POST через
// редирект Go не перепошлёт (оно одноразовое), и попытка лить на исходный
// адрес обрывается сервером на первых мегабайтах.
func ooklaEndpoints(ctx context.Context, client *http.Client, srv *speedtest.Server) (upURL, downURL string, err error) {
	upURL = srv.URL
	if resolved := resolveRedirect(ctx, client, upURL); resolved != "" {
		upURL = resolved
	}
	u, err := url.Parse(upURL)
	if err != nil {
		return "", "", fmt.Errorf("bad server URL: %w", err)
	}
	// В списке серверов адрес указывает на upload.php; файлы для приёма лежат
	// рядом, в том же каталоге.
	u.Path = path.Join(path.Dir(u.Path), ooklaDownFile)
	return upURL, u.String(), nil
}

// resolveRedirect возвращает адрес, на котором мы оказываемся после
// редиректов, или пустую строку, если спросить не удалось: тогда работаем по
// исходному адресу, а ошибка вылезет уже на самом замере.
func resolveRedirect(ctx context.Context, client *http.Client, target string) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", netutil.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.Request == nil || resp.Request.URL == nil {
		return ""
	}
	return resp.Request.URL.String()
}

// ooklaTransfer выполняет одну передачу: size > 0 — отдача тела такого
// размера, size == 0 — приём файла целиком.
//
// Тело ответа уходит в io.Discard, а не в память: на 512 МБ VPS буфер на
// десятки мегабайт — это OOM.
func ooklaTransfer(ctx context.Context, client *http.Client, target string, size int64, moved *atomic.Int64, remaining int64) (int64, error) {
	method := http.MethodGet
	if size > 0 {
		method = http.MethodPost
	} else {
		// Промежуточные прокси и кеши не должны отдавать файл из памяти —
		// иначе замеряется не канал до сервера, а канал до кеша.
		target = fmt.Sprintf("%s?x=%d", target, rand.Int63())
	}
	return transferHTTP(ctx, client, method, target, size, moved, remaining)
}

var errRateLimit = errors.New("HTTP 429: rate limit")

func transferHTTP(ctx context.Context, client *http.Client, method, target string, size int64, moved *atomic.Int64, limit int64) (int64, error) {
	var body io.Reader
	upload := method == http.MethodPost
	reader := &zeroReader{left: size, moved: moved}
	if upload {
		body = reader
		defer reader.Close()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", netutil.UserAgent)
	if upload {
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		return 0, errRateLimit
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	if upload {
		if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); err != nil {
			return 0, err
		}
		reader.Close()
		if reader.left != 0 || resp.Request.Method != method {
			return 0, errors.New("incomplete upload")
		}
		return size, nil
	}
	if limit > 0 && strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") {
		return 0, errors.New("unexpected HTML response")
	}
	return io.Copy(countingWriter{moved}, io.LimitReader(resp.Body, limit))
}
