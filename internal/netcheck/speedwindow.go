package netcheck

import (
	"context"
	"errors"
	"github.com/Zagorsky17/ServerOk/internal/netutil"
	"github.com/Zagorsky17/ServerOk/internal/report"
	"math"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// speedwindow.go — общий движок обоих способов замера скорости.
//
// Мерить «сколько времени ушло на N мегабайт» нельзя: результат такого замера
// зависит не от канала, а от задержки. На плече с RTT 80 мс передача в
// несколько мегабайт целиком укладывается в разгон TCP и занижает скорость в
// разы. Поэтому замер идёт наоборот — фиксированное окно времени, а посчитано
// в нём только то, что прошло после разгона.
//
// Второе, что здесь важно, — несколько параллельных потоков. Одно
// TCP-соединение на дальнем плече упирается в окно перегрузки задолго до
// потолка канала; официальный клиент Ookla по той же причине качает в
// несколько соединений.

// transferFunc выполняет одну передачу и возвращает число прошедших байт,
// попутно прибавляя их к moved по мере движения: замер за фиксированное время
// должен видеть прогресс, а не только итог.
type transferFunc func(ctx context.Context, moved *atomic.Int64, remaining int64) (int64, error)

// window — параметры замера одного направления.
type window struct {
	target  string
	stats   *report.TransferStats
	upload  bool
	streams int           // сколько передач идёт параллельно
	length  time.Duration // длительность окна
	warmup  time.Duration // сколько отбрасывается на разгон TCP
	used    *int64
	budget  int64 // потолок трафика: достигнув его, замер прекращается
}

// measureWindow гоняет w.streams параллельных передач в течение w.length и
// возвращает скорость в Мбит/с.
//
// Считается не весь объём, а только тот, что прошёл после w.warmup: к этому
// моменту окно перегрузки TCP раскрыто, и цифра отражает канал, а не разгон.
// Если до конца разгона дело не дошло (медленный канал, ранний обрыв), берётся
// всё измеренное — это занижает результат, но лучше, чем пустая строка.
func measureWindow(ctx context.Context, w window, transfer transferFunc) (float64, error) {
	// Окну даётся небольшой запас: соединения обрываются по этому контексту,
	// и он же не даёт зависшему потоку задержать весь тест.
	if w.used != nil {
		w.budget -= *w.used
	}
	if w.budget <= 0 {
		return 0, errors.New("traffic limit reached")
	}
	ctx, cancel := context.WithTimeout(ctx, w.length+10*time.Second)
	defer cancel()
	if w.stats != nil {
		*w.stats = report.TransferStats{IdleMs: connectMs(ctx, w.target)}
		w.streams = streamCount(w.streams, w.budget, w.stats.IdleMs)
		w.stats.Streams = w.streams
	}
	deadline := time.Now().Add(w.length)

	var (
		moved, confirmed atomic.Int64
		wg               sync.WaitGroup
		mu               sync.Mutex
		first            error
	)
	count := moved.Load
	if w.upload {
		count = confirmed.Load
	}
	if w.used != nil {
		defer func() { *w.used += moved.Load() }()
	}
	perStream := w.budget / int64(w.streams)
	start := time.Now()
	for i := 0; i < w.streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			remaining := perStream
			if int64(i) < w.budget%int64(w.streams) {
				remaining++
			}
			for time.Now().Before(deadline) && remaining > 0 && ctx.Err() == nil {
				chunk := remaining
				if w.upload {
					chunk = min(chunk, 1<<20)
					if confirmed.Load() == 0 {
						chunk = min(chunk, 64<<10)
					}
				}
				n, err := transfer(ctx, &moved, chunk)
				if err == nil && (n <= 0 || n > chunk) {
					err = errors.New("invalid transfer size")
				}
				if err == nil {
					confirmed.Add(n)
				}
				remaining -= n
				if err != nil {
					// Обрыв по концу окна — это норма, а не сбой.
					if ctx.Err() == nil && time.Now().Before(deadline) {
						mu.Lock()
						if first == nil {
							first = err
							cancel()
						}
						mu.Unlock()
					}
					return
				}
			}
		}()
	}
	// Потоки сами следят за deadline; отменяем контекст, как только окно
	// вышло, чтобы не ждать хвост последнего запроса.
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	end := time.NewTimer(time.Until(deadline))
	defer end.Stop()
	warmup := time.NewTimer(w.warmup)
	defer warmup.Stop()
	var warm int64
	var warmAt time.Time
	last, previous := start, int64(0)
	var probe chan float64
loop:
	for {
		select {
		case <-done:
			break loop
		case <-end.C:
			cancel()
			<-done
			break loop
		case <-warmup.C:
			warm, warmAt = count(), time.Now()
			previous, last = warm, warmAt
		case <-tick.C:
			if w.stats == nil || time.Since(last) < 250*time.Millisecond {
				continue
			}
			t, n := time.Now(), count()
			rate := float64(n-previous) * 8 / t.Sub(last).Seconds() / 1e6
			last, previous = t, n
			if !warmAt.IsZero() {
				w.stats.Intervals = append(w.stats.Intervals, rate)
			}
			if probe == nil && n > 0 {
				probe = make(chan float64, 1)
				go func() { probe <- connectMs(ctx, w.target) }()
			}
		}
	}
	elapsed, total := time.Since(start), count()
	cancel()
	if probe != nil {
		w.stats.LoadedMs = <-probe
	}
	if first != nil {
		return 0, first
	}
	if total == 0 && w.upload {
		return 0, errors.New("no upload acknowledged")
	}
	if total == 0 || elapsed <= 0 {
		return 0, errors.New("no data was transferred")
	}
	if w.stats != nil {
		w.stats.Variation = variation(w.stats.Intervals)
	}
	if !warmAt.IsZero() && total > warm && elapsed-warmAt.Sub(start) >= 250*time.Millisecond {
		total -= warm
		elapsed -= warmAt.Sub(start)
	}
	return float64(total) * 8 / elapsed.Seconds() / 1e6, nil
}

func streamCount(maximum int, budget int64, rtt float64) int {
	// Bound concurrency for small payloads and short paths.
	if budget < 16<<20 {
		return min(2, maximum)
	}
	if rtt > 0 && rtt < 40 {
		return min(4, maximum)
	}
	return maximum
}

func connectMs(ctx context.Context, target string) float64 {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" {
		return 0
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	family := "ip"
	if netutil.Network(ctx) == "tcp4" {
		family = "ip4"
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, family, u.Hostname())
	if err != nil || len(ips) == 0 {
		return 0
	}
	start := time.Now()
	conn, err := new(net.Dialer).DialContext(ctx, netutil.Network(ctx), net.JoinHostPort(ips[0].String(), port))
	if err != nil {
		return 0
	}
	defer conn.Close()
	return msSince(start)
}

func variation(v []float64) *float64 {
	if len(v) < 2 {
		return nil
	}
	var mean, sum float64
	for _, x := range v {
		mean += x
	}
	mean /= float64(len(v))
	if mean <= 0 {
		return nil
	}
	for _, x := range v {
		sum += (x - mean) * (x - mean)
	}
	cv := 100 * math.Sqrt(sum/float64(len(v))) / mean
	return &cv
}
