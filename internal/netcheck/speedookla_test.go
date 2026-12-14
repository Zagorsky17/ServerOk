package netcheck

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/showwin/speedtest-go/speedtest"

	"github.com/Zagorsky17/ServerOk/internal/netutil"
	"github.com/Zagorsky17/ServerOk/internal/report"
)

// speedookla_test.go — то, что ломалось в замере против speedtest.net:
// неразрешённый редирект на отдаче и страница ошибки, посчитанная как данные.

func TestOoklaPostOnlyServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /speedtest/latency.txt":
			http.Redirect(w, r, "/latency.txt", http.StatusTemporaryRedirect)
		case "GET /latency.txt":
			io.WriteString(w, "test=test\r\n")
		case "POST /speedtest/upload.php":
			io.Copy(io.Discard, r.Body)
		case "GET /speedtest/" + ooklaDownFile:
			io.WriteString(w, strings.Repeat("x", 1<<20))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s := &speedtest.Server{URL: srv.URL + "/speedtest/upload.php", Name: "London", Country: "United Kingdom"}
	got := reachable(t.Context(), matchServers(speedtest.Servers{s}, node{Search: "London", Country: "United Kingdom"}), 3)
	if len(got) != 1 || got[0] != s {
		t.Fatal("working POST endpoint was excluded before the measurement")
	}
	var row report.SpeedNode
	up, down, err := ooklaMeasure(t.Context(), s, func(string, ...any) {}, s.Name, 3<<20, &row)
	if err != nil || up <= 0 || down <= 0 || row.UploadBytes != 1<<20 || row.DownBytes != 2<<20 {
		t.Fatal(up, down, row.UploadBytes, row.DownBytes, err)
	}
}

func TestOoklaLatencyProbe(t *testing.T) {
	if got := reachable(t.Context(), speedtest.Servers{{URL: "http://bad%url"}}, 1); len(got) != 0 {
		t.Fatal("invalid URL passed the probe")
	}
	for _, tt := range []struct {
		name string
		code int
		body string
		want int
	}{
		{"marker", 200, "test=test", 1},
		{"empty", 200, "", 0},
		{"challenge", 200, "<html>test=test</html>", 0},
		{"missing", 404, "test=test", 0},
		{"limited", 429, "test=test", 0},
		{"failed", 500, "test=test", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/custom/latency.txt" {
					w.WriteHeader(tt.code)
					io.WriteString(w, tt.body)
				}
			}))
			defer srv.Close()
			got := reachable(t.Context(), speedtest.Servers{{URL: srv.URL + "/custom/upload.php"}}, 1)
			if len(got) != tt.want {
				t.Fatalf("got %d candidates, want %d", len(got), tt.want)
			}
		})
	}
}

func TestOoklaNearestFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/offline/latency.txt" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "test=test\n")
	}))
	defer srv.Close()
	servers := speedtest.Servers{
		{URL: srv.URL + "/slow/upload.php", Latency: 20 * time.Millisecond},
		{URL: srv.URL + "/offline/upload.php", Latency: time.Millisecond},
		{URL: srv.URL + "/fast/upload.php", Latency: 5 * time.Millisecond},
		{URL: srv.URL + "/timeout/upload.php", Latency: speedtest.PingTimeout},
	}
	targets := matchServers(servers, node{})
	if len(targets) != 3 || targets[0] != servers[1] {
		t.Fatal("expected candidates with a measured latency, fastest first")
	}
	got := reachable(t.Context(), targets, 2)
	if len(got) != 2 || got[0] != servers[2] || got[1] != servers[0] {
		t.Fatal("expected the two working servers in latency order")
	}
}

func TestPickNearbyServers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "test=test\n")
	}))
	defer srv.Close()

	// Список читается из памяти, а HTTP-пробы идут только на локальный сервер.
	url := srv.URL + "/speedtest/upload.php"
	list := `[{"id":"1","url":"` + url + `"},{"id":"2","url":"` + url + `"}]`
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	tr.RegisterProtocol("https", http.NewFileTransportFS(fstest.MapFS{
		"api/js/servers": {Data: []byte(list)},
	}))
	// speedtest.New меняет транспорт по умолчанию даже при заданном WithDoer.
	previous, previousList := http.DefaultClient.Transport, lastList
	defer func() { http.DefaultClient.Transport, lastList = previous, previousList }()
	client := speedtest.New(speedtest.WithDoer(&http.Client{Transport: tr}))
	got, err := pickServers(t.Context(), client, node{})
	if err != nil || len(got) != 2 || got[0].ID == got[1].ID {
		t.Fatalf("want two usable nearby servers, got %d, err=%v", len(got), err)
	}
}

// TestOoklaEndpoints: адрес из списка серверов отвечает редиректом, и лить
// нужно уже на разрешённый адрес — тело POST через редирект не перепошлётся.
// Файл для приёма при этом берётся из каталога, куда мы в итоге попали.
func TestOoklaEndpoints(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/speedtest/upload.php" {
			http.Redirect(w, r, "/moved/upload.php", http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := netutil.StreamClient(netutil.Any, 5*time.Second, ooklaStreams)
	defer client.CloseIdleConnections()

	up, down, err := ooklaEndpoints(context.Background(), client,
		&speedtest.Server{URL: srv.URL + "/speedtest/upload.php"})
	if err != nil {
		t.Fatalf("ooklaEndpoints: %v", err)
	}
	if want := srv.URL + "/moved/upload.php"; up != want {
		t.Errorf("upload URL = %q, want the resolved %q", up, want)
	}
	if want := srv.URL + "/moved/" + ooklaDownFile; down != want {
		t.Errorf("download URL = %q, want %q", down, want)
	}
}

// TestOoklaEndpointsWithoutRedirect: если сервер не редиректит (а такие есть),
// адрес остаётся исходным.
func TestOoklaEndpointsWithoutRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := netutil.StreamClient(netutil.Any, 5*time.Second, ooklaStreams)
	defer client.CloseIdleConnections()

	up, down, err := ooklaEndpoints(context.Background(), client,
		&speedtest.Server{URL: srv.URL + "/speedtest/upload.php"})
	if err != nil {
		t.Fatalf("ooklaEndpoints: %v", err)
	}
	if want := srv.URL + "/speedtest/upload.php"; up != want {
		t.Errorf("upload URL = %q, want %q", up, want)
	}
	if want := srv.URL + "/speedtest/" + ooklaDownFile; down != want {
		t.Errorf("download URL = %q, want %q", down, want)
	}
}

// TestOoklaTransferRejectsErrorPage — ровно тот случай, из-за которого
// сломанный сервер выглядел просто медленным: на месте файла лежит страница
// ошибки, и её несколько сотен байт нельзя засчитывать как переданные данные.
func TestOoklaTransferRejectsErrorPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(strings.Repeat("not found\n", 40)))
	}))
	defer srv.Close()

	client := netutil.StreamClient(netutil.Any, 5*time.Second, ooklaStreams)
	defer client.CloseIdleConnections()

	var moved atomic.Int64
	n, err := ooklaTransfer(context.Background(), client, srv.URL+"/"+ooklaDownFile, 0, &moved, 1<<20)
	if err == nil {
		t.Fatalf("HTTP 404 must be an error, got %d bytes", n)
	}
	if moved.Load() != 0 {
		t.Errorf("the error page was counted as %d transferred bytes", moved.Load())
	}
}

// TestOoklaTransferCacheBusting: приём идёт с уникальным параметром, иначе
// прокси на пути отдаст файл из кеша и замерена будет не та скорость.
func TestOoklaTransferCacheBusting(t *testing.T) {
	seen := make(chan string, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.URL.RawQuery
		_, _ = w.Write([]byte("payload"))
	}))
	defer srv.Close()

	client := netutil.StreamClient(netutil.Any, 5*time.Second, ooklaStreams)
	defer client.CloseIdleConnections()

	var moved atomic.Int64
	for i := 0; i < 2; i++ {
		if _, err := ooklaTransfer(context.Background(), client, srv.URL+"/"+ooklaDownFile, 0, &moved, 1<<20); err != nil {
			t.Fatalf("ooklaTransfer: %v", err)
		}
	}
	first, second := <-seen, <-seen
	if first == "" || first == second {
		t.Errorf("two downloads used the same query %q — a cache would answer the second one", first)
	}
}

// TestMeasureWindowReportsFailure: если передавать не удалось, наружу должна
// уйти ошибка, а не убедительные «0.00 Mbps».
func TestMeasureWindowReportsFailure(t *testing.T) {
	want := errors.New("connection refused")
	_, err := measureWindow(context.Background(),
		window{streams: 2, length: time.Second, warmup: 100 * time.Millisecond, budget: 1 << 20},
		func(context.Context, *atomic.Int64, int64) (int64, error) { return 0, want })
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

// TestMeasureWindowStopsAtBudget: потолок трафика существует ради чужих
// серверов, и превышать его нельзя даже на быстром канале.
func TestMeasureWindowStopsAtBudget(t *testing.T) {
	const budget = 8<<20 + 11
	var moved atomic.Int64
	mbps, err := measureWindow(context.Background(),
		window{streams: 4, length: 30 * time.Second, warmup: time.Millisecond, budget: budget},
		func(_ context.Context, m *atomic.Int64, remaining int64) (int64, error) {
			chunk := min(1<<20, remaining)
			moved.Add(chunk)
			m.Add(chunk)
			time.Sleep(time.Millisecond)
			return chunk, nil
		})
	if err != nil {
		t.Fatalf("measureWindow: %v", err)
	}
	if mbps <= 0 {
		t.Errorf("rate = %v, want a positive number", mbps)
	}
	if got := moved.Load(); got != budget {
		t.Errorf("transferred %d bytes, over the %d-byte budget", got, budget)
	}
}

func TestCFBudget(t *testing.T) {
	for _, c := range []struct{ limit, chunk int64 }{{cfMaxDownload, cfDownChunk}, {cfMaxUpload, cfUpChunk}} {
		used := int64(123)
		_, err := measureWindow(t.Context(), window{streams: cfStreams, length: time.Second, warmup: time.Second, budget: c.limit, used: &used}, func(ctx context.Context, m *atomic.Int64, left int64) (int64, error) {
			n := min(c.chunk, left)
			m.Add(n)
			return n, nil
		})
		if err != nil || used != c.limit {
			t.Fatal(used, err)
		}
	}
}

func TestRejectedUpload(t *testing.T) {
	for _, code := range []int{302, 429, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		var moved atomic.Int64
		_, err := ooklaTransfer(t.Context(), srv.Client(), srv.URL, 1024, &moved, 1024)
		srv.Close()
		if err == nil || code == 429 && !errors.Is(err, errRateLimit) {
			t.Fatal(code, err)
		}
	}
	var used int64
	v, err := measureWindow(t.Context(), window{upload: true, streams: 1, budget: 4 << 20, length: time.Second, used: &used}, func(_ context.Context, m *atomic.Int64, left int64) (int64, error) {
		m.Add(left)
		if m.Load() > 1<<20 {
			return 0, errRateLimit
		}
		return left, nil
	})
	if !errors.Is(err, errRateLimit) || v != 0 || used <= 1<<20 {
		t.Fatal(v, used, err)
	}
}
func TestServerSelection(t *testing.T) {
	servers := speedtest.Servers{{Name: "Paris", Country: "United States"}, {Name: "Lyon", Country: "France"}, {Name: "Paris", Country: "France", ID: "2"}}
	got := matchServers(servers, node{Search: "Paris", Country: "France"})
	if len(got) != 1 || got[0].ID != "2" {
		t.Fatal(got)
	}
	if PayloadLimit("cf", "full", 0) != 450<<20 || PayloadLimit("ookla", "fast", 0) != 3456<<20 || PayloadLimit("ookla", "fast", 5) != 5 {
		t.Fatal("payload")
	}
}

func TestWindowStats(t *testing.T) {
	if streamCount(8, 3<<20, 100) != 2 || streamCount(8, 100<<20, 5) != 4 || streamCount(8, 100<<20, 90) != 8 {
		t.Fatal("streams")
	}
	if variation(nil) != nil || *variation([]float64{1, 3}) != 50 {
		t.Fatal("variation")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	var stats report.TransferStats
	rate, err := measureWindow(t.Context(), window{target: srv.URL, stats: &stats, streams: 2, budget: 128 << 20, length: 1400 * time.Millisecond, warmup: time.Millisecond}, func(ctx context.Context, m *atomic.Int64, left int64) (int64, error) {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
		n := min(left, 65536)
		m.Add(n)
		return n, nil
	})
	if err != nil || rate <= 0 || stats.Variation == nil || stats.LoadedMs <= 0 || stats.IdleMs <= 0 {
		t.Fatal(rate, err, stats)
	}
}
