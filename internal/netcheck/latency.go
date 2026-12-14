// Пакет netcheck — сетевая часть тестов:
//   - speedtest.go — скорость канала через узлы speedtest.net;
//   - latency.go   — задержки до опорных точек мира (этот файл);
//   - trace.go     — трассировки с определением автономных систем;
//   - ports.go     — доступность исходящих портов (режет ли хостер SMTP);
//   - stack.go     — возможности стека: IPv4/IPv6, MTU, BBR, резолвер;
//   - cymru.go     — определение ASN по адресу через DNS Team Cymru.
package netcheck

// latency.go — измерение времени отклика до географически разнесённых точек.
//
// Метод выбирается автоматически и указывается в отчёте:
//  1. ICMP через непривилегированный datagram-сокет (работает без root там,
//     где ядро это разрешает);
//  2. ICMP через raw-сокет (нужен root);
//  3. TCP-рукопожатие на 443 порт — если ICMP не проходит вовсе.
//
// Третий вариант завышает результат примерно на треть (рукопожатие — это
// больше одного пакета), поэтому метод обязательно печатается рядом с цифрой:
// сравнивать значения, полученные разными способами, нельзя.

import (
	"context"
	"github.com/Zagorsky17/ServerOk/internal/netutil"
	"math"
	"net"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/Zagorsky17/ServerOk/internal/report"
)

// protocolICMP — номер протокола ICMPv4 по IANA, нужен для разбора пакета.
const protocolICMP = 1

// replyTimeout — сколько ждём ответ на один запрос.
const replyTimeout = 3 * time.Second

// Anchor — опорная точка: известный хост в конкретном регионе.
type Anchor struct {
	Name string
	Host string
}

// anchors покрывают основные регионы, чтобы по отчёту было видно качество
// маршрутизации хостера: до Европы 5 мс и до Азии 250 мс — нормально, а вот
// 300 мс до соседней страны означают кривой транзит.
//
// Все хосты выбраны так, чтобы отвечать и на TCP/443: иначе запасной метод
// измерения был бы бесполезен.
var anchors = []Anchor{
	{"Frankfurt, DE", "speedtest.frankfurt.linode.com"},
	{"Amsterdam, NL", "speedtest.ams1.nl.leaseweb.net"},
	{"London, UK", "speedtest.london.linode.com"},
	{"Newark, US", "speedtest.newark.linode.com"},
	{"Dallas, US", "speedtest.dallas.linode.com"},
	{"Fremont, US", "speedtest.fremont.linode.com"},
	{"Toronto, CA", "speedtest.toronto1.linode.com"},
	{"Singapore, SG", "speedtest.singapore.linode.com"},
	{"Tokyo, JP", "speedtest.tokyo2.linode.com"},
	{"Mumbai, IN", "speedtest.mumbai1.linode.com"},
	{"Sydney, AU", "speedtest.syd1.linode.com"},
}

// Latency измеряет задержку до всех опорных точек.
//
// Точки опрашиваются параллельно (не более четырёх сразу), чтобы прогон не
// растянулся на минуты; результат сортируется по возрастанию задержки, а
// недоступные точки уходят в конец списка.
func Latency(ctx context.Context, quick bool, status func(string, ...any)) []report.LatencyResult {
	targets := anchors
	if quick {
		targets = []Anchor{anchors[0], anchors[3], anchors[7]}
	}
	method := probeMethod()
	results := make([]report.LatencyResult, len(targets))

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0

	for i, a := range targets {
		wg.Add(1)
		go func(i int, a Anchor) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			r := report.LatencyResult{Name: a.Name, Host: a.Host}
			measureLatency(ctx, &r, method, 3)
			results[i] = r

			mu.Lock()
			done++
			status("latency: %d/%d anchors probed", done, len(targets))
			mu.Unlock()
		}(i, a)
	}
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Err != "" || results[j].Err != "" {
			return results[i].Err == "" && results[j].Err != ""
		}
		return results[i].RTTMs < results[j].RTTMs
	})
	return results
}

// probeMethod выбирает лучший доступный способ измерения.
// Порядок проб: datagram-ICMP (без root), raw-ICMP (с root), TCP.
func probeMethod() string {
	if c, err := icmp.ListenPacket("udp4", "0.0.0.0"); err == nil {
		_ = c.Close()
		return "icmp"
	}
	if os.Geteuid() == 0 {
		if c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err == nil {
			_ = c.Close()
			return "icmp-raw"
		}
	}
	return "tcp:443"
}

func measureLatency(ctx context.Context, r *report.LatencyResult, method string, count int) {
	start := time.Now()
	family := "ip"
	if netutil.Network(ctx) == "tcp4" {
		family = "ip4"
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, family, r.Host)
	r.DNSMs = msSince(start)
	if err != nil || len(ips) == 0 {
		r.Method = "DNS"
		r.Err = "DNS lookup failed"
		return
	}
	r.Method = method
	if method != "tcp:443" {
		for _, ip := range ips {
			if ip.To4() != nil {
				r.Samples = icmpPing(ctx, ip, method, count)
				break
			}
		}
	}
	if len(r.Samples) == 0 {
		r.Method = "tcp:443"
		d := &net.Dialer{Timeout: 4 * time.Second}
		target := net.JoinHostPort(ips[0].String(), "443")
		for i := 0; i < count && ctx.Err() == nil; i++ {
			start := time.Now()
			conn, err := d.DialContext(ctx, netutil.Network(ctx), target)
			if err != nil {
				r.Err = portStatus(err)
				continue
			}
			r.Samples = append(r.Samples, msSince(start))
			conn.Close()
		}
	}
	summarizeLatency(r, count)
}

func summarizeLatency(r *report.LatencyResult, count int) {
	n := len(r.Samples)
	r.LossPc = 100 * float64(count-n) / float64(count)
	if n == 0 {
		if r.Err == "" {
			r.Err = "no response"
		}
		return
	}
	r.Err = ""
	v := slices.Clone(r.Samples)
	slices.Sort(v)
	r.MinMs, r.MaxMs = v[0], v[n-1]
	r.RTTMs = (v[n/2] + v[(n-1)/2]) / 2
	for i := 1; i < n; i++ {
		r.JitterMs += math.Abs(r.Samples[i]-r.Samples[i-1]) / float64(n-1)
	}
}

func icmpPing(ctx context.Context, ip net.IP, method string, count int) []float64 {
	network, listen := "udp4", "0.0.0.0"
	raw := method == "icmp-raw"
	if raw {
		network = "ip4:icmp"
	}
	conn, err := icmp.ListenPacket(network, listen)
	if err != nil {
		return nil
	}
	defer conn.Close()

	id := os.Getpid() & 0xffff
	var samples []float64
	for seq := 0; seq < count; seq++ {
		if ctx.Err() != nil {
			break
		}
		msg := icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("serverok")},
		}
		wb, err := msg.Marshal(nil)
		if err != nil {
			return nil
		}
		var dst net.Addr = &net.UDPAddr{IP: ip}
		if raw {
			dst = &net.IPAddr{IP: ip}
		}
		start := time.Now()
		if _, err := conn.WriteTo(wb, dst); err != nil {
			continue
		}
		if rtt, matched := awaitReply(conn, ip, id, seq, raw, start); matched {
			samples = append(samples, float64(rtt)/float64(time.Millisecond))
		}
	}
	return samples
}

// awaitReply читает пакеты, пока не встретит ответ именно на наш запрос.
//
// Это не перестраховка. Raw-сокет получает вообще все ICMP-пакеты, которые
// приходят на машину, а точки опрашиваются параллельно: без проверки
// отправителя и номера последовательности горутина, пингующая Токио, могла бы
// засчитать ответ из Амстердама и показать 5 мс вместо 250. На
// datagram-сокете ядро подменяет идентификатор echo своим, поэтому там
// сверяются только отправитель и номер последовательности.
func awaitReply(conn *icmp.PacketConn, target net.IP, id, seq int, raw bool, start time.Time) (time.Duration, bool) {
	deadline := time.Now().Add(replyTimeout)
	if err := conn.SetReadDeadline(deadline); err != nil {
		return 0, false
	}
	rb := make([]byte, 1500)
	for time.Now().Before(deadline) {
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return 0, false // deadline or socket error
		}
		if !peerIs(peer, target) {
			continue
		}
		parsed, err := icmp.ParseMessage(protocolICMP, rb[:n])
		if err != nil || parsed.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, isEcho := parsed.Body.(*icmp.Echo)
		if !isEcho || echo.Seq != seq {
			continue
		}
		if raw && echo.ID != id {
			continue
		}
		return time.Since(start), true
	}
	return 0, false
}

// peerIs проверяет, что пакет пришёл именно от опрашиваемого хоста.
// Тип адреса зависит от режима сокета: UDPAddr для datagram, IPAddr для raw.
func peerIs(peer net.Addr, target net.IP) bool {
	switch a := peer.(type) {
	case *net.UDPAddr:
		return a.IP.Equal(target)
	case *net.IPAddr:
		return a.IP.Equal(target)
	default:
		return false
	}
}
