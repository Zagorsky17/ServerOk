package report

// format.go — форматирование величин для отчёта. Вынесено отдельно, потому
// что одни и те же функции используют все три рендера (текст, Markdown) и
// тесты: если поменять здесь формат, он поменяется везде согласованно.

import (
	"fmt"
	"strings"
)

// HumanBytes печатает размер так же, как bench.sh: "29.9 GiB", "512.0 MiB".
// Единицы двоичные (1 KiB = 1024 байта) — так их показывают free/df, с
// которыми пользователь будет сверять шапку отчёта.
func HumanBytes(b uint64) string {
	const unit = 1024.0
	f := float64(b)
	switch {
	case b == 0:
		return "0 KiB" // именно "0 KiB", а не "0 B" — как в оригинальном bench.sh
	case f < unit*unit:
		return fmt.Sprintf("%.1f KiB", f/unit)
	case f < unit*unit*unit:
		return fmt.Sprintf("%.1f MiB", f/(unit*unit))
	case f < unit*unit*unit*unit:
		return fmt.Sprintf("%.1f GiB", f/(unit*unit*unit))
	default:
		return fmt.Sprintf("%.1f TiB", f/(unit*unit*unit*unit))
	}
}

// UsedOf печатает «всего (занято)»: "29.9 GiB (2.9 GiB Used)".
func UsedOf(total, used uint64) string {
	return fmt.Sprintf("%s (%s Used)", HumanBytes(total), HumanBytes(used))
}

// Uptime печатает время работы в формате bench.sh: "3 days, 4 hour 12 min".
// Грамматика намеренно не согласуется по числу — так в оригинале.
func Uptime(sec uint64) string {
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	return fmt.Sprintf("%d days, %d hour %d min", days, hours, mins)
}

// Speed печатает скорость канала в Мбит/с.
func Speed(mbps float64) string {
	if mbps <= 0 {
		return "0.00 Mbps"
	}
	return fmt.Sprintf("%.2f Mbps", mbps)
}

// MBs печатает скорость диска в МБ/с.
func MBs(v float64) string { return fmt.Sprintf("%.1f MiB/s", v) }

// Latency печатает время отклика; прочерк означает «не измерено».
func Latency(ms float64) string {
	if ms <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f ms", ms)
}

// Truncate обрезает строку до n символов (не байт — рун, поэтому кириллица и
// имена сетей не рвутся посередине), добавляя многоточие.
// Используется, чтобы длинные значения не ломали ширину колонок.
func Truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

// JoinNonEmpty склеивает только непустые части. Нужен постоянно: у половины
// внешних API часть полей приходит пустыми, и без этого в отчёте появлялись
// бы висящие запятые вида "Frankfurt, , DE".
func JoinNonEmpty(sep string, parts ...string) string {
	out := parts[:0:0] // новый слайс, не переиспользуя массив аргументов
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, strings.TrimSpace(p))
		}
	}
	return strings.Join(out, sep)
}

// MethodTitle — человекочитаемое имя способа замера скорости.
// Пустое значение означает способ по умолчанию.
func MethodTitle(method string) string {
	switch method {
	case MethodCloudflare:
		return "Cloudflare (nearest edge)"
	default:
		return "Ookla (speedtest.net)"
	}
}

// SpeedMethodLabel описывает, чем и по какому набору точек мерили.
// У Cloudflare набор не показывается: там всегда один узел — ближайший
// edge, и упоминание набора только сбивало бы с толку.
func SpeedMethodLabel(method, set string) string {
	if method == MethodCloudflare {
		return MethodTitle(method)
	}
	if set == "" {
		set = "default"
	}
	return MethodTitle(method) + " · nodes: " + set
}

func (n SpeedNode) Details() string {
	id := n.ID
	if id != "" {
		id = "#" + id
	}
	return JoinNonEmpty(" · ", n.Requested, id, n.Sponsor, "payload "+HumanBytes(uint64(n.DownBytes+n.UploadBytes)))
}

func capability(known, ok bool) string {
	if !known {
		return "unknown"
	}
	return yesNo(ok)
}
func familyStatus(skipped, ok bool) string {
	if skipped {
		return "skipped"
	}
	if ok {
		return "online"
	}
	return "offline"
}
func (s StackInfo) bbrStatus() string {
	switch {
	case s.BBRActive:
		return "active"
	case s.BBR:
		return "available"
	case len(s.CCAvail) > 0:
		return "unavailable"
	default:
		return "unknown"
	}
}

func (s TransferStats) detail() string {
	if s.Streams == 0 {
		return ""
	}
	cv := "n/a"
	if s.Variation != nil {
		cv = fmt.Sprintf("%.1f%%", *s.Variation)
	}
	return fmt.Sprintf("%d streams · CV %s · TCP idle/load %s / %s", s.Streams, cv, Latency(s.IdleMs), Latency(s.LoadedMs))
}

func (l LatencyResult) stats() string {
	jitter := "-"
	if len(l.Samples) > 1 {
		jitter = fmt.Sprintf("%.2f ms", l.JitterMs)
	}
	return fmt.Sprintf("min/max %s / %s · jitter %s · DNS %.2f ms", Latency(l.MinMs), Latency(l.MaxMs), jitter, l.DNSMs)
}
func (m MemBench) stats() string {
	note := fmt.Sprintf("Range (write/read/copy) %.2f / %.2f / %.2f GiB/s", m.WriteSpread, m.ReadSpread, m.CopySpread)
	if m.CacheBytes > 0 {
		note += " · CPU cache " + HumanBytes(m.CacheBytes)
		if m.BufferBytes <= m.CacheBytes || uint64(m.ChaseBytes) <= m.CacheBytes {
			note += " · working set may fit in cache"
		}
	}
	return note
}
func (c CPUBench) stats() string {
	s := fmt.Sprintf("Score %s · median of 3 · efficiency %.1f%%", c.Version, c.Efficiency)
	if c.Quota > 0 {
		s += fmt.Sprintf(" · quota %.2f CPUs", c.Quota)
	}
	if c.Steal != nil {
		s += fmt.Sprintf(" · system steal %.2f%%", *c.Steal)
	}
	return s
}
func ioStats(iops, p50, p95 float64) string {
	return fmt.Sprintf("%.0f IOPS · p50/p95 %.2f / %.2f us", iops, p50, p95)
}
