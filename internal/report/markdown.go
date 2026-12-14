package report

// markdown.go — экспорт отчёта в Markdown (флаг -md). Формат рассчитан на
// вставку в форум или тикет: таблицы вместо ANSI-рамки, без цветов.
// Значения форматируются теми же функциями из format.go, что и текстовый
// вывод, поэтому расхождений между форматами быть не может.

import (
	"fmt"
	"github.com/Zagorsky17/ServerOk/internal/ui"
	"strings"
)

// WriteMarkdown сохраняет отчёт в Markdown.
func WriteMarkdown(r *Report, path string) error {
	return writePrivate(path, []byte(Markdown(r)))
}

// Markdown собирает весь отчёт в одну строку Markdown.
// Секции печатаются только если соответствующий тест выполнялся (указатель
// в модели не nil).
func Markdown(r *Report) string {
	var b strings.Builder
	mdf(&b, "# ServerOk report\n\n")
	mdf(&b, "*Generated %s with ServerOk %s*\n\n", r.Generated.Format("2006-01-02 15:04:05 MST"), r.Version)

	if r.Profile != "" {
		mdf(&b, "Profile %s\n\n", r.Profile)
	}
	if s := r.System; s != nil {
		b.WriteString("## System\n\n| Field | Value |\n|---|---|\n")
		// Поля, которых нет на этой платформе (кэш CPU на macOS, congestion
		// control вне Linux), пропускаются, а не печатаются пустой строкой
		// таблицы.
		row := func(k, v string) {
			if strings.TrimSpace(v) != "" {
				mdf(&b, "| %s | %s |\n", k, v)
			}
		}
		row("CPU Model", s.CPUModel)
		row("CPU Cores", fmt.Sprintf("%d @ %.0f MHz", s.CPUCores, s.CPUFreqMHz))
		row("CPU Cache", s.CPUCache)
		row("Hardware AES", capability(s.FlagsKnown, s.AESNI))
		row("VM-x/AMD-V", capability(s.FlagsKnown, s.VirtExt))
		row("Total Disk", UsedOf(s.DiskTotal, s.DiskUsed))
		row("Total RAM", UsedOf(s.RAMTotal, s.RAMUsed))
		row("Total Swap", UsedOf(s.SwapTotal, s.SwapUsed))
		row("Uptime", Uptime(s.UptimeSec))
		row("Load Average", fmt.Sprintf("%.2f, %.2f, %.2f", s.LoadAvg[0], s.LoadAvg[1], s.LoadAvg[2]))
		row("OS", s.OS)
		row("Arch", JoinNonEmpty(" ", s.Arch, s.ArchBits))
		row("Kernel", s.Kernel)
		row("TCP CC", s.TCPCongestion)
		row("Virtualization", s.Virtualization)
		row("IPv4 / IPv6", yesNo(s.IPv4Online)+" / "+familyStatus(s.IPv6Skipped, s.IPv6Online))
		row("Organization", s.Org)
		row("Location", s.Location)
		row("Region", s.Region)
		b.WriteString("\n")
	}

	if c := r.CPU; c != nil {
		b.WriteString("## CPU benchmark\n\n| Workload | Single-thread | Multi-thread |\n|---|---|---|\n")
		for _, w := range c.Workloads {
			mdf(&b, "| %s | %.2f %s | %.2f %s |\n", w.Name, w.Single, w.Unit, w.Multi, w.Unit)
		}
		mdf(&b, "| **Score** | **%.0f pts** | **%.0f pts** |\n\n", c.Score.Single, c.Score.Multi)
		mdf(&b, "%s\n\n", c.stats())
	}

	if m := r.Memory; m != nil {
		b.WriteString("## Memory\n\n| Metric | Value |\n|---|---|\n")
		mdf(&b, "| Write | %.2f GiB/s |\n| Read | %.2f GiB/s |\n| Copy | %.2f GiB/s |\n| Random access | %.1f ns |\n\n",
			m.WriteGBs, m.ReadGBs, m.CopyGBs, m.LatencyNs)
		mdf(&b, "%s\n\n", m.stats())
	}

	if d := r.Disk; d != nil {
		b.WriteString("## Disk I/O\n\n| Run | Speed |\n|---|---|\n")
		mdf(&b, "| Directory | %s (%s) |\n| Size | %s |\n| Sync | %s |\n", d.Path, d.Filesystem, HumanBytes(d.TestSize), d.Sync)
		for i, v := range d.Runs {
			mdf(&b, "| %s run | %s |\n", ordinal(i+1), MBs(v))
		}
		if len(d.Runs) > 0 {
			mdf(&b, "| Median | %s |\n| Max − min | %s |\n", MBs(d.Median), MBs(d.Spread))
		}
		if d.ReadMiB > 0 {
			mdf(&b, "| Sequential read | %s (%s) |\n", MBs(d.ReadMiB), d.CacheMode)
		}
		if d.RandReadIOPS > 0 {
			mdf(&b, "| 4K random read | %s |\n", ioStats(d.RandReadIOPS, d.ReadP50, d.ReadP95))
		}
		if d.RandWrIOPS > 0 {
			mdf(&b, "| 4K random write | %s |\n", ioStats(d.RandWrIOPS, d.WriteP50, d.WriteP95))
		}
		b.WriteString("\n")
	}

	if s := r.Speedtest; s != nil {
		b.WriteString("## Speedtest\n\n")
		mdf(&b, "Method: %s\n\n", SpeedMethodLabel(s.Method, s.Set))
		b.WriteString("| Node | Upload | Download | Latency |\n|---|---|---|---|\n")
		for _, n := range s.Nodes {
			name := n.Name + " · " + n.Details()
			if n.Failed {
				mdf(&b, "| %s | Failed | %s | |\n", name, n.Err)
				continue
			}
			mdf(&b, "| %s | %s | %s | %s |\n", name, Speed(n.UploadMbps), Speed(n.DownMbps), Latency(n.LatencyMs))
			if n.Up.Streams > 0 {
				mdf(&b, "| Statistics | %s | %s | |\n", n.Up.detail(), n.Down.detail())
			}
		}
		b.WriteString("\n")
	}

	if i := r.IP; i != nil {
		b.WriteString("## IP information\n\n| Field | Value |\n|---|---|\n")
		if g := i.IPv4; g != nil {
			mdf(&b, "| IPv4 | %s |\n| ASN | %s |\n| Location | %s |\n| IP type | %s |\n",
				g.IP, JoinNonEmpty(" ", g.ASN, g.ASName), JoinNonEmpty(", ", g.City, g.Region, g.Country), ipType(g))
		}
		if g := i.IPv6; g != nil {
			mdf(&b, "| IPv6 | %s |\n", g.IP)
		}
		if d := i.RDAP; d != nil {
			mdf(&b, "| Network | %s |\n| CIDR | %s |\n| Registry | %s |\n| Registered | %s |\n",
				d.Name, strings.Join(d.CIDR, ", "), d.Registry, d.Registered)
			for _, e := range d.Entities {
				mdf(&b, "| %s | %s |\n", strings.Join(e.Roles, "/"), JoinNonEmpty(" · ", e.Name, e.Handle, e.Country))
			}
			if d.Abuse != nil {
				mdf(&b, "| Abuse contact | %s |\n", JoinNonEmpty(" · ", d.Abuse.Name, d.Abuse.Email, d.Abuse.Phone))
			}
		}
		b.WriteString("\n")
	}

	if bl := r.Blacklist; bl != nil {
		if bl.Checked == 0 {
			b.WriteString("## IP reputation\n\nNo verified DNSBL results.\n\n")
		} else {
			mdf(&b, "## IP reputation\n\nListed on **%d of %d** DNSBLs.\n\n", bl.ListedCount, bl.Checked)
		}
		b.WriteString("| Zone | Status | Code |\n|---|---|---|\n")
		for _, e := range bl.Entries {
			mdf(&b, "| %s | %s | %s |\n", e.Zone, e.Status, e.Code)
		}
		b.WriteString("\n")
	}

	if u := r.Unblock; u != nil {
		b.WriteString("## Service availability\n\n| Service | Status | Region |\n|---|---|---|\n")
		for _, it := range u.Items {
			mdf(&b, "| %s | %s | %s |\n", it.Service, it.Status, JoinNonEmpty(" ", it.Region, it.Detail))
		}
		b.WriteString("\n")
	}

	if bk := r.Blocking; bk != nil {
		b.WriteString("## Service blocking\n\n| Service | Endpoint | Status | Detail |\n|---|---|---|---|\n")
		for _, s := range bk.Services {
			mdf(&b, "| **%s** | | **%s** | |\n", s.Name, s.Status)
			for _, p := range s.Probes {
				mdf(&b, "| | %s | %s | %s |\n", p.Host, p.Status, p.Detail)
			}
		}
		b.WriteString("\n")
	}

	if n := r.Network; n != nil {
		if len(n.Latency) > 0 {
			b.WriteString("## Latency\n\n| Anchor | Median RTT | Method | Loss | Details |\n|---|---|---|---|---|\n")
			for _, l := range n.Latency {
				v := Latency(l.RTTMs)
				details := l.stats()
				if l.Err != "" {
					v = "unreachable"
					details = l.Err
				}
				mdf(&b, "| %s | %s | %s | %.0f%% | %s |\n", l.Name, v, l.Method, l.LossPc, details)
			}
			b.WriteString("\n")
		}
		if len(n.Ports) > 0 {
			b.WriteString("## Outbound ports\n\n| Port | Service | Status |\n|---|---|---|\n")
			for _, p := range n.Ports {
				mdf(&b, "| %d | %s | %s |\n", p.Port, p.Service, p.Status)
			}
			b.WriteString("\n")
		}
		if s := n.Stack; s != nil {
			b.WriteString("## Network stack\n\n| Field | Value |\n|---|---|\n")
			mdf(&b, "| IPv4 / IPv6 | %s / %s |\n| Interface MTU | %d |\n| Congestion control | %s |\n| BBR | %s |\n| Public resolver | %s |\n\n",
				yesNo(s.IPv4), familyStatus(s.IPv6Skipped, s.IPv6), s.MTU, s.CCCurrent, s.bbrStatus(), JoinNonEmpty(" ", s.ResolverIP, s.ResolverCC))
		}
		for _, t := range n.Traces {
			mdf(&b, "## Traceroute — %s\n\n", t.Target)
			if t.Note != "" {
				mdf(&b, "*%s*\n\n", t.Note)
			}
			if len(t.Hops) > 0 {
				b.WriteString("| # | IP | AS | RTT |\n|---|---|---|---|\n")
				for _, h := range t.Hops {
					ip := h.IP
					if ip == "" {
						ip = "*"
					}
					mdf(&b, "| %d | %s | %s | %s |\n", h.N, ip, JoinNonEmpty(" ", h.ASN, h.Org), Latency(h.RTTMs))
				}
				b.WriteString("\n")
			}
		}
	}

	if d := r.Domain; d != nil {
		b.WriteString("## Domain\n\n| Field | Value |\n|---|---|\n")
		row := func(k, v string) {
			if strings.TrimSpace(v) != "" {
				mdf(&b, "| %s | %s |\n", k, v)
			}
		}
		row("Domain", JoinNonEmpty(" / ", d.Domain, d.Unicode))
		if d.Available {
			row("Registration", "available")
		} else {
			row("Registration", "registered")
		}
		row("Registered", d.Registered)
		row("Expires", expiryPlain(d.Expires, d.ExpiresDays))
		row("Updated", d.Updated)
		if rg := d.Registrar; rg != nil {
			row("Registrar", JoinNonEmpty(" · ", rg.Name, rg.IANAID))
			row("Registrar URL", rg.URL)
			row("Abuse contact", JoinNonEmpty(" · ", rg.AbuseEmail, rg.AbusePhone))
		}
		row("Status", strings.Join(d.Status, ", "))
		row("Name servers", strings.Join(d.NameServers, ", "))
		row("DNSSEC", d.DNSSEC)
		for _, c := range d.Contacts {
			row(contactTitle(c.Role), JoinNonEmpty(" · ", c.Org, c.Name, c.Email, c.Web, c.Phone, JoinNonEmpty(", ", c.Location, c.Country)))
		}
		row("Sources", strings.Join(d.Sources, ", "))
		b.WriteString("\n")
		if dns := d.DNS; dns != nil {
			b.WriteString("### DNS records\n\n| Type | Value |\n|---|---|\n")
			row("CNAME", dns.CNAME)
			row("A", strings.Join(dns.A, ", "))
			row("AAAA", strings.Join(dns.AAAA, ", "))
			row("NS", strings.Join(dns.NS, ", "))
			row("MX", strings.Join(dns.MX, ", "))
			row("TXT", strings.Join(dns.TXT, ", "))
			row("Resolver", dns.Err)
			b.WriteString("\n")
		}
		if raw := strings.TrimSpace(d.Raw); raw != "" {
			// Сырая запись — в блоке кода: в ней есть символы, которые
			// Markdown иначе истолкует как разметку.
			b.WriteString("### Raw WHOIS record\n\n")
			for _, line := range strings.Split(raw, "\n") {
				fmt.Fprintf(&b, "    %s\n", ui.Clean(line))
			}
			b.WriteString("\n")
		}
	}

	if len(r.Skipped) > 0 {
		b.WriteString("## Skipped\n\n")
		for _, f := range r.Skipped {
			mdf(&b, "- **%s**: %s\n", f.Test, f.Reason)
		}
		b.WriteString("\n")
	}
	if len(r.Failures) > 0 {
		b.WriteString("## Notes\n\n")
		for _, f := range r.Failures {
			mdf(&b, "- **%s**: %s\n", f.Test, f.Reason)
		}
	}
	return b.String()
}

// yesNo и ipType — короткие переводы булевых полей модели в
// текст таблицы (в Markdown нет цвета, поэтому ✓/✗ заменяются словами).
func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func expiryPlain(date string, days int) string {
	switch {
	case date == "" || days == 0:
		return date
	case days < 0:
		return fmt.Sprintf("%s (expired %d days ago)", date, -days)
	}
	return fmt.Sprintf("%s (in %d days)", date, days)
}

func ipType(g *Geo) string {
	var flags []string
	if g.Hosting {
		flags = append(flags, "hosting")
	}
	if g.Proxy {
		flags = append(flags, "proxy")
	}
	if g.Mobile {
		flags = append(flags, "mobile")
	}
	if len(flags) == 0 {
		return "residential/unclassified"
	}
	return strings.Join(flags, ", ")
}

var markdownEscape = strings.NewReplacer("\\", "\\\\", "|", "\\|", "<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]", "*", "\\*", "_", "\\_", "`", "\\`")

func mdf(b *strings.Builder, format string, args ...any) {
	for i, v := range args {
		if s, ok := v.(string); ok {
			args[i] = markdownEscape.Replace(ui.Clean(s))
		}
	}
	fmt.Fprintf(b, format, args...)
}
