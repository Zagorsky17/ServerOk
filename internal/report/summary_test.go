package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Zagorsky17/ServerOk/internal/ui"
)

func TestSummaryPrivacy(t *testing.T) {
	var b bytes.Buffer
	old := ui.Out
	defer func() { ui.Out = old }()
	ui.Out = &b
	PrintSummary(&Report{
		Failures: []Failure{{Test: "PRIVATE", Reason: "PRIVATE"}},
		Disk:     &DiskIO{Path: "PRIVATE", Runs: []float64{12}, Median: 12},
		Speedtest: &Speedtest{Nodes: []SpeedNode{
			{Name: "PRIVATE", Sponsor: "PRIVATE", DownMbps: 5},
			{Requested: "PRIVATE", Failed: true},
		}},
		Domain: &DomainInfo{Domain: "PRIVATE"},
	}, true)
	if strings.Contains(b.String(), "PRIVATE") || !strings.Contains(b.String(), "12.0 MiB/s") {
		t.Fatal(b.String())
	}
	if Truncate("x", -1) != "" {
		t.Fatal("negative width")
	}
	if probePath(BlockProbe{Stage: "tls"}) != "+>+>!" {
		t.Fatal("path")
	}
}

func TestSpeedSummaryLayout(t *testing.T) {
	old, width, color := ui.Out, ui.Width, ui.ColorEnabled()
	defer func() {
		ui.Out, ui.Width = old, width
		ui.SetColor(color)
		ui.SetASCII(false)
	}()
	r := &Report{Tests: []string{"speedtest"}, Speedtest: &Speedtest{Nodes: []SpeedNode{
		{Name: "London, United Kingdom", DownMbps: 838.63, UploadMbps: 578.79},
		{Name: "Amsterdam, Netherlands", DownMbps: 872.80, UploadMbps: 909.08},
		{Requested: "Paris, FR", Failed: true},
		{Name: "Frankfurt am Main, Germany", DownMbps: 12, UploadMbps: 34},
		{Name: "Bad\x1b[2J\nname", Failed: true},
	}}}
	for _, w := range []int{40, 64, 65, 80, 120} {
		for _, ascii := range []bool{false, true} {
			var b bytes.Buffer
			ui.Out, ui.Width = &b, w
			ui.SetASCII(ascii)
			ui.SetColor(!ascii)
			PrintSummary(r, false)
			got := ui.Strip(b.String())
			if !strings.Contains(got, "578.79 Mbps\n\n  2 Amsterdam, Netherlands") || strings.Contains(got, "\n\n\n") {
				t.Fatalf("expected a single blank line between servers:\n%s", got)
			}
			if strings.Contains(b.String(), "\x1b[2J") || !strings.Contains(got, "Bad [2J name failed") ||
				!strings.Contains(got, "Paris, FR failed") || !strings.Contains(got, "Frankfurt am Main, Germany") {
				t.Fatal(b.String())
			}
			for _, line := range strings.Split(got, "\n") {
				if len([]rune(line)) > w {
					t.Fatalf("width %d: %s", w, line)
				}
			}
			for i, city := range []string{"London, United Kingdom", "Amsterdam, Netherlands"} {
				_, rest, found := strings.Cut(got, city)
				if w < 65 {
					rest = strings.TrimPrefix(rest, "\n")
				}
				down, up, _ := strings.Cut(rest, "\n")
				up, _, _ = strings.Cut(up, "\n")
				n := r.Speedtest.Nodes[i]
				if !found || !strings.HasPrefix(strings.TrimSpace(down), "down ") || !strings.HasSuffix(down, Speed(n.DownMbps)) ||
					!strings.HasPrefix(strings.TrimSpace(up), "up ") || !strings.HasSuffix(up, Speed(n.UploadMbps)) {
					t.Fatalf("width %d: %s", w, got)
				}
			}
		}
	}
}
