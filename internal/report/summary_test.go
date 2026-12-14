package report

import (
	"bytes"
	"github.com/Zagorsky17/ServerOk/internal/ui"
	"strings"
	"testing"
)

func TestSummaryPrivacy(t *testing.T) {
	var b bytes.Buffer
	old := ui.Out
	defer func() { ui.Out = old }()
	ui.Out = &b
	PrintSummary(&Report{
		Failures:  []Failure{{Test: "PRIVATE", Reason: "PRIVATE"}},
		Disk:      &DiskIO{Path: "PRIVATE", Runs: []float64{12}, Median: 12},
		Speedtest: &Speedtest{Nodes: []SpeedNode{{Name: "PRIVATE", Sponsor: "PRIVATE", DownMbps: 5}}},
		Domain:    &DomainInfo{Domain: "PRIVATE"},
	})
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
