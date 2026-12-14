package netcheck

import (
	"github.com/Zagorsky17/ServerOk/internal/report"
	"testing"
)

func TestLatencyStats(t *testing.T) {
	r := report.LatencyResult{Samples: []float64{1, 5, 3}, Err: "timeout"}
	summarizeLatency(&r, 4)
	if r.MinMs != 1 || r.RTTMs != 3 || r.MaxMs != 5 || r.JitterMs != 3 || r.LossPc != 25 || r.Err != "" || r.Samples[1] != 5 {
		t.Fatal(r)
	}
}
