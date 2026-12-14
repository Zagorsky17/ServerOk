package bench

import (
	"runtime"
	"testing"
)

func TestCPUResults(t *testing.T) {
	old := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(old)
	r, err := CPU(t.Context(), 0.03, func(string, ...any) {})
	if err != nil || r.Threads > 2 || r.Threads < 1 || r.Version != "v2" || len(r.Workloads) != 4 || r.Efficiency != 100*r.Score.Scaling/float64(r.Threads) {
		t.Fatal(r, err)
	}
}
