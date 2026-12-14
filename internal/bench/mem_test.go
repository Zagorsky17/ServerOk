package bench

import (
	"context"
	"testing"
)

func TestBufferSize(t *testing.T) {
	for _, tc := range []struct{ free, want uint64 }{{0, 0}, {70, 0}, {80, 8}, {100, 18}, {256, 64}, {8192, 512}} {
		if got := bufferSize(tc.free << 20); got != tc.want<<20 {
			t.Errorf("%d: got %d", tc.free, got)
		}
	}
}

func TestWarmupMedianAndCancel(t *testing.T) {
	i := 0
	m, d := sampleMemory(t.Context(), func() float64 { i++; return []float64{0, 99, 1, 7, 3}[i] })
	if m != 3 || d != 6 {
		t.Fatal(m, d)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if pointerChase(ctx, 1024, 100) != 0 {
		t.Fatal("cancel")
	}
}
