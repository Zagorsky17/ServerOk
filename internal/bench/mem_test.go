package bench

import "testing"

func TestBufferSize(t *testing.T) {
	for _, tc := range []struct{ free, want uint64 }{{0, 0}, {70, 0}, {80, 8}, {100, 18}, {256, 64}, {8192, 512}} {
		if got := bufferSize(tc.free << 20); got != tc.want<<20 {
			t.Errorf("%d: got %d", tc.free, got)
		}
	}
}
