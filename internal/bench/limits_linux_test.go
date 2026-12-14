package bench

import (
	"os"
	"testing"
)

func TestMemoryLimit(t *testing.T) {
	dir := t.TempDir()
	for file, val := range map[string]string{"memory.max": "256", "memory.current": "200"} {
		if err := os.WriteFile(dir+"/"+file, []byte(val), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if n := memoryLimit(dir, 4096, "0::/child"); n != 56 {
		t.Fatal(n)
	}
}
