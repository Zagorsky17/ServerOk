package bench

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"testing"
)

func TestExactWrite(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "write")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := writeBlocks(t.Context(), f, make([]byte, 4096), 8195); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(f.Name())
	if err != nil || len(b) != 8195 || bytes.Equal(b[:4096], b[4096:8192]) {
		t.Fatal(len(b), err)
	}
}
func TestDiskChecks(t *testing.T) {
	if fitsDisk(1<<30, math.MaxUint64) || fitsDisk(minFreeSpace, 1) || !fitsDisk(minFreeSpace+1, 1) {
		t.Fatal("reserve")
	}
	if median([]float64{2, 4, 3, 1}) != 2.5 {
		t.Fatal("median")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	_, err := Disk(ctx, dir, 8195, DiskOptions{Runs: 1}, func(string, ...any) { cancel() })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Disk(t.Context(), dir+"/missing", 8195, DiskOptions{Runs: 1}, func(string, ...any) {}); err == nil {
		t.Fatal("missing directory")
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestReadAfterWrite(t *testing.T) {
	dir := t.TempDir()
	d, err := Disk(t.Context(), dir, 8195, DiskOptions{Runs: 1, Read: true, RandomRead: true}, func(string, ...any) {})
	if err != nil || d.ReadMiB <= 0 || d.RandReadIOPS <= 0 || d.ReadP95 < d.ReadP50 || d.WriteP95 < d.WriteP50 {
		t.Fatal(d, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}
