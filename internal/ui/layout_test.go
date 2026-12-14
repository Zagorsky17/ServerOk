package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestLayout(t *testing.T) {
	old, w, colors, a, tty := Out, Width, colorEnabled, ascii, stdoutTTY
	defer func() { Out, Width, colorEnabled, ascii, stdoutTTY = old, w, colors, a, tty }()
	stdoutTTY = false
	if visibleLen("A界е́") != 4 {
		t.Fatal("cell width")
	}
	var b bytes.Buffer
	Out = &b
	for _, Width = range []int{40, 48, 60, 80, 100, 120} {
		for _, ascii = range []bool{false, true} {
			for _, colorEnabled = range []bool{true, false} {
				b.Reset()
				Menu(testItems(), strings.NewReader("q\n"))
				Blank()
				Header(strings.Repeat("硬件", 35))
				KV("System", strings.Repeat("тест é 界", 22))
				Row([]int{25, 24}, Green("CPU"), Bar(7, 10), Yellow(strings.Repeat("x", 130)))
				out := b.String()
				if !colorEnabled && strings.Contains(out, "\x1b") {
					t.Fatal("color")
				}
				for _, line := range strings.Split(out, "\n") {
					if visibleLen(line) > Width {
						t.Fatalf("%d: %s", Width, line)
					}
					if ascii && len([]rune(line)) != len(line) {
						t.Fatal(line)
					}
				}
			}
		}
	}
}
func TestProgress(t *testing.T) {
	old, tty := Out, stdoutTTY
	defer func() { Out, stdoutTTY = old, tty }()
	var b bytes.Buffer
	Out = &b
	stdoutTTY = true
	Statusf("first")
	Statusf("second")
	ClearStatus()
	if strings.Contains(b.String(), "second") || !strings.Contains(b.String(), "first") {
		t.Fatal(b.String())
	}
}

func TestSpark(t *testing.T) {
	if Spark([]float64{0, 3, 7}) != "▁▄█" || Spark(nil) != "-" {
		t.Fatal("spark")
	}
}
