package report

import (
	"github.com/Zagorsky17/ServerOk/internal/ui"
	"os"
	"strings"
	"testing"
)

func TestPrivateReports(t *testing.T) {
	p := t.TempDir() + "/output"
	for _, save := range []func(*Report, string) error{WriteJSON, WriteMarkdown} {
		if err := save(&Report{}, p); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatal(st, err)
		}
		link := p + ".link"
		if err := os.Symlink(p, link); err != nil {
			t.Fatal(err)
		}
		if save(&Report{}, link) == nil {
			t.Fatal("followed symlink")
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}
func TestExternalText(t *testing.T) {
	s := "a|b\n\x1b[2J\u202e"
	if strings.ContainsAny(ui.Clean(s), "\x1b\n\u202e") {
		t.Error("terminal control")
	}
	md := Markdown(&Report{Domain: &DomainInfo{Domain: s}})
	if !strings.Contains(md, "a\\|b") || strings.Contains(md, "\x1b") {
		t.Error(md)
	}
}
