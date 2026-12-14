package runner

import (
	"context"
	"github.com/Zagorsky17/ServerOk/internal/report"
	"testing"
	"time"
)

func TestDeadlines(t *testing.T) {
	for _, cancelRun := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		if cancelRun {
			cancel()
		}
		rep := &report.Report{}
		Run(ctx, []Test{{ID: "test", Title: "Test", Run: func(c *Context) error { <-c.Done(); return nil }}}, rep, Options{Quiet: true, Timeout: time.Millisecond})
		cancel()
		if len(rep.Failures) != 1 || rep.TimedOut == cancelRun {
			t.Fatalf("%+v", rep)
		}
	}
}
