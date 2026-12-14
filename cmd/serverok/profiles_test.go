package main

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Zagorsky17/ServerOk/internal/report"
)

func TestProfileCLI(t *testing.T) {
	if os.Getenv("SERVEROK_TEST_CLI") == "1" {
		os.Args = append([]string{"serverok"}, flag.Args()...)
		flag.CommandLine = flag.NewFlagSet("serverok", flag.ExitOnError)
		main()
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"quick", "standard", "full"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "disk.json")
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestProfileCLI$", "--", "-profile", name, "-test", "disk", "-disk-size", "2M", "-disk-path", dir, "-quiet", "-json", path)
			cmd.Env = append(os.Environ(), "SERVEROK_TEST_CLI=1")
			if out, err := cmd.CombinedOutput(); err != nil || len(out) > 0 {
				t.Fatalf("%v %s", err, out)
			}
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var r report.Report
			if err := json.Unmarshal(b, &r); err != nil {
				t.Fatal(err)
			}
			d := r.Disk
			want := diskOptions(name)
			if r.Profile != name || len(r.Tests) != 1 || r.Tests[0] != "disk" || d == nil || d.TestSize != 2<<20 || len(d.Runs) != want.Runs || (d.RandWrIOPS == 0) != want.SkipRandom || (d.ReadMiB > 0) != want.Read || (d.RandReadIOPS > 0) != want.RandomRead {
				t.Fatal(string(b))
			}
			if files, e := os.ReadDir(dir); e != nil || len(files) != 1 {
				t.Fatal("temporary files", files, e)
			}
		})
	}
}
