package checks

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/yugabyte/yuga-bench/cfg"
	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/report"
)

// TestWriteSampleReport regenerates docs/sample-report.html from the
// "default install" scenario:  YUGA_BENCH_SAMPLE=1 go test ./internal/checks -run Sample
func TestWriteSampleReport(t *testing.T) {
	if os.Getenv("YUGA_BENCH_SAMPLE") == "" {
		t.Skip("set YUGA_BENCH_SAMPLE=1 to regenerate docs/sample-report.html")
	}
	env := defaults().env(t)
	c, _ := bench.LoadConfig(cfg.FS)
	b, _ := bench.Load(cfg.FS, c, "cis-2.0")
	rep := &bench.Report{
		Metadata: bench.Metadata{Tool: "yuga-bench", ToolVersion: "sample", SchemaVersion: bench.SchemaVersion,
			Benchmark: b.ID, BenchmarkVersion: b.Controls.Version, BenchmarkTitle: b.Controls.Title,
			Hostname: "yb-node-1 (sample data)", Roles: []string{"master", "tserver"}, YBVersion: env.Node.Version,
			Level: 2, StartedAt: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC),
			Policy: &bench.PolicyInfo{Source: bench.DefaultPolicySource}},
		Results: Run(context.Background(), env, b.Controls, Filter{Level: 2}),
		Extras:  RunExtras(context.Background(), env, b.Extras, Filter{Level: 2}),
	}
	rep.Tally()
	var buf bytes.Buffer
	if err := report.HTML(&buf, rep); err != nil {
		t.Fatal(err)
	}
	// The scenario lives under t.TempDir(); strip that prefix so the published
	// sample shows host paths (/opt/yb/...) rather than this machine's temp dir.
	tmp := regexp.MustCompile(regexp.QuoteMeta(filepath.Dir(t.TempDir())) + `/[0-9]+`)
	if err := os.WriteFile("../../docs/sample-report.html", tmp.ReplaceAll(buf.Bytes(), nil), 0o644); err != nil { //nolint:gosec // G306: a public doc
		t.Fatal(err)
	}
}
