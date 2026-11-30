package e2e

import (
	"os"
	"strings"
	"testing"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

func TestNewestTag(t *testing.T) {
	tags := []string{"2025.2.9.0-b87", "2025.2.9.1-b3", "2025.2.9.1-b3-x86_64", "2025.2.10.0-b1-aarch64",
		"2025.2.8.1-b8", "2025.20.1.0-b1", "latest", "2025.2.9.1-b12"}
	if got := NewestTag(tags, "2025.2"); got != "2025.2.9.1-b12" {
		t.Fatalf("got %s", got)
	}
	if got := NewestTag(tags, "2026.2"); got != "" {
		t.Fatalf("unpublished series should resolve to nothing, got %s", got)
	}
}

func report(version string, states map[string]bench.State) *bench.Report {
	r := &bench.Report{Metadata: bench.Metadata{YBVersion: version, Benchmark: "cis-2.0",
		SchemaVersion: bench.SchemaVersion, Roles: []string{"master", "tserver"},
		Connections: []string{"ysql user=yugabyte", "ycql user="}}}
	for id, s := range states {
		r.Results = append(r.Results, bench.Result{ID: id, Text: "t" + id, State: s})
	}
	return r
}

func TestVerify(t *testing.T) {
	r := report("2025.2.9.1-b3", map[string]bench.State{"1.1": bench.Info, "5.6": bench.Fail})
	if p := Verify(r, "2025.2", 2); len(p) != 0 {
		t.Fatalf("unexpected problems: %v", p)
	}
	r.Results = append(r.Results, bench.Result{ID: "3.1.1", State: bench.Warn, Reason: "could not evaluate: YSQL unavailable"})
	r.Metadata.Connections = r.Metadata.Connections[:1]
	p := Verify(r, "2026.1", 3)
	if len(p) != 3 {
		t.Fatalf("want series, connection and evidence problems, got %v", p)
	}
}

func TestAssert(t *testing.T) {
	r := report("2026.1.3.1-b6", map[string]bench.State{"1.2": bench.Warn, "5.6": bench.Pass})
	for i := range r.Results {
		r.Results[i].Scored = r.Results[i].ID == "5.6"
	}
	if p := Assert(r, true, true); len(p) != 0 {
		t.Fatalf("manual WARN is allowed: %v", p)
	}
	r.Results = append(r.Results, bench.Result{ID: "5.9", Scored: true, State: bench.Warn},
		bench.Result{ID: "5.2", Scored: false, State: bench.Fail})
	if p := Assert(r, true, true); len(p) != 2 {
		t.Fatalf("want automated WARN and manual FAIL reported, got %v", p)
	}
}

func TestConsistency(t *testing.T) {
	a := report("2025.2.9.1-b3", map[string]bench.State{"5.6": bench.Fail, "1.5": bench.Pass, "1.2": bench.Warn})
	b := report("2026.1.3.1-b6", map[string]bench.State{"5.6": bench.Fail, "1.5": bench.Fail, "1.2": bench.Info})
	reports := map[string]*bench.Report{"a": a, "b": b}
	hard, expected, soft := Consistency(reports, nil)
	if len(hard) != 1 || !strings.HasPrefix(hard[0], "1.5:") || len(expected) != 0 {
		t.Fatalf("hard: %v expected: %v", hard, expected)
	}
	if len(soft) != 1 || !strings.HasPrefix(soft[0], "1.2:") {
		t.Fatalf("soft: %v", soft)
	}
	// Per-family profiles that disagree on 1.5 make the difference expected.
	ps := ProfileSet{
		BuildProfile("2025", []string{"2025"}, map[string]*bench.Report{"a": a}),
		BuildProfile("2026", []string{"2026"}, map[string]*bench.Report{"b": b}),
	}
	hard, expected, _ = Consistency(reports, ps)
	if len(hard) != 0 || len(expected) != 1 {
		t.Fatalf("with profiles: hard %v expected %v", hard, expected)
	}
	// Two series of the same family must agree: 2026.2 vs 2026.1 on one profile.
	c := report("2026.2.0.0-b1", map[string]bench.State{"5.6": bench.Fail, "1.5": bench.Pass, "1.2": bench.Info})
	hard, _, _ = Consistency(map[string]*bench.Report{"b": b, "c": c}, ps)
	if len(hard) != 1 {
		t.Fatalf("same-family difference must be hard: %v", hard)
	}
}

func TestProfileSelection(t *testing.T) {
	ps := ProfileSet{{AppliesTo: []string{"2026"}}, {AppliesTo: []string{"2025"}}, {AppliesTo: []string{"2026.2"}}}
	cases := map[string]int{"2026.1": 0, "2025.2": 1, "2026.2": 2, "2024.2": -1, "20261.1": -1}
	for series, want := range cases {
		got := ps.For(series)
		if want < 0 {
			if got != nil {
				t.Errorf("%s: want no profile", series)
			}
			continue
		}
		if got != ps[want] {
			t.Errorf("%s: wrong profile %v", series, got)
		}
	}
}

func TestProfileRoundTrip(t *testing.T) {
	a := report("2025.2.9.1-b3", map[string]bench.State{"3.1.10": bench.Fail, "3.1.9": bench.Pass, "1.7": bench.Fail})
	b := report("2025.2.9.0-b87", map[string]bench.State{"3.1.10": bench.Fail, "3.1.9": bench.Pass, "1.7": bench.Warn})
	p := BuildProfile("test", []string{"2025"}, map[string]*bench.Report{"a": a, "b": b})
	if u := p.Unstable(); len(u) != 1 || u[0] != "1.7" {
		t.Fatalf("unstable: %v", u)
	}
	data, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Index(s, `"3.1.9"`) > strings.Index(s, `"3.1.10"`) {
		t.Fatalf("ids not in benchmark order:\n%s", s)
	}
	if !strings.Contains(s, `"1.7": [FAIL, WARN]  # varied across runs`) || !strings.Contains(s, "applies_to: [\"2025\"]") {
		t.Fatalf("unexpected rendering:\n%s", s)
	}
	dir := t.TempDir()
	if err := writeFile(dir+"/p-2025.yaml", data); err != nil {
		t.Fatal(err)
	}
	set, err := LoadProfiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	loaded := set.For("2025.2")
	if loaded == nil {
		t.Fatal("profile not selected for 2025.2")
	}
	if probs := loaded.Check(a); len(probs) != 0 {
		t.Fatalf("source report should match: %v", probs)
	}
	c := report("2025.2.9.2-b1", map[string]bench.State{"3.1.10": bench.Pass, "3.1.9": bench.Pass, "1.7": bench.Fail, "9.9": bench.Pass})
	if probs := loaded.Check(c); len(probs) != 2 {
		t.Fatalf("want deviation for 3.1.10 and unknown 9.9, got %v", probs)
	}
}

func writeFile(path string, data []byte) error { return os.WriteFile(path, data, 0o644) }
