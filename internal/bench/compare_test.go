package bench

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scan(level int, states map[string]State) *Report {
	r := &Report{Metadata: Metadata{SchemaVersion: SchemaVersion, Hostname: "node-1", Benchmark: "cis-2.0",
		BenchmarkVersion: "2.0.0", Level: level, YBVersion: "2026.1.3.2-b1",
		Policy: &PolicyInfo{Source: DefaultPolicySource}}}
	for _, id := range []string{"1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7"} {
		if s, ok := states[id]; ok {
			r.Results = append(r.Results, Result{ID: id, Text: "check " + id, Level: 1, State: s})
		}
	}
	r.Tally()
	return r
}

func TestCompare(t *testing.T) {
	base := scan(2, map[string]State{"1.1": Fail, "1.2": Pass, "1.3": Pass, "1.4": Info, "1.5": Skip, "1.6": Warn, "1.7": Fail})
	cur := scan(2, map[string]State{"1.1": Pass, "1.2": Fail, "1.3": Pass, "1.4": Warn, "1.5": Pass, "1.6": Info /* 1.7 not run */, "1.8": Pass})
	cur.Results = append(cur.Results, Result{ID: "1.8", Text: "check 1.8", Level: 1, State: Pass})
	cur.Compare(base, "base.json")

	c := cur.Comparison
	if c.Regressed != 2 || c.Improved != 2 || c.Unchanged != 1 {
		t.Fatalf("regressed %d, improved %d, unchanged %d; want 2, 2, 1", c.Regressed, c.Improved, c.Unchanged)
	}
	// Regressions first, then improvements, the rest last; file order within a kind.
	want := []Change{
		{ID: "1.2", Text: "check 1.2", Kind: Regressed, Was: Pass, Now: Fail},
		{ID: "1.4", Text: "check 1.4", Kind: Regressed, Was: Info, Now: Warn},
		{ID: "1.1", Text: "check 1.1", Kind: Improved, Was: Fail, Now: Pass},
		{ID: "1.6", Text: "check 1.6", Kind: Improved, Was: Warn, Now: Info},
		{ID: "1.5", Text: "check 1.5", Kind: Other, Was: Skip, Now: Pass}, // SKIP was not a verdict
		{ID: "1.8", Text: "check 1.8", Kind: Added, Now: Pass},
		{ID: "1.7", Text: "check 1.7", Kind: Removed, Was: Fail},
	}
	if len(c.Changes) != len(want) {
		t.Fatalf("changes = %+v", c.Changes)
	}
	for i, w := range want {
		if c.Changes[i] != w {
			t.Errorf("change %d = %+v, want %+v", i, c.Changes[i], w)
		}
	}
	// Results carry the earlier state only where it differs.
	prev := map[string]State{}
	for _, r := range cur.Results {
		prev[r.ID] = r.Previous
	}
	if prev["1.1"] != Fail || prev["1.3"] != "" || prev["1.8"] != "" {
		t.Errorf("previous states = %v", prev)
	}
	if len(c.Warnings) != 0 {
		t.Errorf("same node, policy and profile, but warnings = %v", c.Warnings)
	}
	if c.Baseline.File != "base.json" || c.Baseline.Totals.Fail != 2 || c.Baseline.Totals.Profiles != nil {
		t.Errorf("baseline = %+v", c.Baseline)
	}
}

// A change only means something when the two scans judged the same node by
// the same rules. Anything else is said in a warning.
func TestCompareWarnings(t *testing.T) {
	cases := []struct {
		name   string
		change func(base *Report)
		want   string // "" = no warning
	}{
		{"identical", func(*Report) {}, ""},
		{"other node", func(b *Report) { b.Metadata.Hostname = "node-2" }, "another node (node-2)"},
		{"other level", func(b *Report) { b.Metadata.Level = 1 }, "profile Level 1, this scan Level 2"},
		{"other benchmark", func(b *Report) { b.Metadata.BenchmarkVersion = "1.0.0" }, "another benchmark"},
		{"other version", func(b *Report) { b.Metadata.YBVersion = "2025.2.1.0-b7" }, "YugabyteDB was 2025.2.1.0-b7"},
		{"report from before policies were recorded", func(b *Report) { b.Metadata.Policy = nil }, "does not record its policy"},
		{"other policy", func(b *Report) {
			b.Metadata.Policy = &PolicyInfo{Source: "p.yaml", SHA256: "aa", Overrides: []PolicyOverride{{Key: "k", Default: "a", Value: "b"}}}
		}, "different policy"},
		{"policy file that restates the defaults", func(b *Report) {
			b.Metadata.Policy = &PolicyInfo{Source: "p.yaml", SHA256: "aa"}
		}, ""},
		{"other definitions", func(b *Report) { b.Metadata.Policy = &PolicyInfo{Source: "default", Definitions: "/opt/cfg"} }, "different policy"},
	}
	for _, c := range cases {
		base, cur := scan(2, map[string]State{"1.1": Pass}), scan(2, map[string]State{"1.1": Pass})
		c.change(base)
		cur.Compare(base, "base.json")
		got := strings.Join(cur.Comparison.Warnings, "; ")
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: warnings = %q, want %q", c.name, got, c.want)
		}
	}
}

// Changed credentials are recorded without their values, so two such
// policies cannot be shown to be equal.
func TestSamePolicyWithRedactedValues(t *testing.T) {
	o := []PolicyOverride{{Key: "ysql_default_credentials", Default: redacted, Value: redacted}}
	a, b := &PolicyInfo{Source: "a.yaml", SHA256: "aa", Overrides: o}, &PolicyInfo{Source: "b.yaml", SHA256: "bb", Overrides: o}
	if samePolicy(a, b) {
		t.Error("two files that change credentials were treated as the same policy")
	}
	if !samePolicy(a, a) {
		t.Error("the same file was treated as a different policy")
	}
}

func TestLoadBaseline(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good, err := json.Marshal(scan(2, map[string]State{"1.1": Pass}))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := LoadBaseline(write("good.json", string(good))); err != nil || len(r.Results) != 1 {
		t.Fatalf("good baseline: %v", err)
	}
	for name, c := range map[string]struct{ content, want string }{
		"html.json":   {"<!doctype html>", "not a yuga-bench JSON report"},
		"other.json":  {`{"foo": 1}`, "--format json"},
		"future.json": {`{"metadata":{"schema_version":"99"},"results":[{"id":"1.1"}]}`, "schema version 99"},
	} {
		if _, err := LoadBaseline(write(name, c.content)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want %q", name, err, c.want)
		}
	}
	if _, err := LoadBaseline(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("missing baseline accepted")
	}
}
