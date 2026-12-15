package bench

import (
	"strings"
	"testing"
	"time"

	"github.com/yugabyte/yuga-bench/cfg"
)

func num(f float64) *float64 { return &f }

func TestEvaluateOps(t *testing.T) {
	p := Policy{"dest": []any{"stderr", "syslog"}, "max": 1440}
	cases := []struct {
		name string
		v    Value
		ti   TestItem
		want bool
	}{
		{"eq case-insensitive", Value{Set: true, Text: "ON"}, TestItem{Compare: &Compare{Op: "eq", Value: "on"}}, true},
		{"eq mismatch", Value{Set: true, Text: "off"}, TestItem{Compare: &Compare{Op: "eq", Value: "on"}}, false},
		{"noteq unset", Value{}, TestItem{Compare: &Compare{Op: "noteq", Value: "x"}}, true},
		{"in", Value{Set: true, Text: "mod"}, TestItem{Compare: &Compare{Op: "in", Value: []any{"ddl", "mod"}}}, true},
		{"notin", Value{Set: true, Text: "postgres"}, TestItem{Compare: &Compare{Op: "notin", Value: []any{"postgres"}}}, false},
		{"has all from policy", Value{Set: true, Text: "stderr,syslog,csvlog"}, TestItem{Compare: &Compare{Op: "has", Value: "${policy.dest}"}}, true},
		{"has missing one", Value{Set: true, Text: "stderr"}, TestItem{Compare: &Compare{Op: "has", Value: "${policy.dest}"}}, false},
		{"nothave", Value{Set: true, Text: "a, b"}, TestItem{Compare: &Compare{Op: "nothave", Value: "c"}}, true},
		{"regex", Value{Set: true, Text: "postgresql-%a.log"}, TestItem{Compare: &Compare{Op: "regex", Value: "%"}}, true},
		{"gt uses Num", Value{Set: true, Text: "1d", Num: num(1440)}, TestItem{Compare: &Compare{Op: "gt", Value: 0}}, true},
		{"lte policy", Value{Set: true, Text: "10d", Num: num(14400)}, TestItem{Compare: &Compare{Op: "lte", Value: "${policy.max}"}}, false},
		{"gt zero fails", Value{Set: true, Text: "0", Num: num(0)}, TestItem{Compare: &Compare{Op: "gt", Value: 0}}, false},
		{"unset fails eq", Value{}, TestItem{Compare: &Compare{Op: "eq", Value: "on"}}, false},
		{"set true", Value{Set: true, Text: "x"}, TestItem{Set: boolp(true)}, true},
		{"set false", Value{Set: true, Text: "x"}, TestItem{Set: boolp(false)}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tests := &Tests{TestItems: []TestItem{c.ti}}
			got, _, err := tests.Evaluate(c.v, p)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
}

func boolp(b bool) *bool { return &b }

func TestBinOp(t *testing.T) {
	v := Value{Set: true, Text: "5", Num: num(5)}
	and := &Tests{TestItems: []TestItem{{Compare: &Compare{Op: "gt", Value: 0}}, {Compare: &Compare{Op: "lt", Value: 3}}}}
	if ok, _, _ := and.Evaluate(v, nil); ok {
		t.Fatal("and should fail")
	}
	and.BinOp = "or"
	if ok, _, _ := and.Evaluate(v, nil); !ok {
		t.Fatal("or should pass")
	}
}

func TestUnknownPolicyKey(t *testing.T) {
	tests := &Tests{TestItems: []TestItem{{Compare: &Compare{Op: "eq", Value: "${policy.nope}"}}}}
	if _, _, err := tests.Evaluate(Value{Set: true, Text: "x"}, Policy{}); err == nil {
		t.Fatal("expected error for unknown policy key")
	}
}

func TestPolicyMergeRejectsUnknown(t *testing.T) {
	p := Policy{"a": 1}
	if err := p.Merge(Policy{"b": 2}); err == nil {
		t.Fatal("expected unknown key error")
	}
	if err := p.Merge(Policy{"a": 3}); err != nil || p["a"] != 3 {
		t.Fatalf("merge failed: %v %v", err, p)
	}
}

func TestParseSeries(t *testing.T) {
	cases := map[string]string{
		"2025.2.1.0-b123": "2025.2",
		"2.20.7.0":        "2.20",
		"PostgreSQL 15.2-YB-2025.1.0.0-b0 on x86_64-pc-linux-gnu": "2025.1",
		"PostgreSQL 11.2-YB-2.20.1.0-b97 on x86_64":               "2.20",
	}
	for in, want := range cases {
		s, ok := ParseSeries(in)
		if !ok || s.String() != want {
			t.Errorf("ParseSeries(%q) = %v,%v want %s", in, s, ok, want)
		}
	}
}

func TestReleaseLookup(t *testing.T) {
	r := &Releases{Series: []Release{
		{Series: "2025.2", Kind: "LTS", Released: "2025-12-11", EndOfMaintenance: "2027-12-11", EndOfLife: "2028-06-11"},
		{Series: "2024.2", Kind: "LTS", Released: "2024-12-09", EndOfMaintenance: "2026-12-09", EndOfLife: "2027-06-09"},
		{Series: "2.25", Kind: "preview"},
		{Series: "2.14", Kind: "LTS", Released: "2022-07-14", EndOfMaintenance: "2024-07-14", EndOfLife: "2025-01-14"},
	}}
	now := time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)
	cases := map[string]string{
		"2025.2": "supported", "2024.2": "extended", "2.25": "preview", "2.14": "eol",
		"2.12": "eol", "2026.2": "unknown-newer", "2.19": "preview",
	}
	for in, want := range cases {
		s, _ := ParseSeries(in)
		if got := r.Lookup(s, now).State; got != want {
			t.Errorf("Lookup(%s) = %s want %s", in, got, want)
		}
	}
}

func TestEmbeddedBenchmarkLoads(t *testing.T) {
	c, err := LoadConfig(cfg.FS)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(cfg.FS, c, c.DefaultBenchmark)
	if err != nil {
		t.Fatal(err)
	}
	checks := b.Controls.AllChecks()
	if len(checks) != 54 {
		t.Fatalf("CIS YugabyteDB v2.0.0 has 54 recommendations, loaded %d", len(checks))
	}
	auto := 0
	for _, ch := range checks {
		if ch.Type == Automated {
			auto++
		}
		if ch.Tests != nil {
			for _, ti := range ch.Tests.TestItems {
				if ti.Compare == nil {
					continue
				}
				if _, err := b.Policy.Resolve(ti.Compare.Value); err != nil {
					t.Errorf("check %s: %v", ch.ID, err)
				}
			}
		}
	}
	// Assessment status per the benchmark's summary table.
	if auto != 30 {
		t.Errorf("expected 30 automated recommendations, got %d", auto)
	}
	if id, _ := c.BenchmarkFor("2025.2.1.0-b1"); id != "cis-2.0" {
		t.Errorf("BenchmarkFor 2025.2 = %s", id)
	}
	if _, w := c.BenchmarkFor("2.18.1.0"); w == "" {
		t.Error("expected a warning for 2.x")
	}
}

func TestExamplePolicyIsValid(t *testing.T) {
	c, _ := LoadConfig(cfg.FS)
	b, err := Load(cfg.FS, c, c.DefaultBenchmark)
	if err != nil {
		t.Fatal(err)
	}
	p, err := LoadPolicyFile("../../examples/policy.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Policy.Merge(p); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyOverrides(t *testing.T) {
	def, err := ParsePolicy([]byte(`
log_destinations: [stderr]
log_hostname: "off"
log_rotation_age_max_minutes: 1440
fail_on_end_of_maintenance: true
ysql_default_credentials: ["yugabyte:yugabyte"]
`))
	if err != nil {
		t.Fatal(err)
	}
	user, err := ParsePolicy([]byte(`
log_destinations: [stderr, syslog]
log_hostname: "off"                 # restates the default: not an override
log_rotation_age_max_minutes: 1440  # same
fail_on_end_of_maintenance: false
ysql_default_credentials: ["yugabyte:yugabyte", "admin:Welcome1"]
not_a_key: 1                        # left for Merge to reject
`))
	if err != nil {
		t.Fatal(err)
	}
	got := def.Overrides(user)
	want := []PolicyOverride{
		{Key: "fail_on_end_of_maintenance", Default: "true", Value: "false"},
		{Key: "log_destinations", Default: "[stderr]", Value: "[stderr, syslog]"},
		// Default logins are passwords: the report says the key changed, not to what.
		{Key: "ysql_default_credentials", Default: "(not shown)", Value: "(not shown)"},
	}
	if len(got) != len(want) {
		t.Fatalf("overrides = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("override %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if o := def.Overrides(Policy{}); len(o) != 0 {
		t.Errorf("empty policy file gives overrides %+v", o)
	}
}

// The checks beyond the benchmark load from their own file and never share
// an id with a CIS recommendation.
func TestExtrasLoad(t *testing.T) {
	c, err := LoadConfig(cfg.FS)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Load(cfg.FS, c, "cis-2.0")
	if err != nil {
		t.Fatal(err)
	}
	if b.Extras == nil || len(b.Extras.AllChecks()) != 11 {
		t.Fatalf("extras = %+v", b.Extras)
	}
	if n := len(b.Controls.AllChecks()); n != 54 {
		t.Errorf("extras changed the benchmark: %d CIS checks", n)
	}
	for _, x := range b.Extras.AllChecks() {
		if !strings.HasPrefix(x.ID, "X.") {
			t.Errorf("check %s beyond the benchmark does not use the X group", x.ID)
		}
	}
}
