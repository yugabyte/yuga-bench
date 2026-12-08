package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

// sample is a Level 2 scan: three Level 1 controls and two Level 2 controls.
func sample(level int) *bench.Report {
	all := []bench.Result{
		{ID: "1.1", Text: "one", Group: "1", GroupText: "Install", Type: bench.Automated, Level: 1, Scored: true, State: bench.Pass},
		{ID: "1.2", Text: "two", Group: "1", GroupText: "Install", Type: bench.Automated, Level: 1, Scored: true, State: bench.Fail, Remediation: "fix two"},
		{ID: "1.3", Text: "three", Group: "1", GroupText: "Install", Type: bench.Manual, Level: 1, State: bench.Info},
		{ID: "5.1", Text: "four", Group: "5", GroupText: "Auth", Type: bench.Automated, Level: 2, Scored: true, State: bench.Pass},
		{ID: "5.2", Text: "five", Group: "5", GroupText: "Auth", Type: bench.Manual, Level: 2, State: bench.Fail},
	}
	r := &bench.Report{Metadata: bench.Metadata{Tool: "yuga-bench", Hostname: "node-1", Level: level}}
	for _, res := range all {
		if res.Level <= level {
			r.Results = append(r.Results, res)
		}
	}
	r.Tally()
	return r
}

func render(t *testing.T, format string, r *bench.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Write(&buf, format, r, TextOptions{}); err != nil {
		t.Fatalf("%s: %v", format, err)
	}
	return buf.String()
}

func TestTextShowsBothProfiles(t *testing.T) {
	out := render(t, "text", sample(2))
	for _, want := range []string{
		"2 checks PASS\n2 checks FAIL\n",
		"Automated (scored) compliance: 66.7%",
		"== By CIS profile ==",
		"Level 1               3 checks: 1 PASS, 1 FAIL, 0 WARN, 1 INFO, 0 SKIP; automated compliance 50.0%",
		"Level 2 (L1-L2)       5 checks: 2 PASS, 2 FAIL, 0 WARN, 1 INFO, 0 SKIP; automated compliance 66.7%",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
}

// A Level 1 run has one profile, which the summary already describes.
func TestLevel1RunHasNoProfileBreakdown(t *testing.T) {
	r := sample(1)
	if len(r.Totals.Profiles) != 1 {
		t.Fatalf("profiles = %+v, want one", r.Totals.Profiles)
	}
	if out := render(t, "text", r); strings.Contains(out, "By CIS profile") {
		t.Errorf("Level 1 text output has a profile breakdown\n%s", out)
	}
	if out := render(t, "html", r); strings.Contains(out, `<table class="profiles">`) {
		t.Error("Level 1 HTML output has a profile table")
	}
}

func TestNoTotalsOmitsProfiles(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sample(2), TextOptions{NoTotals: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "By CIS profile") {
		t.Errorf("--nototals output has a profile breakdown\n%s", buf.String())
	}
}

func TestHTMLShowsBothProfiles(t *testing.T) {
	out := render(t, "html", sample(2))
	for _, want := range []string{
		`<table class="profiles">`,
		`<th scope="row">Level 1</th><td>3</td>`,
		`<th scope="row">Level 2 (L1-L2)</th><td>5</td>`,
		`<td>50.0%</td>`,
		`<td>66.7%</td>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html output missing %q", want)
		}
	}
}

func TestJSONProfiles(t *testing.T) {
	var got bench.Report
	if err := json.Unmarshal([]byte(render(t, "json", sample(2))), &got); err != nil {
		t.Fatal(err)
	}
	want := []bench.ProfileTotals{
		{Level: 1, Checks: 3, Pass: 1, Fail: 1, Info: 1, Score: 50},
		{Level: 2, Checks: 5, Pass: 2, Fail: 2, Info: 1, Score: 66.7},
	}
	if len(got.Totals.Profiles) != len(want) {
		t.Fatalf("profiles = %+v, want %+v", got.Totals.Profiles, want)
	}
	for i, w := range want {
		if got.Totals.Profiles[i] != w {
			t.Errorf("profile %d = %+v, want %+v", i, got.Totals.Profiles[i], w)
		}
	}
	// The overall totals are those of the highest profile.
	if got.Totals.Pass != 2 || got.Totals.Fail != 2 || got.Totals.Score != 66.7 {
		t.Errorf("totals = %+v", got.Totals)
	}
}

func TestCSVAndJUnitStillRender(t *testing.T) {
	r := sample(2)
	if out := render(t, "csv", r); strings.Count(out, "\n") != 6 {
		t.Errorf("csv: want a header and 5 rows\n%s", out)
	}
	if out := render(t, "junit", r); !strings.Contains(out, `tests="5" failures="2"`) {
		t.Errorf("junit totals wrong\n%s", out)
	}
	if err := Write(&bytes.Buffer{}, "yaml", r, TextOptions{}); err == nil {
		t.Error("unknown format accepted")
	}
}
