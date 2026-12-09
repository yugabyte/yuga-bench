package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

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

// The score counts automated controls only, so the reports must show the
// manual results beside it: sample(2) has a manual FAIL (5.2) the score hides.
func TestManualResultsShownBesideScore(t *testing.T) {
	r := sample(2)
	wantAuto := bench.TypeTotals{Checks: 3, Pass: 2, Fail: 1}
	wantManual := bench.TypeTotals{Checks: 2, Fail: 1, Info: 1}
	if r.Totals.Automated != wantAuto || r.Totals.Manual != wantManual {
		t.Fatalf("automated = %+v, manual = %+v", r.Totals.Automated, r.Totals.Manual)
	}

	text := render(t, "text", r)
	for _, want := range []string{
		"  Automated controls: 2 of 3 PASS (1 FAIL, 0 WARN)\n",
		"  Manual controls, not in the score: 0 PASS, 1 FAIL, 1 to review\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q\n%s", want, text)
		}
	}

	html := render(t, "html", r)
	for _, want := range []string{
		"<small>2 of 3 automated controls</small>",
		`<div class="manual bad">`,
		`<span class="tag" title="five">5.2</span>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html output missing %q", want)
		}
	}
	// 1.2 fails too, but it is automated and already in the score.
	if strings.Contains(html, `title="two">1.2</span>`) {
		t.Error("an automated FAIL is listed among the manual failures")
	}
}

// Skipped controls are left out of the score, so "N of M" must leave them out too.
func TestSkippedControlsNotCountedAsAssessed(t *testing.T) {
	r := &bench.Report{Results: []bench.Result{
		{ID: "1.1", Type: bench.Automated, Level: 1, Scored: true, State: bench.Pass},
		{ID: "1.2", Type: bench.Automated, Level: 1, Scored: true, State: bench.Skip},
	}}
	r.Tally()
	if r.Totals.Score != 100 || r.Totals.Automated.Assessed() != 1 {
		t.Fatalf("score = %v, assessed = %d", r.Totals.Score, r.Totals.Automated.Assessed())
	}
	if out := render(t, "text", r); !strings.Contains(out, "Automated controls: 1 of 1 PASS") {
		t.Errorf("text output counts a skipped control\n%s", out)
	}
	// No manual controls ran, so the HTML report has no manual note.
	if out := render(t, "html", r); strings.Contains(out, `<div class="manual`) {
		t.Error("html output has a manual note without manual controls")
	}
}

func TestSectionCounts(t *testing.T) {
	got := sectionCounts(sample(2).Results)
	want := map[string]string{"1": "1 pass · 1 fail · 1 info", "5": "1 pass · 1 fail"}
	if len(got) != len(want) {
		t.Fatalf("sections = %v, want %v", got, want)
	}
	for group, w := range want {
		if got[group] != w {
			t.Errorf("section %s = %q, want %q", group, got[group], w)
		}
	}
}

// An auditor prints the report to PDF. Every finding must come out expanded
// and the on-screen controls must stay off the page, from one file with no
// external assets.
func TestHTMLIsPrintableAndSelfContained(t *testing.T) {
	out := render(t, "html", sample(2))
	for _, want := range []string{
		"@media print{",
		".filters,.tools{display:none}",
		"details::details-content{display:block",
		"addEventListener('beforeprint'",
		"addEventListener('afterprint'",
		`<input type="search" id="q"`,
		`<button type="button" id="expand">`,
		`<h2 data-group="1">1 Install<small>1 pass · 1 fail · 1 info</small></h2>`,
		`<details class="row" data-state="fail" data-group="5">`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("html output missing %q", want)
		}
	}
	for _, bad := range []string{"<script src", "<link ", "@import", "url(http"} {
		if strings.Contains(out, bad) {
			t.Errorf("html output loads an external asset: %q", bad)
		}
	}
}

func TestPolicyShownInReports(t *testing.T) {
	r := sample(2)

	// Reports written before the policy was recorded have none: say nothing.
	if out := render(t, "text", r); strings.Contains(out, "Policy:") {
		t.Errorf("text output has a policy line without policy metadata\n%s", out)
	}

	r.Metadata.Policy = &bench.PolicyInfo{Source: bench.DefaultPolicySource}
	if out := render(t, "text", r); !strings.Contains(out, "Policy: default\n") {
		t.Errorf("text output missing the default policy line\n%s", out)
	}
	if out := render(t, "html", r); !strings.Contains(out, "Policy default</span>") || strings.Contains(out, "Policy overrides") {
		t.Error("html output: want the default policy and no overrides table")
	}

	r.Metadata.Policy = &bench.PolicyInfo{
		Source: "/etc/yuga-bench/policy.yaml",
		SHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Overrides: []bench.PolicyOverride{
			{Key: "log_destinations", Default: "[stderr]", Value: "[stderr, syslog]"},
			{Key: "ysql_admin_roles", Default: "[postgres]", Value: "[postgres, <dba>]"},
		},
	}
	text := render(t, "text", r)
	for _, want := range []string{
		"Policy: /etc/yuga-bench/policy.yaml (sha256 0123456789ab), 2 overrides\n",
		"  log_destinations: [stderr, syslog] (default: [stderr])\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q\n%s", want, text)
		}
	}
	html := render(t, "html", r)
	for _, want := range []string{
		"Policy /etc/yuga-bench/policy.yaml (sha256 0123456789ab), 2 overrides</span>",
		"<code>log_destinations</code></th><td><code>[stderr, syslog]</code></td><td><code>[stderr]</code>",
		"[postgres, &lt;dba&gt;]", // values come from a user file: escaped
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html output missing %q", want)
		}
	}
}

func TestPolicySummary(t *testing.T) {
	for _, c := range []struct {
		p    bench.PolicyInfo
		want string
	}{
		{bench.PolicyInfo{Source: "default"}, "default"},
		{bench.PolicyInfo{Source: "default", Definitions: "/opt/cfg"}, "default; benchmark definitions from /opt/cfg"},
		{bench.PolicyInfo{Source: "p.yaml", SHA256: "abcdefabcdefabcdef"}, "p.yaml (sha256 abcdefabcdef), same values as the default"},
		{bench.PolicyInfo{Source: "p.yaml", Overrides: make([]bench.PolicyOverride, 1)}, "p.yaml, 1 override"},
	} {
		if got := PolicySummary(&c.p); got != c.want {
			t.Errorf("PolicySummary(%+v) = %q, want %q", c.p, got, c.want)
		}
	}
}

func TestComparisonShownInReports(t *testing.T) {
	// No --baseline: the reports say nothing about changes.
	plain := sample(2)
	if out := render(t, "text", plain); strings.Contains(out, "Changes since") {
		t.Errorf("text output has a comparison without a baseline\n%s", out)
	}
	if out := render(t, "html", plain); strings.Contains(out, `<div class="cmp`) || strings.Contains(out, `id="chg"`) {
		t.Error("html output has a comparison without a baseline")
	}

	// The baseline had 1.1 failing and 1.2 passing: one fixed, one regressed.
	base, cur := sample(2), sample(2)
	base.Results[0].State, base.Results[1].State = bench.Fail, bench.Pass
	base.Tally()
	base.Metadata.StartedAt = time.Date(2026, 12, 3, 13, 26, 0, 0, time.UTC)
	base.Metadata.Policy = &bench.PolicyInfo{Source: "p.yaml", Overrides: []bench.PolicyOverride{{Key: "k", Default: "a", Value: "b"}}}
	cur.Metadata.Policy = &bench.PolicyInfo{Source: bench.DefaultPolicySource}
	cur.Compare(base, "reports/2026-12-03.json")

	text := render(t, "text", cur)
	for _, want := range []string{
		"== Changes since 2026-12-03 13:26 UTC ==\n",
		"Baseline: reports/2026-12-03.json (PASS 2, FAIL 2, WARN 0, INFO 1, SKIP 0; automated compliance 66.7%)\n",
		"[WARN] the baseline used a different policy",
		"1 regressed, 1 improved, 3 unchanged\n",
		"  regressed 1.2     PASS -> FAIL two\n",
		"  improved  1.1     FAIL -> PASS one\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q\n%s", want, text)
		}
	}
	if strings.Index(text, "regressed 1.2") > strings.Index(text, "improved  1.1") {
		t.Error("regressions are not listed first")
	}

	html := render(t, "html", cur)
	for _, want := range []string{
		`<div class="cmp bad">`,
		"<b>Since 2026-12-03 13:26 UTC:</b>",
		`<td class="k-regressed">regressed</td><th scope="row"><code>1.2</code></th><td><code>PASS -&gt; FAIL</code></td><td>two</td>`,
		`data-state="fail" data-group="1" data-changed="1">`,
		`<span class="tag was">was PASS</span>`,
		`<input type="checkbox" id="chg"> Changed since baseline only`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html output missing %q", want)
		}
	}
	if n := strings.Count(html, `data-changed="1"`); n != 2 {
		t.Errorf("%d rows marked as changed, want 2", n)
	}
}

func TestTransition(t *testing.T) {
	for want, c := range map[string]bench.Change{
		"FAIL -> PASS":      {Kind: bench.Improved, Was: bench.Fail, Now: bench.Pass},
		"(new) -> WARN":     {Kind: bench.Added, Now: bench.Warn},
		"FAIL -> (not run)": {Kind: bench.Removed, Was: bench.Fail},
	} {
		if got := Transition(c); got != want {
			t.Errorf("Transition(%+v) = %q, want %q", c, got, want)
		}
	}
}

// withExtras is the Level 2 sample plus two checks beyond the benchmark.
func withExtras() *bench.Report {
	r := sample(2)
	r.Extras = []bench.Result{
		{ID: "X.1", Text: "web ui", Group: "X", GroupText: "Beyond the CIS benchmark", Type: bench.Manual, Level: 1, Extra: true, State: bench.Warn, Reason: "open", Remediation: "close it"},
		{ID: "X.3", Text: "data dirs", Group: "X", GroupText: "Beyond the CIS benchmark", Type: bench.Automated, Level: 1, Extra: true, State: bench.Fail, Reason: "0755"},
	}
	r.Tally()
	return r
}

// Checks beyond the benchmark are shown, and change none of the CIS numbers.
func TestExtrasStayOutOfCISNumbers(t *testing.T) {
	plain, r := sample(2), withExtras()
	a, b := plain.Totals, r.Totals
	if a.Pass != b.Pass || a.Fail != b.Fail || a.Warn != b.Warn || a.Score != b.Score ||
		a.Automated != b.Automated || a.Manual != b.Manual || a.Decided != b.Decided || len(r.Results) != len(plain.Results) {
		t.Errorf("extras changed the CIS totals: %+v vs %+v", a, b)
	}
	if b.Extras == nil || b.Extras.Checks != 2 || b.Extras.Fail != 1 || b.Extras.Warn != 1 {
		t.Errorf("extras totals = %+v", b.Extras)
	}
	if plain.Totals.Extras != nil {
		t.Error("a report without extras has extras totals")
	}

	text := render(t, "text", r)
	for _, want := range []string{"[INFO] X Beyond the CIS benchmark", "[FAIL] X.3 data dirs", "X.1 close it",
		"Beyond CIS, in neither number: 0 PASS, 1 FAIL, 1 to review", "2 checks FAIL\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("text output lacks %q:\n%s", want, text)
		}
	}
	html := render(t, "html", r)
	for _, want := range []string{`<span class="id">X.3</span>`, "Beyond CIS</span>", "Beyond the CIS benchmark, in neither number"} {
		if !strings.Contains(html, want) {
			t.Errorf("html output lacks %q", want)
		}
	}
	// CSV and JUnit feed pipelines that count CIS controls.
	for _, f := range []string{"csv", "junit"} {
		if strings.Contains(render(t, f, r), "X.3") {
			t.Errorf("%s output includes a check beyond the benchmark", f)
		}
	}
	if strings.Contains(render(t, "html", plain), "Beyond CIS") {
		t.Error("html mentions checks beyond CIS when none ran")
	}
}

// The second number counts manual controls that reached a verdict, which
// the CIS score leaves out.
func TestDecidedScore(t *testing.T) {
	r := sample(2) // PASS 1.1, 5.1; FAIL 1.2 (automated), 5.2 (manual); INFO 1.3
	d := r.Totals.Decided
	if d.Pass != 2 || d.Fail != 2 || d.Score != 50 {
		t.Errorf("decided = %+v, want 2 pass, 2 fail, 50%%", d)
	}
	if r.Totals.Score <= d.Score {
		t.Errorf("CIS score %.1f should be above the decided score %.1f here: the manual FAIL is not in it", r.Totals.Score, d.Score)
	}
	if text := render(t, "text", r); !strings.Contains(text, "Every control with a verdict, automated and manual: 2 of 4 PASS (50.0%)") {
		t.Errorf("text output lacks the decided score:\n%s", text)
	}
	if html := render(t, "html", r); !strings.Contains(html, "Every control with a verdict, automated and manual: 50.0%") {
		t.Error("html output lacks the decided score")
	}
}
