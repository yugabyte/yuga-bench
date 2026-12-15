// Package report renders scan results as text, JSON, JUnit XML, CSV or HTML.
package report

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

// Formats lists supported output formats.
var Formats = []string{"text", "json", "junit", "csv", "html"}

// TextOptions tunes the console output.
type TextOptions struct {
	Color          bool
	NoRemediations bool
	NoTotals       bool
	Verbose        bool // print evidence for every check
}

// Write renders r in the given format.
func Write(w io.Writer, format string, r *bench.Report, t TextOptions) error {
	switch format {
	case "text", "":
		return Text(w, r, t)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "junit":
		return JUnit(w, r)
	case "csv":
		return CSV(w, r)
	case "html":
		return HTML(w, r)
	}
	return fmt.Errorf("unknown format %q (want one of %s)", format, strings.Join(Formats, ", "))
}

var colors = map[bench.State]string{
	bench.Pass: "\033[32m", bench.Fail: "\033[31m", bench.Warn: "\033[33m",
	bench.Info: "\033[34m", bench.Skip: "\033[90m",
}

const reset = "\033[0m"

func tag(s bench.State, color bool) string {
	if !color {
		return "[" + string(s) + "]"
	}
	return colors[s] + "[" + string(s) + "]" + reset
}

// Text renders a kube-bench style console report.
func Text(w io.Writer, r *bench.Report, o TextOptions) error {
	m := r.Metadata
	fmt.Fprintf(w, "%s %s — %s (%s)\n", m.Tool, m.ToolVersion, m.BenchmarkTitle, "v"+m.BenchmarkVersion)
	fmt.Fprintf(w, "Node: %s  Roles: %s  YugabyteDB: %s  Profile: Level %d\n", m.Hostname,
		strings.Join(m.Roles, ","), orDash(m.YBVersion), m.Level)
	for _, c := range m.Connections {
		fmt.Fprintf(w, "Connection: %s\n", c)
	}
	if p := m.Policy; p != nil {
		fmt.Fprintf(w, "Policy: %s\n", PolicySummary(p))
		for _, ov := range p.Overrides {
			fmt.Fprintf(w, "  %s: %s (default: %s)\n", ov.Key, ov.Value, ov.Default)
		}
	}
	for _, wmsg := range m.Warnings {
		fmt.Fprintf(w, "%s %s\n", tag(bench.Warn, o.Color), wmsg)
	}
	fmt.Fprintln(w)
	group := ""
	for _, res := range r.Results {
		if res.Group != group {
			group = res.Group
			fmt.Fprintf(w, "%s %s %s\n", tag(bench.Info, o.Color), res.Group, res.GroupText)
		}
		fmt.Fprintf(w, "%s %s %s%s\n", tag(res.State, o.Color), res.ID, res.Text, manualSuffix(res))
		if res.State != bench.Pass || o.Verbose {
			if res.Reason != "" {
				fmt.Fprintf(w, "       %s\n", res.Reason)
			}
		}
		if o.Verbose {
			for _, e := range res.Evidence {
				fmt.Fprintf(w, "         - %s\n", e)
			}
		}
	}
	group = ""
	for _, res := range r.Extras {
		if res.Group != group {
			group = res.Group
			fmt.Fprintf(w, "\n%s %s %s\n", tag(bench.Info, o.Color), res.Group, res.GroupText)
		}
		fmt.Fprintf(w, "%s %s %s%s\n", tag(res.State, o.Color), res.ID, res.Text, manualSuffix(res))
		if (res.State != bench.Pass || o.Verbose) && res.Reason != "" {
			fmt.Fprintf(w, "       %s\n", res.Reason)
		}
		if o.Verbose {
			for _, e := range res.Evidence {
				fmt.Fprintf(w, "         - %s\n", e)
			}
		}
	}
	if c := r.Comparison; c != nil {
		b := c.Baseline
		fmt.Fprintf(w, "\n== Changes since %s ==\n", b.StartedAt.UTC().Format("2006-01-02 15:04 MST"))
		fmt.Fprintf(w, "Baseline: %s (PASS %d, FAIL %d, WARN %d, INFO %d, SKIP %d; automated compliance %.1f%%)\n",
			b.File, b.Totals.Pass, b.Totals.Fail, b.Totals.Warn, b.Totals.Info, b.Totals.Skip, b.Totals.Score)
		for _, wmsg := range c.Warnings {
			fmt.Fprintf(w, "%s %s\n", tag(bench.Warn, o.Color), wmsg)
		}
		fmt.Fprintf(w, "%d regressed, %d improved, %d unchanged\n", c.Regressed, c.Improved, c.Unchanged)
		for _, ch := range c.Changes {
			fmt.Fprintf(w, "  %-9s %-7s %s %s\n", ch.Kind, ch.ID, Transition(ch), ch.Text)
		}
	}
	if !o.NoRemediations {
		var rem []bench.Result
		for _, res := range append(append([]bench.Result{}, r.Results...), r.Extras...) {
			if (res.State == bench.Fail || res.State == bench.Warn) && res.Remediation != "" {
				rem = append(rem, res)
			}
		}
		if len(rem) > 0 {
			fmt.Fprintf(w, "\n== Remediations ==\n")
			for _, res := range rem {
				fmt.Fprintf(w, "%s %s\n", res.ID, strings.TrimSpace(res.Remediation))
				if res.Notes != "" {
					fmt.Fprintf(w, "    Note: %s\n", strings.TrimSpace(res.Notes))
				}
				fmt.Fprintln(w)
			}
		}
	}
	if !o.NoTotals {
		t := r.Totals
		fmt.Fprintf(w, "\n== Summary ==\n")
		fmt.Fprintf(w, "%d checks PASS\n%d checks FAIL\n%d checks WARN\n%d checks INFO\n%d checks SKIP\n", t.Pass, t.Fail, t.Warn, t.Info, t.Skip)
		fmt.Fprintf(w, "Automated (scored) compliance: %.1f%%\n", t.Score)
		a, m := t.Automated, t.Manual
		fmt.Fprintf(w, "  Automated controls: %d of %d PASS (%d FAIL, %d WARN)\n", a.Pass, a.Assessed(), a.Fail, a.Review())
		fmt.Fprintf(w, "  Manual controls, not in the score: %d PASS, %d FAIL, %d to review\n", m.Pass, m.Fail, m.Review())
		if d := t.Decided; d.Pass+d.Fail > 0 {
			fmt.Fprintf(w, "Every control with a verdict, automated and manual: %d of %d PASS (%.1f%%)\n", d.Pass, d.Pass+d.Fail, d.Score)
		}
		if x := t.Extras; x != nil {
			fmt.Fprintf(w, "Beyond CIS, in neither number: %d PASS, %d FAIL, %d to review\n", x.Pass, x.Fail, x.Review())
		}
		if len(t.Profiles) > 1 {
			fmt.Fprintf(w, "\n== By CIS profile ==\n")
			for _, p := range t.Profiles {
				fmt.Fprintf(w, "%-20s %2d checks: %d PASS, %d FAIL, %d WARN, %d INFO, %d SKIP; automated compliance %.1f%%\n",
					ProfileName(p.Level), p.Checks, p.Pass, p.Fail, p.Warn, p.Info, p.Skip, p.Score)
			}
		}
	}
	return nil
}

// Transition renders a change as "FAIL -> PASS".
func Transition(c bench.Change) string {
	switch c.Kind {
	case bench.Added:
		return "(new) -> " + string(c.Now)
	case bench.Removed:
		return string(c.Was) + " -> (not run)"
	}
	return string(c.Was) + " -> " + string(c.Now)
}

// PolicySummary describes the policy of a scan on one line.
func PolicySummary(p *bench.PolicyInfo) string {
	s := "default"
	if p.Source != bench.DefaultPolicySource {
		s = p.Source
		if len(p.SHA256) >= 12 {
			s += " (sha256 " + p.SHA256[:12] + ")"
		}
		switch n := len(p.Overrides); n {
		case 0:
			s += ", same values as the default"
		case 1:
			s += ", 1 override"
		default:
			s += fmt.Sprintf(", %d overrides", n)
		}
	}
	if p.Definitions != "" {
		s += "; benchmark definitions from " + p.Definitions
	}
	return s
}

// ProfileName is the label of a CIS profile. Profiles are cumulative, so
// Level 2 is named with the Level 1 controls it includes.
func ProfileName(level int) string {
	if level <= 1 {
		return "Level 1"
	}
	return fmt.Sprintf("Level %d (L1-L%d)", level, level)
}

func manualSuffix(r bench.Result) string {
	if r.Type == bench.Manual {
		return " (Manual)"
	}
	return ""
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// --- JUnit ---------------------------------------------------------------

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Name     string       `xml:"name,attr"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Skipped  int          `xml:"skipped,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Failure   *junitMessage `xml:"failure,omitempty"`
	Skipped   *junitMessage `xml:"skipped,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type junitMessage struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr,omitempty"`
	Body    string `xml:",chardata"`
}

// JUnit renders results as JUnit XML. FAIL is a failure; WARN, INFO and SKIP
// are reported as skipped so CI shows them without failing the build.
func JUnit(w io.Writer, r *bench.Report) error {
	suites := map[string]*junitSuite{}
	var order []string
	for _, res := range r.Results {
		key := res.Group + " " + res.GroupText
		s, ok := suites[key]
		if !ok {
			s = &junitSuite{Name: key}
			suites[key] = s
			order = append(order, key)
		}
		c := junitCase{Name: res.ID + " " + res.Text, Classname: r.Metadata.Benchmark + "." + res.Group,
			SystemOut: strings.Join(append([]string{res.Reason}, res.Evidence...), "\n")}
		s.Tests++
		switch res.State {
		case bench.Fail:
			s.Failures++
			c.Failure = &junitMessage{Message: res.Reason, Type: "FAIL", Body: res.Remediation}
		case bench.Warn, bench.Info, bench.Skip:
			s.Skipped++
			c.Skipped = &junitMessage{Message: string(res.State) + ": " + res.Reason}
		}
		s.Cases = append(s.Cases, c)
	}
	out := junitSuites{Name: fmt.Sprintf("%s %s on %s", r.Metadata.Tool, r.Metadata.Benchmark, r.Metadata.Hostname)}
	for _, k := range order {
		s := suites[k]
		out.Tests += s.Tests
		out.Failures += s.Failures
		out.Skipped += s.Skipped
		out.Suites = append(out.Suites, *s)
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(out); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// --- CSV -----------------------------------------------------------------

// CSV renders one row per check.
func CSV(w io.Writer, r *bench.Report) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"hostname", "id", "title", "section", "type", "level", "state", "reason", "expected", "actual", "evidence", "remediation"})
	for _, res := range r.Results {
		_ = cw.Write([]string{r.Metadata.Hostname, res.ID, res.Text, res.Group + " " + res.GroupText,
			string(res.Type), fmt.Sprint(res.Level), string(res.State), res.Reason, res.Expected, res.Actual,
			strings.Join(res.Evidence, " | "), strings.TrimSpace(res.Remediation)})
	}
	cw.Flush()
	return cw.Error()
}
