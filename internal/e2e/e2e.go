// Package e2e holds the logic behind the end-to-end CI harness (test/e2e):
// resolving the newest YugabyteDB image of a release series, checking that a
// yuga-bench run did not break, comparing results across release series, and
// computing/enforcing the expected "default profile" of a stock install.
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

// ---- image resolution -------------------------------------------------------

// tagVersion parses a stable multi-arch tag such as "2025.2.9.1-b3" into
// sortable numbers. Architecture-specific tags (-x86_64, -aarch64) and
// anything not in the series are rejected.
func tagVersion(tag, series string) ([]int, bool) {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(series) + `\.(\d+)\.(\d+)-b(\d+)$`)
	m := re.FindStringSubmatch(tag)
	if m == nil {
		return nil, false
	}
	out := make([]int, 3)
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, true
}

// NewestTag returns the highest version tag of a release series.
func NewestTag(tags []string, series string) string {
	best, bestV := "", []int(nil)
	for _, t := range tags {
		v, ok := tagVersion(t, series)
		if !ok {
			continue
		}
		if bestV == nil || less(bestV, v) {
			best, bestV = t, v
		}
	}
	return best
}

func less(a, b []int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// HubTags lists Docker Hub tags of repo whose name contains filter.
func HubTags(ctx context.Context, repo, filter string) ([]string, error) {
	next := fmt.Sprintf("https://hub.docker.com/v2/repositories/%s/tags?page_size=100&name=%s", repo, url.QueryEscape(filter))
	client := &http.Client{Timeout: 30 * time.Second}
	var tags []string
	for page := 0; next != "" && page < 20; page++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Next    string `json:"next"`
			Results []struct {
				Name string `json:"name"`
			} `json:"results"`
		}
		err = json.NewDecoder(resp.Body).Decode(&doc)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("docker hub: HTTP %d", resp.StatusCode)
		}
		for _, r := range doc.Results {
			tags = append(tags, r.Name)
		}
		next = doc.Next
	}
	return tags, nil
}

// ---- reports ----------------------------------------------------------------

// LoadReport reads a yuga-bench JSON report.
func LoadReport(path string) (*bench.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r bench.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &r, nil
}

// Series returns the release series a report was taken on, e.g. "2025.2".
func Series(r *bench.Report) string {
	if s, ok := bench.ParseSeries(r.Metadata.YBVersion); ok {
		return s.String()
	}
	return "unknown"
}

// Verify checks that a run against a default single-node install did not
// break: every control produced a result, YSQL and YCQL were reachable, the
// version was detected, and no check hit an internal error or failed to
// collect evidence that a default install always provides.
func Verify(r *bench.Report, wantSeries string, wantChecks int) []string {
	var problems []string
	if len(r.Results) != wantChecks {
		problems = append(problems, fmt.Sprintf("expected %d results, got %d", wantChecks, len(r.Results)))
	}
	if r.Metadata.SchemaVersion != bench.SchemaVersion {
		problems = append(problems, fmt.Sprintf("schema_version %q, want %q", r.Metadata.SchemaVersion, bench.SchemaVersion))
	}
	if got := Series(r); wantSeries != "" && got != wantSeries {
		problems = append(problems, fmt.Sprintf("yb_version %q is not in series %s", r.Metadata.YBVersion, wantSeries))
	}
	roles := strings.Join(r.Metadata.Roles, ",")
	if roles != "master,tserver" {
		problems = append(problems, fmt.Sprintf("expected roles master,tserver, got %q", roles))
	}
	var ysql, ycql bool
	for _, c := range r.Metadata.Connections {
		ysql = ysql || strings.HasPrefix(c, "ysql ")
		ycql = ycql || strings.HasPrefix(c, "ycql ")
	}
	if !ysql || !ycql {
		problems = append(problems, fmt.Sprintf("expected YSQL and YCQL connections, got %v", r.Metadata.Connections))
	}
	for _, w := range r.Metadata.Warnings {
		problems = append(problems, "scan warning: "+w)
	}
	for _, res := range r.Results {
		if strings.Contains(res.Reason, "internal error") {
			problems = append(problems, fmt.Sprintf("%s: %s", res.ID, res.Reason))
		}
		if res.State == bench.Warn && strings.HasPrefix(res.Reason, "could not evaluate") {
			problems = append(problems, fmt.Sprintf("%s could not collect evidence: %s", res.ID, res.Reason))
		}
	}
	return problems
}

// Assert returns problems for a node that should pass the benchmark.
func Assert(r *bench.Report, noFail, automatedPass bool) []string {
	var problems []string
	for _, res := range r.Results {
		switch {
		case noFail && res.State == bench.Fail:
			problems = append(problems, fmt.Sprintf("%s %s: FAIL — %s", res.ID, res.Text, res.Reason))
		case automatedPass && res.Scored && res.State != bench.Pass && res.State != bench.Skip:
			problems = append(problems, fmt.Sprintf("%s %s: %s — %s", res.ID, res.Text, res.State, res.Reason))
		}
	}
	return problems
}

// Consistency compares FAIL sets across reports. It returns hard differences
// (a control FAILs on one series but not another), expected differences
// (hard differences that the profiles of those series also disagree on, e.g.
// a posture improvement between release families) and soft differences (any
// other state change) for the log.
func Consistency(reports map[string]*bench.Report, profiles ProfileSet) (hard, expected, soft []string) {
	labels := sortedKeys(reports)
	ids := map[string]bool{}
	states := map[string]map[string]bench.State{}
	for _, l := range labels {
		states[l] = map[string]bench.State{}
		for _, res := range reports[l].Results {
			states[l][res.ID] = res.State
			ids[res.ID] = true
		}
	}
	for _, id := range sortedKeys(ids) {
		var parts []string
		fails, distinct := 0, map[bench.State]bool{}
		for _, l := range labels {
			s, ok := states[l][id]
			if !ok {
				s = "MISSING"
			}
			parts = append(parts, fmt.Sprintf("%s=%s", l, s))
			distinct[s] = true
			if s == bench.Fail {
				fails++
			}
		}
		line := fmt.Sprintf("%s: %s", id, strings.Join(parts, " "))
		switch {
		case fails > 0 && fails < len(labels) && profiles.expectDifference(id, reports):
			expected = append(expected, line)
		case fails > 0 && fails < len(labels):
			hard = append(hard, line)
		case len(distinct) > 1:
			soft = append(soft, line)
		}
	}
	return hard, expected, soft
}

// ---- default profiles -------------------------------------------------------

// Profile is the expected yuga-bench outcome of a reference deployment for
// one family of release series (e.g. every 2026.x release).
type Profile struct {
	Description string `yaml:"description"`
	Benchmark   string `yaml:"benchmark"`
	// AppliesTo lists series prefixes this profile covers: "2026" covers
	// 2026.1 and 2026.2, "2025.2" covers only 2025.2.
	AppliesTo []string `yaml:"applies_to"`
	Sources   []Source `yaml:"sources"`
	// Controls maps a check id to the state(s) it may have. More than one
	// state means the control was not stable across the observed runs.
	Controls map[string][]bench.State `yaml:"controls"`

	path string
}

// Source records one report the profile was computed from.
type Source struct {
	Series  string `yaml:"series"`
	Version string `yaml:"version"`
	Label   string `yaml:"label,omitempty"`
}

// Path is the file the profile was loaded from.
func (p *Profile) Path() string { return p.path }

// matchLen returns how specifically the profile matches a series (0 = no).
func (p *Profile) matchLen(series string) int {
	best := 0
	for _, a := range p.AppliesTo {
		if (series == a || strings.HasPrefix(series, a+".")) && len(a) > best {
			best = len(a)
		}
	}
	return best
}

// ProfileSet selects the profile for a report by its release series.
type ProfileSet []*Profile

// For returns the most specific profile covering series, or nil.
func (ps ProfileSet) For(series string) *Profile {
	var best *Profile
	bestLen := 0
	for _, p := range ps {
		if n := p.matchLen(series); n > bestLen {
			best, bestLen = p, n
		}
	}
	return best
}

// expectDifference reports whether the profiles selected for the given
// reports disagree about whether control id FAILs.
func (ps ProfileSet) expectDifference(id string, reports map[string]*bench.Report) bool {
	var seen []bool
	for _, r := range reports {
		p := ps.For(Series(r))
		if p == nil {
			return false
		}
		st, ok := p.Controls[id]
		if !ok {
			return false
		}
		seen = append(seen, containsState(st, bench.Fail) && len(st) == 1)
	}
	for _, v := range seen[1:] {
		if v != seen[0] {
			return true
		}
	}
	return false
}

// LoadProfiles reads every *.yaml profile in dir.
func LoadProfiles(dir string) (ProfileSet, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out ProfileSet
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		p, err := LoadProfile(dir + "/" + e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no profiles in %s", dir)
	}
	return out, nil
}

// BuildProfile derives a profile from several reports of the same reference
// deployment. Each control's allowed states are the union of observed states.
func BuildProfile(description string, appliesTo []string, reports map[string]*bench.Report) *Profile {
	p := &Profile{Description: description, AppliesTo: appliesTo, Controls: map[string][]bench.State{}}
	for _, l := range sortedKeys(reports) {
		r := reports[l]
		p.Benchmark = r.Metadata.Benchmark
		p.Sources = append(p.Sources, Source{Series: Series(r), Version: r.Metadata.YBVersion, Label: l})
		for _, res := range r.Results {
			p.Controls[res.ID] = addState(p.Controls[res.ID], res.State)
		}
	}
	return p
}

func addState(list []bench.State, s bench.State) []bench.State {
	if containsState(list, s) {
		return list
	}
	list = append(list, s)
	sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
	return list
}

// Unstable lists controls whose state varied across the observed runs.
func (p *Profile) Unstable() []string {
	var out []string
	for _, id := range sortedKeys(p.Controls) {
		if len(p.Controls[id]) > 1 {
			out = append(out, id)
		}
	}
	return out
}

// Check compares a report with the profile.
func (p *Profile) Check(r *bench.Report) []string {
	var problems []string
	seen := map[string]bool{}
	for _, res := range r.Results {
		seen[res.ID] = true
		allowed, ok := p.Controls[res.ID]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: not in profile (got %s) — regenerate the profile", res.ID, res.State))
			continue
		}
		if !containsState(allowed, res.State) {
			problems = append(problems, fmt.Sprintf("%s %s: got %s, profile expects %v — %s", res.ID, res.Text, res.State, allowed, res.Reason))
		}
	}
	for _, id := range sortedKeys(p.Controls) {
		if !seen[id] {
			problems = append(problems, fmt.Sprintf("%s: in profile but missing from report", id))
		}
	}
	return problems
}

// LoadProfile reads a profile YAML file.
func LoadProfile(path string) (*Profile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Profile
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(p.AppliesTo) == 0 {
		return nil, fmt.Errorf("%s: applies_to is required", path)
	}
	p.path = path
	return &p, nil
}

// Marshal renders the profile with ids in benchmark order and a short header.
func (p *Profile) Marshal() ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Expected yuga-bench results for a default single-node `yugabyted start`\n")
	fmt.Fprintf(&b, "# on YugabyteDB %s.\n", strings.Join(p.AppliesTo, ", "))
	b.WriteString("# Generated by: go run ./test/e2e profile -applies-to ... -o <this file> <report.json>...\n")
	b.WriteString("# CI fails when a run deviates. Regenerate (and review the diff) when a\n")
	b.WriteString("# check or YugabyteDB's defaults change on purpose.\n")
	head, err := yaml.Marshal(struct {
		Description string   `yaml:"description"`
		Benchmark   string   `yaml:"benchmark"`
		AppliesTo   []string `yaml:"applies_to,flow"`
		Sources     []Source `yaml:"sources"`
	}{p.Description, p.Benchmark, p.AppliesTo, p.Sources})
	if err != nil {
		return nil, err
	}
	b.Write(head)
	b.WriteString("controls:\n")
	ids := sortedKeys(p.Controls)
	sort.Slice(ids, func(i, j int) bool { return idLess(ids[i], ids[j]) })
	for _, id := range ids {
		var s []string
		for _, st := range p.Controls[id] {
			s = append(s, string(st))
		}
		note := ""
		if len(s) > 1 {
			note = "  # varied across runs"
		}
		fmt.Fprintf(&b, "  %q: [%s]%s\n", id, strings.Join(s, ", "), note)
	}
	return []byte(b.String()), nil
}

// idLess orders "3.1.10" after "3.1.9".
func idLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return len(pa) < len(pb)
}

func containsState(list []bench.State, s bench.State) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
