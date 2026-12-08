package bench

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Comparison is the difference between a scan and an earlier one (the
// baseline): which controls got better, which got worse.
type Comparison struct {
	Baseline BaselineInfo `json:"baseline"`
	// Warnings say why a change may not come from the node itself: another
	// host, another policy, another profile.
	Warnings  []string `json:"warnings,omitempty"`
	Improved  int      `json:"improved"`
	Regressed int      `json:"regressed"`
	Unchanged int      `json:"unchanged"`
	// Changes lists every control whose state differs, regressions first.
	Changes []Change `json:"changes,omitempty"`
}

// BaselineInfo identifies the earlier scan.
type BaselineInfo struct {
	File        string    `json:"file"`
	StartedAt   time.Time `json:"started_at"`
	Hostname    string    `json:"hostname"`
	YBVersion   string    `json:"yb_version,omitempty"`
	ToolVersion string    `json:"tool_version"`
	Level       int       `json:"level"`
	Totals      Totals    `json:"totals"`
}

// ChangeKind classifies a state change.
type ChangeKind string

const (
	// Regressed: the control is in a worse state than in the baseline.
	Regressed ChangeKind = "regressed"
	// Improved: the control is in a better state than in the baseline.
	Improved ChangeKind = "improved"
	// Other: neither better nor worse; one of the two states is SKIP.
	Other ChangeKind = "changed"
	// Added: the control was not in the baseline.
	Added ChangeKind = "new"
	// Removed: the control was in the baseline and is not in this scan.
	Removed ChangeKind = "removed"
)

// Change is one control whose state differs from the baseline.
type Change struct {
	ID   string     `json:"id"`
	Text string     `json:"text"`
	Kind ChangeKind `json:"kind"`
	Was  State      `json:"was,omitempty"`
	Now  State      `json:"now,omitempty"`
}

// severity orders the states a control can be judged in, best first.
// SKIP is not on the scale: the control was not judged.
var severity = map[State]int{Pass: 0, Info: 1, Warn: 2, Fail: 3}

func changeKind(was, now State) ChangeKind {
	w, okW := severity[was]
	n, okN := severity[now]
	switch {
	case !okW || !okN:
		return Other
	case n > w:
		return Regressed
	default:
		return Improved
	}
}

// LoadBaseline reads a JSON report written by an earlier scan.
func LoadBaseline(path string) (*Report, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the path is the user's own --baseline argument
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("%s: not a yuga-bench JSON report: %w", path, err)
	}
	if r.Metadata.SchemaVersion == "" || len(r.Results) == 0 {
		return nil, fmt.Errorf("%s: not a yuga-bench JSON report (write one with --format json)", path)
	}
	if r.Metadata.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%s: report schema version %s, this yuga-bench reads version %s",
			path, r.Metadata.SchemaVersion, SchemaVersion)
	}
	return &r, nil
}

// Compare records in r how it differs from the baseline scan base, read from
// file. It sets r.Comparison and the Previous state of every changed result.
func (r *Report) Compare(base *Report, file string) {
	c := &Comparison{Baseline: BaselineInfo{
		File: file, StartedAt: base.Metadata.StartedAt, Hostname: base.Metadata.Hostname,
		YBVersion: base.Metadata.YBVersion, ToolVersion: base.Metadata.ToolVersion,
		Level: base.Metadata.Level, Totals: base.Totals,
	}}
	c.Baseline.Totals.Profiles = nil // the baseline's own report has them

	was := map[string]Result{}
	for _, res := range base.Results {
		was[res.ID] = res
	}
	byKind := map[ChangeKind][]Change{}
	seen := map[string]bool{}
	for i := range r.Results {
		res := &r.Results[i]
		seen[res.ID] = true
		old, ok := was[res.ID]
		switch {
		case !ok:
			byKind[Added] = append(byKind[Added], Change{ID: res.ID, Text: res.Text, Kind: Added, Now: res.State})
		case old.State == res.State:
			c.Unchanged++
		default:
			k := changeKind(old.State, res.State)
			res.Previous = old.State
			byKind[k] = append(byKind[k], Change{ID: res.ID, Text: res.Text, Kind: k, Was: old.State, Now: res.State})
		}
	}
	for _, old := range base.Results {
		if !seen[old.ID] {
			byKind[Removed] = append(byKind[Removed], Change{ID: old.ID, Text: old.Text, Kind: Removed, Was: old.State})
		}
	}
	c.Improved, c.Regressed = len(byKind[Improved]), len(byKind[Regressed])
	for _, k := range []ChangeKind{Regressed, Improved, Other, Added, Removed} {
		c.Changes = append(c.Changes, byKind[k]...)
	}
	c.Warnings = compareWarnings(base.Metadata, r.Metadata)
	r.Comparison = c
}

func compareWarnings(base, cur Metadata) []string {
	var w []string
	if base.Hostname != cur.Hostname {
		w = append(w, fmt.Sprintf("the baseline is from another node (%s)", base.Hostname))
	}
	if base.Benchmark != cur.Benchmark || base.BenchmarkVersion != cur.BenchmarkVersion {
		w = append(w, fmt.Sprintf("the baseline used another benchmark (%s v%s)", base.Benchmark, base.BenchmarkVersion))
	}
	if base.Level != cur.Level {
		w = append(w, fmt.Sprintf("the baseline ran profile Level %d, this scan Level %d", base.Level, cur.Level))
	}
	switch {
	case base.Policy == nil:
		w = append(w, "the baseline does not record its policy; a change may come from the policy, not the node")
	case cur.Policy != nil && !samePolicy(base.Policy, cur.Policy):
		w = append(w, "the baseline used a different policy; a change may come from the policy, not the node")
	}
	if base.YBVersion != cur.YBVersion {
		w = append(w, fmt.Sprintf("YugabyteDB was %s in the baseline", orUnknown(base.YBVersion)))
	}
	return w
}

// samePolicy reports whether two scans applied the same rules. The checksum
// decides when both have one; the overrides decide otherwise, so a policy
// file that only restates the defaults equals the default policy.
func samePolicy(a, b *PolicyInfo) bool {
	if a.Definitions != b.Definitions {
		return false
	}
	if a.SHA256 != "" && a.SHA256 == b.SHA256 {
		return true
	}
	if len(a.Overrides) != len(b.Overrides) {
		return false
	}
	for i := range a.Overrides {
		if a.Overrides[i] != b.Overrides[i] {
			return false
		}
	}
	// Credential values are not recorded, so two files that both change
	// them cannot be told apart: treat them as different.
	for _, o := range a.Overrides {
		if o.Value == redacted {
			return false
		}
	}
	return true
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
