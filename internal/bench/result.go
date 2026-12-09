package bench

import "time"

// SchemaVersion is the version of the JSON report schema. Bump it on any
// incompatible change so downstream consumers can detect it.
const SchemaVersion = "1"

// Result is the outcome of one check on one node.
type Result struct {
	ID        string    `json:"id"`
	Text      string    `json:"text"`
	Group     string    `json:"group"`
	GroupText string    `json:"group_text"`
	Type      CheckType `json:"type"`
	Level     int       `json:"level"`
	// Scored is true for CIS "Automated" controls, which count towards the
	// compliance score.
	Scored bool `json:"scored"`
	// Extra marks a check beyond the benchmark. It is listed in
	// Report.Extras and is never scored.
	Extra bool  `json:"extra,omitempty"`
	State State `json:"state"`
	// Previous is the state in the --baseline report, when it differs.
	Previous    State    `json:"previous,omitempty"`
	Reason      string   `json:"reason"`
	Expected    string   `json:"expected,omitempty"`
	Actual      string   `json:"actual,omitempty"`
	Source      string   `json:"source,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
	Audit       string   `json:"audit,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	Notes       string   `json:"notes,omitempty"`
	References  []string `json:"references,omitempty"`
}

// Totals counts results by state.
type Totals struct {
	Pass int `json:"pass"`
	Fail int `json:"fail"`
	Warn int `json:"warn"`
	Info int `json:"info"`
	Skip int `json:"skip"`
	// Score is the percentage of scored (automated) controls that passed,
	// excluding skipped ones.
	Score float64 `json:"score"`
	// Automated and Manual split the counts by control type. Only automated
	// controls count towards Score, so a manual FAIL (a default password that
	// still works, say) is visible here and not in the score.
	Automated TypeTotals `json:"automated"`
	Manual    TypeTotals `json:"manual"`
	// Profiles breaks the totals down by CIS profile, so one Level 2 run
	// also gives the Level 1 result.
	Profiles []ProfileTotals `json:"profiles,omitempty"`
	// Decided covers every benchmark control that ended in PASS or FAIL,
	// automated or manual. The CIS score leaves manual controls out, so a
	// default password that still works does not lower it; this does.
	Decided DecidedTotals `json:"decided"`
	// Extras counts the checks beyond the benchmark. They are in none of
	// the numbers above.
	Extras *TypeTotals `json:"extras,omitempty"`
}

// DecidedTotals counts the benchmark controls with a definite verdict.
type DecidedTotals struct {
	Pass int `json:"pass"`
	Fail int `json:"fail"`
	// Score is Pass as a percentage of Pass+Fail.
	Score float64 `json:"score"`
}

// TypeTotals counts the results of one control type (automated or manual).
type TypeTotals struct {
	Checks int `json:"checks"`
	Pass   int `json:"pass"`
	Fail   int `json:"fail"`
	Warn   int `json:"warn"`
	Info   int `json:"info"`
	Skip   int `json:"skip"`
}

// Review is the number of controls a person still has to judge: WARN and INFO.
func (t TypeTotals) Review() int { return t.Warn + t.Info }

// Assessed is the number of controls that were not skipped.
func (t TypeTotals) Assessed() int { return t.Checks - t.Skip }

func (t *TypeTotals) add(s State) {
	t.Checks++
	switch s {
	case Pass:
		t.Pass++
	case Fail:
		t.Fail++
	case Warn:
		t.Warn++
	case Info:
		t.Info++
	case Skip:
		t.Skip++
	}
}

// ProfileTotals counts the results that belong to one CIS profile. Profiles
// are cumulative, as in the benchmark: Level 2 includes every Level 1 control.
type ProfileTotals struct {
	Level  int     `json:"level"`
	Checks int     `json:"checks"`
	Pass   int     `json:"pass"`
	Fail   int     `json:"fail"`
	Warn   int     `json:"warn"`
	Info   int     `json:"info"`
	Skip   int     `json:"skip"`
	Score  float64 `json:"score"`
}

// Metadata describes the scan.
type Metadata struct {
	Tool             string    `json:"tool"`
	ToolVersion      string    `json:"tool_version"`
	SchemaVersion    string    `json:"schema_version"`
	Benchmark        string    `json:"benchmark"`
	BenchmarkVersion string    `json:"benchmark_version"`
	BenchmarkTitle   string    `json:"benchmark_title"`
	Hostname         string    `json:"hostname"`
	Roles            []string  `json:"roles"`
	YBVersion        string    `json:"yb_version,omitempty"`
	Level            int       `json:"level"`
	StartedAt        time.Time `json:"started_at"`
	Duration         string    `json:"duration"`
	Connections      []string  `json:"connections,omitempty"`
	Warnings         []string  `json:"warnings,omitempty"`
	// Policy says which organisation policy the results were judged against.
	// It is nil in reports written before this field existed.
	Policy *PolicyInfo `json:"policy,omitempty"`
}

// PolicyInfo identifies the organisation policy of a scan, so two reports can
// be compared knowing whether they applied the same rules.
type PolicyInfo struct {
	// Source is "default" or the --policy file.
	Source string `json:"source"`
	// SHA256 is the checksum of the --policy file.
	SHA256 string `json:"sha256,omitempty"`
	// Definitions is the --config-dir, when the built-in benchmark
	// definitions (and with them the policy defaults) were replaced.
	Definitions string `json:"definitions,omitempty"`
	// Overrides lists the keys whose value differs from the default.
	Overrides []PolicyOverride `json:"overrides,omitempty"`
}

// PolicyOverride is one policy key set to a non-default value.
type PolicyOverride struct {
	Key     string `json:"key"`
	Default string `json:"default"`
	Value   string `json:"value"`
}

// DefaultPolicySource is PolicyInfo.Source when no --policy file is used.
const DefaultPolicySource = "default"

// Report is a full scan report.
type Report struct {
	Metadata Metadata `json:"metadata"`
	Totals   Totals   `json:"totals"`
	Results  []Result `json:"results"`
	// Extras are the results of checks beyond the benchmark. They are kept
	// out of Results so the benchmark's own counts stay what CIS defines.
	Extras []Result `json:"extras,omitempty"`
	// Comparison is set when the scan ran with --baseline.
	Comparison *Comparison `json:"comparison,omitempty"`
}

// Tally computes totals for the report, overall and per CIS profile.
func (r *Report) Tally() {
	maxLevel := r.Metadata.Level
	for _, res := range r.Results {
		maxLevel = max(maxLevel, res.Level)
	}
	all := tally(r.Results, maxLevel)
	t := Totals{Pass: all.Pass, Fail: all.Fail, Warn: all.Warn, Info: all.Info, Skip: all.Skip, Score: all.Score}
	for _, res := range r.Results {
		if res.Type == Manual {
			t.Manual.add(res.State)
		} else {
			t.Automated.add(res.State)
		}
	}
	for level := 1; level <= maxLevel; level++ {
		t.Profiles = append(t.Profiles, tally(r.Results, level))
	}
	t.Decided = DecidedTotals{Pass: t.Pass, Fail: t.Fail}
	if n := t.Pass + t.Fail; n > 0 {
		t.Decided.Score = float64(int(float64(t.Pass)/float64(n)*1000+0.5)) / 10
	}
	if len(r.Extras) > 0 {
		t.Extras = &TypeTotals{}
		for _, res := range r.Extras {
			t.Extras.add(res.State)
		}
	}
	r.Totals = t
}

// tally counts the results of the profile at level: every control whose own
// level is at most level.
func tally(results []Result, level int) ProfileTotals {
	t := ProfileTotals{Level: level}
	scored, passed := 0, 0
	for _, res := range results {
		if res.Level > level {
			continue
		}
		t.Checks++
		switch res.State {
		case Pass:
			t.Pass++
		case Fail:
			t.Fail++
		case Warn:
			t.Warn++
		case Info:
			t.Info++
		case Skip:
			t.Skip++
		}
		if res.Scored && res.State != Skip {
			scored++
			if res.State == Pass {
				passed++
			}
		}
	}
	if scored > 0 {
		t.Score = float64(int(float64(passed)/float64(scored)*1000+0.5)) / 10
	}
	return t
}
