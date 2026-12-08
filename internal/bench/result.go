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
	Scored      bool     `json:"scored"`
	State       State    `json:"state"`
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
	// Profiles breaks the totals down by CIS profile, so one Level 2 run
	// also gives the Level 1 result.
	Profiles []ProfileTotals `json:"profiles,omitempty"`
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
}

// Report is a full scan report.
type Report struct {
	Metadata Metadata `json:"metadata"`
	Totals   Totals   `json:"totals"`
	Results  []Result `json:"results"`
}

// Tally computes totals for the report, overall and per CIS profile.
func (r *Report) Tally() {
	maxLevel := r.Metadata.Level
	for _, res := range r.Results {
		maxLevel = max(maxLevel, res.Level)
	}
	all := tally(r.Results, maxLevel)
	t := Totals{Pass: all.Pass, Fail: all.Fail, Warn: all.Warn, Info: all.Info, Skip: all.Skip, Score: all.Score}
	for level := 1; level <= maxLevel; level++ {
		t.Profiles = append(t.Profiles, tally(r.Results, level))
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
