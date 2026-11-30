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

// Tally computes totals for the report.
func (r *Report) Tally() {
	var t Totals
	scored, passed := 0, 0
	for _, res := range r.Results {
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
	r.Totals = t
}
