// Package bench defines the benchmark model (controls, groups, checks), loads
// benchmark definitions from YAML and evaluates check tests against collected
// facts. The schema intentionally mirrors aquasecurity/kube-bench so that
// people familiar with kube-bench/linux-bench can read and extend it.
package bench

import "fmt"

// State is the outcome of a single check.
type State string

const (
	// Pass means the control is satisfied.
	Pass State = "PASS"
	// Fail means the control is not satisfied.
	Fail State = "FAIL"
	// Warn means the check needs human review: it is a manual control with
	// findings, or the evidence needed to evaluate it could not be collected.
	Warn State = "WARN"
	// Info means evidence was collected for a manual control, with nothing that
	// looks wrong, but a human still has to confirm it against policy.
	Info State = "INFO"
	// Skip means the check does not apply to this node (for example, a
	// tserver-only check on a master-only node) or was excluded by the user.
	Skip State = "SKIP"
)

// CheckType mirrors the CIS "Assessment Status".
type CheckType string

const (
	// Automated controls have an unambiguous, machine-checkable pass criterion.
	Automated CheckType = "automated"
	// Manual controls need human judgement; yuga-bench collects evidence and
	// flags definite violations, but never reports a clean PASS on its own
	// unless the benchmark gives an explicit pass criterion.
	Manual CheckType = "manual"
)

// Target is the node role a check applies to.
type Target string

const (
	// TargetNode applies to any node that runs a YugabyteDB server process.
	TargetNode Target = "node"
	// TargetMaster applies only when a yb-master runs on this node.
	TargetMaster Target = "master"
	// TargetTServer applies only when a yb-tserver runs on this node.
	TargetTServer Target = "tserver"
)

// Controls is the root of a benchmark definition file.
type Controls struct {
	ID          string   `yaml:"id" json:"id"`
	Version     string   `yaml:"version" json:"version"`
	Title       string   `yaml:"title" json:"title"`
	Description string   `yaml:"description" json:"description,omitempty"`
	Groups      []*Group `yaml:"groups" json:"groups"`
}

// Group is a benchmark section, e.g. "3 Logging Monitoring and Auditing".
type Group struct {
	ID     string   `yaml:"id" json:"id"`
	Text   string   `yaml:"text" json:"text"`
	Checks []*Check `yaml:"checks" json:"checks"`
}

// Check is one CIS recommendation.
type Check struct {
	ID      string    `yaml:"id" json:"id"`
	Text    string    `yaml:"text" json:"text"`
	Type    CheckType `yaml:"type" json:"type"`
	Level   int       `yaml:"level" json:"level"`
	Targets []Target  `yaml:"targets" json:"targets,omitempty"`
	// When, if set, makes the check apply only while a YSQL setting
	// satisfies a comparison; otherwise the result is SKIP.
	When        *Condition `yaml:"when,omitempty" json:"when,omitempty"`
	Audit       Audit      `yaml:"audit" json:"audit"`
	Tests       *Tests     `yaml:"tests" json:"tests,omitempty"`
	Remediation string     `yaml:"remediation" json:"remediation,omitempty"`
	Default     string     `yaml:"default" json:"default,omitempty"`
	Notes       string     `yaml:"notes" json:"notes,omitempty"`
	References  []string   `yaml:"references" json:"references,omitempty"`
}

// Condition says when a check applies.
type Condition struct {
	// Setting is the YSQL run-time parameter to read.
	Setting string  `yaml:"setting" json:"setting"`
	Compare Compare `yaml:"compare" json:"compare"`
	// Reason is shown when the check is skipped.
	Reason string `yaml:"reason,omitempty" json:"reason,omitempty"`
}

// Holds evaluates the condition against the value of its setting.
func (c *Condition) Holds(v Value, p Policy) (bool, error) {
	ok, _, err := TestItem{Compare: &c.Compare}.evaluate(v, p)
	return ok, err
}

// Audit describes where the evidence for a check comes from. Exactly one
// source must be set.
type Audit struct {
	// Setting is a YSQL run-time parameter, read with SHOW / pg_settings.
	Setting string `yaml:"setting,omitempty" json:"setting,omitempty"`
	// GFlag is a server flag, read from the local server's /api/v1/varz
	// (falling back to its command line and --flagfile).
	GFlag *GFlagRef `yaml:"gflag,omitempty" json:"gflag,omitempty"`
	// Builtin names a Go check implemented in internal/checks.
	Builtin string `yaml:"builtin,omitempty" json:"builtin,omitempty"`
	// Description is the human-readable audit procedure shown in reports.
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// GFlagRef names a flag on a given server type.
type GFlagRef struct {
	Server Target `yaml:"server" json:"server"`
	Name   string `yaml:"name" json:"name"`
}

// Tests is a list of test items combined with bin_op (and|or).
type Tests struct {
	BinOp     string     `yaml:"bin_op" json:"bin_op,omitempty"`
	TestItems []TestItem `yaml:"test_items" json:"test_items"`
}

// TestItem compares the audited value against an expectation.
type TestItem struct {
	// Set asserts that the value exists (true) or does not (false). When nil
	// the value must exist for Compare to be evaluated.
	Set     *bool    `yaml:"set,omitempty" json:"set,omitempty"`
	Compare *Compare `yaml:"compare,omitempty" json:"compare,omitempty"`
}

// Compare is a single comparison. Value may reference a policy variable with
// ${policy.<name>}.
type Compare struct {
	Op    string `yaml:"op" json:"op"`
	Value any    `yaml:"value" json:"value"`
}

// Validate checks a loaded benchmark for structural errors.
func (c *Controls) Validate() error {
	seen := map[string]bool{}
	for _, g := range c.Groups {
		for _, ch := range g.Checks {
			if ch.ID == "" {
				return fmt.Errorf("group %s: check without id", g.ID)
			}
			if seen[ch.ID] {
				return fmt.Errorf("duplicate check id %s", ch.ID)
			}
			seen[ch.ID] = true
			if ch.Type != Automated && ch.Type != Manual {
				return fmt.Errorf("check %s: type must be automated or manual, got %q", ch.ID, ch.Type)
			}
			if ch.Level != 1 && ch.Level != 2 {
				return fmt.Errorf("check %s: level must be 1 or 2", ch.ID)
			}
			if w := ch.When; w != nil && (w.Setting == "" || !knownOp(w.Compare.Op)) {
				return fmt.Errorf("check %s: when needs a setting and a known compare op", ch.ID)
			}
			n := 0
			if ch.Audit.Setting != "" {
				n++
			}
			if ch.Audit.GFlag != nil {
				n++
				if ch.Audit.GFlag.Server != TargetMaster && ch.Audit.GFlag.Server != TargetTServer {
					return fmt.Errorf("check %s: gflag.server must be master or tserver", ch.ID)
				}
			}
			if ch.Audit.Builtin != "" {
				n++
			}
			if n != 1 {
				return fmt.Errorf("check %s: audit must set exactly one of setting, gflag, builtin", ch.ID)
			}
			if ch.Audit.Builtin == "" && (ch.Tests == nil || len(ch.Tests.TestItems) == 0) {
				return fmt.Errorf("check %s: setting/gflag audits need tests", ch.ID)
			}
			if ch.Tests != nil {
				for _, ti := range ch.Tests.TestItems {
					if ti.Compare != nil && !knownOp(ti.Compare.Op) {
						return fmt.Errorf("check %s: unknown compare op %q", ch.ID, ti.Compare.Op)
					}
				}
			}
		}
	}
	return nil
}

// AllChecks returns checks in benchmark order.
func (c *Controls) AllChecks() []*Check {
	var out []*Check
	for _, g := range c.Groups {
		out = append(out, g.Checks...)
	}
	return out
}
