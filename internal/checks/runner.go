// Package checks runs benchmark checks against a collected node environment.
// Simple checks are data-driven (a YSQL setting or a gflag plus tests from
// the YAML definition); everything else is a builtin implemented in Go and
// registered by name.
package checks

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/collect"
)

// Env is what checks can see.
type Env struct {
	Node     *collect.Node
	Policy   bench.Policy
	Releases *bench.Releases
	Now      time.Time

	YSQL    collect.YSQL
	YSQLErr error

	YCQL         collect.YCQL
	YCQLErr      error
	YCQLHasCreds bool

	// Probes enables default-credential login attempts (5.2, 5.7).
	Probes bool
	// MasterURL overrides master web UI discovery.
	MasterURL string

	mu       sync.Mutex
	settings map[string]bench.Value
	dbs      []string
	dbsErr   error
	dbsDone  bool
}

// Outcome is what a builtin returns; the runner fills in the rest of the
// Result from the check definition.
type Outcome struct {
	State    bench.State
	Reason   string
	Expected string
	Actual   string
	Source   string
	Evidence []string
}

// Builtin is a Go-implemented check.
type Builtin func(ctx context.Context, env *Env, c *bench.Check) Outcome

var registry = map[string]Builtin{}

func register(name string, b Builtin) {
	if _, dup := registry[name]; dup {
		panic("duplicate builtin " + name)
	}
	registry[name] = b
}

// Builtins lists registered builtin names (used to validate definitions).
func Builtins() []string {
	var out []string
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Validate makes sure every builtin referenced by a benchmark exists.
func Validate(ctl *bench.Controls) error {
	for _, c := range ctl.AllChecks() {
		if c.Audit.Builtin != "" {
			if _, ok := registry[c.Audit.Builtin]; !ok {
				return fmt.Errorf("check %s: unknown builtin %q", c.ID, c.Audit.Builtin)
			}
		}
	}
	return nil
}

// Filter selects which checks to run.
type Filter struct {
	Level   int      // 1 runs only Level 1; 2 (default) runs both
	Include []string // check or group ids; empty = all
	Exclude []string
	// SkipManual drops manual controls entirely.
	SkipManual bool
}

func (f Filter) match(c *bench.Check, group string) bool {
	if f.Level == 1 && c.Level > 1 {
		return false
	}
	if f.SkipManual && c.Type == bench.Manual {
		return false
	}
	in := func(list []string) bool {
		for _, id := range list {
			id = strings.TrimSpace(id)
			if id == c.ID || id == group || strings.HasPrefix(c.ID, id+".") {
				return true
			}
		}
		return false
	}
	if len(f.Include) > 0 && !in(f.Include) {
		return false
	}
	return !in(f.Exclude)
}

// Run executes all selected checks and returns results in benchmark order.
func Run(ctx context.Context, env *Env, ctl *bench.Controls, f Filter) []bench.Result {
	var out []bench.Result
	for _, g := range ctl.Groups {
		for _, c := range g.Checks {
			if !f.match(c, g.ID) {
				continue
			}
			out = append(out, RunOne(ctx, env, g, c))
		}
	}
	return out
}

// RunExtras executes the checks beyond the benchmark. The profile level
// does not apply to them; --check, --skip and --skip-manual do.
func RunExtras(ctx context.Context, env *Env, ctl *bench.Controls, f Filter) []bench.Result {
	if ctl == nil {
		return nil
	}
	f.Level = 0
	out := Run(ctx, env, ctl, f)
	for i := range out {
		out[i].Extra, out[i].Scored = true, false
	}
	return out
}

// RunOne executes a single check.
func RunOne(ctx context.Context, env *Env, g *bench.Group, c *bench.Check) bench.Result {
	res := bench.Result{
		ID: c.ID, Text: c.Text, Group: g.ID, GroupText: g.Text,
		Type: c.Type, Level: c.Level, Scored: c.Type == bench.Automated,
		Audit: auditText(c), Remediation: c.Remediation, Notes: c.Notes, References: c.References,
	}
	o := evaluate(ctx, env, c)
	res.State, res.Reason, res.Expected, res.Actual, res.Source, res.Evidence =
		o.State, o.Reason, o.Expected, o.Actual, o.Source, o.Evidence
	return res
}

func auditText(c *bench.Check) string {
	switch {
	case c.Audit.Description != "":
		return c.Audit.Description
	case c.Audit.Setting != "":
		return fmt.Sprintf("YSQL: SHOW %s;", c.Audit.Setting)
	case c.Audit.GFlag != nil:
		return fmt.Sprintf("yb-%s flag --%s (curl http://<%s>:%s/api/v1/varz)", c.Audit.GFlag.Server,
			c.Audit.GFlag.Name, c.Audit.GFlag.Server, map[bench.Target]string{bench.TargetMaster: "7000", bench.TargetTServer: "9000"}[c.Audit.GFlag.Server])
	}
	return ""
}

func evaluate(ctx context.Context, env *Env, c *bench.Check) (o Outcome) {
	defer func() {
		if r := recover(); r != nil {
			o = Outcome{State: bench.Warn, Reason: fmt.Sprintf("internal error evaluating check: %v", r)}
		}
	}()
	if skip := targetSkip(env.Node, c); skip != "" {
		return Outcome{State: bench.Skip, Reason: skip}
	}
	// A condition that cannot be read does not skip the check: it is
	// better to judge a setting that may not matter than to hide one.
	if w := c.When; w != nil {
		if v, err := env.Setting(ctx, w.Setting); err == nil {
			if ok, err := w.Holds(v, env.Policy); err == nil && !ok {
				return Outcome{State: bench.Skip, Actual: v.Text, Source: "ysql:" + w.Setting,
					Reason: strings.TrimSpace(fmt.Sprintf("not applicable: %s = %s. %s", w.Setting, v.Text, w.Reason))}
			}
		}
	}
	switch {
	case c.Audit.Builtin != "":
		b, ok := registry[c.Audit.Builtin]
		if !ok {
			return Outcome{State: bench.Warn, Reason: "unknown builtin " + c.Audit.Builtin}
		}
		return b(ctx, env, c)
	case c.Audit.Setting != "":
		v, err := env.Setting(ctx, c.Audit.Setting)
		if err != nil {
			return unavailable("YSQL", err)
		}
		return testOutcome(c, v, env.Policy, "ysql:"+c.Audit.Setting)
	case c.Audit.GFlag != nil:
		s := env.Node.Server(string(c.Audit.GFlag.Server))
		if s == nil {
			return Outcome{State: bench.Skip, Reason: fmt.Sprintf("no yb-%s on this node", c.Audit.GFlag.Server)}
		}
		val, src, ok := s.Flag(c.Audit.GFlag.Name)
		v := bench.Value{Set: ok, Text: val}
		o := testOutcome(c, v, env.Policy, fmt.Sprintf("yb-%s --%s (%s)", c.Audit.GFlag.Server, c.Audit.GFlag.Name, src))
		if src != "varz" {
			o.Evidence = append(o.Evidence, flagSourceNote(s))
		}
		return o
	}
	return Outcome{State: bench.Warn, Reason: "check has no audit source"}
}

func targetSkip(n *collect.Node, c *bench.Check) string {
	if len(c.Targets) == 0 {
		return ""
	}
	for _, t := range c.Targets {
		switch t {
		case bench.TargetNode:
			if n.Master != nil || n.TServer != nil {
				return ""
			}
		case bench.TargetMaster:
			if n.Master != nil {
				return ""
			}
		case bench.TargetTServer:
			if n.TServer != nil {
				return ""
			}
		}
	}
	names := make([]string, 0, len(c.Targets))
	for _, t := range c.Targets {
		names = append(names, string(t))
	}
	return fmt.Sprintf("not applicable: no %s process on this node", strings.Join(names, "/"))
}

func testOutcome(c *bench.Check, v bench.Value, p bench.Policy, source string) Outcome {
	ok, expl, err := c.Tests.Evaluate(v, p)
	actual := v.Text
	if !v.Set {
		actual = "<not set>"
	}
	if err != nil {
		return Outcome{State: bench.Warn, Reason: "could not evaluate tests: " + err.Error(), Actual: actual, Source: source}
	}
	if ok {
		return Outcome{State: bench.Pass, Reason: fmt.Sprintf("%s = %s", source, actual), Expected: expl, Actual: actual, Source: source}
	}
	return Outcome{State: bench.Fail, Reason: fmt.Sprintf("%s = %s, expected %s", source, actual, expl), Expected: expl, Actual: actual, Source: source}
}

func unavailable(what string, err error) Outcome {
	return Outcome{State: bench.Warn, Reason: fmt.Sprintf("could not evaluate: %s unavailable: %v", what, err)}
}

func flagSourceNote(s *collect.Server) string {
	if s.VarzErr != nil {
		return fmt.Sprintf("effective flags unavailable (%v); value taken from command line/flagfile or compiled-in default", s.VarzErr)
	}
	return "value taken from command line/flagfile or compiled-in default"
}

// Setting reads a YSQL run-time parameter (cached).
func (e *Env) Setting(ctx context.Context, name string) (bench.Value, error) {
	if e.YSQL == nil {
		if e.YSQLErr == nil {
			return bench.Value{}, fmt.Errorf("not connected")
		}
		return bench.Value{}, e.YSQLErr
	}
	e.mu.Lock()
	if v, ok := e.settings[name]; ok {
		e.mu.Unlock()
		return v, nil
	}
	e.mu.Unlock()
	rows, err := e.YSQL.Query(ctx, "",
		`SELECT current_setting($1, true) AS value,
		        (SELECT setting FROM pg_settings WHERE name = $1) AS setting,
		        (SELECT vartype FROM pg_settings WHERE name = $1) AS vartype`, name)
	if err != nil {
		return bench.Value{}, err
	}
	v := bench.Value{}
	if len(rows) == 1 {
		r := rows[0]
		v.Text = r["value"]
		// current_setting(missing_ok) returns NULL for unknown parameters;
		// an empty string is a valid value for list parameters but counts
		// as "not set" for the tests.
		v.Set = strings.TrimSpace(v.Text) != ""
		if r["vartype"] == "integer" || r["vartype"] == "real" {
			if f, err := strconv.ParseFloat(r["setting"], 64); err == nil {
				v.Num = &f
			}
		}
	}
	e.mu.Lock()
	if e.settings == nil {
		e.settings = map[string]bench.Value{}
	}
	e.settings[name] = v
	e.mu.Unlock()
	return v, nil
}

// Databases lists connectable databases (cached).
func (e *Env) Databases(ctx context.Context) ([]string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.dbsDone {
		e.dbsDone = true
		if e.YSQL == nil {
			e.dbsErr = e.YSQLErr
		} else {
			e.dbs, e.dbsErr = e.YSQL.Databases(ctx)
		}
	}
	return e.dbs, e.dbsErr
}

// helpers used by builtins

func pass(reason string, ev ...string) Outcome {
	return Outcome{State: bench.Pass, Reason: reason, Evidence: ev}
}
func fail(reason string, ev ...string) Outcome {
	return Outcome{State: bench.Fail, Reason: reason, Evidence: ev}
}
func warn(reason string, ev ...string) Outcome {
	return Outcome{State: bench.Warn, Reason: reason, Evidence: ev}
}
func info(reason string, ev ...string) Outcome {
	return Outcome{State: bench.Info, Reason: reason, Evidence: ev}
}

// capList truncates long evidence lists.
func capList(items []string, max int) []string {
	if len(items) <= max {
		return items
	}
	out := append([]string(nil), items[:max]...)
	return append(out, fmt.Sprintf("... and %d more", len(items)-max))
}

func isTrue(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "on", "1", "yes", "t":
		return true
	}
	return false
}
