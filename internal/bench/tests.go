package bench

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Value is a single audited value, e.g. a YSQL setting or a gflag.
type Value struct {
	// Set is false when the setting/flag does not exist or is empty.
	Set bool
	// Text is the human-readable value (SHOW output, flag value).
	Text string
	// Num is the numeric value in the setting's base unit when one exists
	// (pg_settings.setting for numeric GUCs). Used by gt/gte/lt/lte.
	Num *float64
}

var ops = map[string]bool{
	"eq": true, "noteq": true, "in": true, "notin": true,
	"has": true, "nothave": true, "regex": true,
	"gt": true, "gte": true, "lt": true, "lte": true,
}

func knownOp(op string) bool { return ops[op] }

// Evaluate runs the tests against v and reports whether they pass, along with
// a short explanation of the expectation for the report.
func (t *Tests) Evaluate(v Value, p Policy) (bool, string, error) {
	if t == nil || len(t.TestItems) == 0 {
		return false, "", fmt.Errorf("no tests defined")
	}
	and := !strings.EqualFold(t.BinOp, "or")
	var expl []string
	result := and
	for _, ti := range t.TestItems {
		ok, e, err := ti.evaluate(v, p)
		if err != nil {
			return false, "", err
		}
		expl = append(expl, e)
		if and {
			result = result && ok
		} else {
			result = result || ok
		}
	}
	sep := " AND "
	if !and {
		sep = " OR "
	}
	return result, strings.Join(expl, sep), nil
}

func (ti TestItem) evaluate(v Value, p Policy) (bool, string, error) {
	if ti.Set != nil && ti.Compare == nil {
		if *ti.Set {
			return v.Set, "is set", nil
		}
		return !v.Set, "is not set", nil
	}
	if ti.Compare == nil {
		return false, "", fmt.Errorf("test item without compare or set")
	}
	expected, err := p.Resolve(ti.Compare.Value)
	if err != nil {
		return false, "", err
	}
	op := ti.Compare.Op
	desc := fmt.Sprintf("%s %s", op, describe(expected))
	if !v.Set {
		// A missing value only satisfies negative comparisons.
		switch op {
		case "noteq", "notin", "nothave":
			return true, desc, nil
		}
		return false, desc, nil
	}
	actual := strings.TrimSpace(v.Text)
	switch op {
	case "eq":
		return strings.EqualFold(actual, scalar(expected)), desc, nil
	case "noteq":
		return !strings.EqualFold(actual, scalar(expected)), desc, nil
	case "in":
		return containsFold(list(expected), actual), desc, nil
	case "notin":
		return !containsFold(list(expected), actual), desc, nil
	case "has":
		items := splitList(actual)
		for _, want := range list(expected) {
			if !containsFold(items, want) {
				return false, desc, nil
			}
		}
		return true, desc, nil
	case "nothave":
		items := splitList(actual)
		for _, bad := range list(expected) {
			if containsFold(items, bad) {
				return false, desc, nil
			}
		}
		return true, desc, nil
	case "regex":
		re, err := regexp.Compile(scalar(expected))
		if err != nil {
			return false, "", fmt.Errorf("bad regex %q: %w", scalar(expected), err)
		}
		return re.MatchString(actual), desc, nil
	case "gt", "gte", "lt", "lte":
		want, err := strconv.ParseFloat(scalar(expected), 64)
		if err != nil {
			return false, "", fmt.Errorf("compare %s needs a number, got %q", op, scalar(expected))
		}
		var got float64
		if v.Num != nil {
			got = *v.Num
		} else if got, err = strconv.ParseFloat(actual, 64); err != nil {
			return false, desc, nil //nolint:nilerr // a non-numeric value fails the comparison
		}
		switch op {
		case "gt":
			return got > want, desc, nil
		case "gte":
			return got >= want, desc, nil
		case "lt":
			return got < want, desc, nil
		default:
			return got <= want, desc, nil
		}
	}
	return false, "", fmt.Errorf("unknown op %q", op)
}

func scalar(v any) string {
	switch x := v.(type) {
	case []string:
		return strings.Join(x, ",")
	case []any:
		return strings.Join(list(x), ",")
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

func list(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, fmt.Sprint(e))
		}
		return out
	case nil:
		return nil
	default:
		return splitList(fmt.Sprint(x))
	}
}

func describe(v any) string {
	l := list(v)
	if len(l) == 1 {
		return fmt.Sprintf("%q", l[0])
	}
	return "[" + strings.Join(l, ", ") + "]"
}

// splitList splits a comma separated GUC/flag value, trimming spaces and quotes.
func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.Trim(strings.TrimSpace(part), `'"`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func containsFold(items []string, s string) bool {
	for _, it := range items {
		if strings.EqualFold(strings.TrimSpace(it), strings.TrimSpace(s)) {
			return true
		}
	}
	return false
}
