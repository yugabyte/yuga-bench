package bench

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Policy holds organisation-specific values that CIS leaves to "your
// organization's policy" (allowed log destinations, approved superusers, ...).
// Each benchmark ships defaults in policy.yaml; users override them with
// --policy <file>.
type Policy map[string]any

var policyRef = regexp.MustCompile(`^\$\{policy\.([A-Za-z0-9_]+)\}$`)

// Resolve replaces a ${policy.name} reference with the policy value.
func (p Policy) Resolve(v any) (any, error) {
	s, ok := v.(string)
	if !ok {
		return v, nil
	}
	m := policyRef.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return v, nil
	}
	val, ok := p[m[1]]
	if !ok {
		return nil, fmt.Errorf("unknown policy key %q", m[1])
	}
	return val, nil
}

// Strings returns a policy value as a string list.
func (p Policy) Strings(key string) []string {
	return list(p[key])
}

// String returns a policy value as a string.
func (p Policy) String(key string) string {
	return scalar(p[key])
}

// Bool returns a policy value as a bool.
func (p Policy) Bool(key string) bool {
	switch v := p[key].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true")
	}
	return false
}

// Merge overlays other on top of p. Unknown keys are rejected so typos in a
// user policy file do not silently fall back to defaults.
func (p Policy) Merge(other Policy) error {
	var unknown []string
	for k, v := range other {
		if _, ok := p[k]; !ok {
			unknown = append(unknown, k)
			continue
		}
		p[k] = v
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("unknown policy keys: %s", strings.Join(unknown, ", "))
	}
	return nil
}

// Overrides lists the keys of other whose value differs from p, sorted by
// key. Call it before Merge. Keys p does not have are left to Merge to reject.
//
// Reports never contain passwords, so the values of *_credentials keys (the
// default logins tried by 5.2 and 5.7) are not shown.
func (p Policy) Overrides(other Policy) []PolicyOverride {
	var out []PolicyOverride
	for k, v := range other {
		def, ok := p[k]
		if !ok || policyValue(def) == policyValue(v) {
			continue
		}
		o := PolicyOverride{Key: k, Default: policyValue(def), Value: policyValue(v)}
		if strings.HasSuffix(k, "_credentials") {
			o.Default, o.Value = redacted, redacted
		}
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

const redacted = "(not shown)"

// policyValue renders a policy value on one line, as YAML flow style would.
func policyValue(v any) string {
	if l, ok := v.([]any); ok {
		parts := make([]string, len(l))
		for i, e := range l {
			parts[i] = fmt.Sprint(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return fmt.Sprint(v)
}

// LoadPolicyFile reads a user policy override file.
func LoadPolicyFile(path string) (Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePolicy(data)
}

// ParsePolicy parses policy YAML.
func ParsePolicy(data []byte) (Policy, error) {
	p := Policy{}
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	return p, nil
}
