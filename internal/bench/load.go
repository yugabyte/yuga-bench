package bench

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Config is cfg/config.yaml.
type Config struct {
	DefaultBenchmark string                    `yaml:"default_benchmark"`
	Benchmarks       map[string]BenchmarkEntry `yaml:"benchmarks"`
	VersionMapping   []VersionRule             `yaml:"version_mapping"`
}

// BenchmarkEntry points at the files of one benchmark.
type BenchmarkEntry struct {
	Title  string `yaml:"title"`
	File   string `yaml:"file"`
	Policy string `yaml:"policy"`
	// Extras is an optional file of checks beyond the benchmark.
	Extras string `yaml:"extras"`
}

// VersionRule maps a minimum YugabyteDB series to a benchmark.
type VersionRule struct {
	Min       string `yaml:"min"`
	Benchmark string `yaml:"benchmark"`
	Warning   string `yaml:"warning"`
}

// Releases is cfg/releases.yaml.
type Releases struct {
	Updated string    `yaml:"updated"`
	Series  []Release `yaml:"series"`
}

// Release is one YugabyteDB release series.
type Release struct {
	Series           string `yaml:"series"`
	Kind             string `yaml:"kind"`
	Released         string `yaml:"released"`
	EndOfMaintenance string `yaml:"end_of_maintenance"`
	EndOfLife        string `yaml:"end_of_life"`
	// Latest is the newest patch release of the series, when known.
	Latest string `yaml:"latest"`
}

// CompareVersions orders two dotted versions ("2025.2.9.1") numerically.
// Missing components count as zero; a build suffix is ignored.
func CompareVersions(a, b string) int {
	pa, pb := versionRe.FindStringSubmatch(a), versionRe.FindStringSubmatch(b)
	for i := 1; i <= 4; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Bundle is everything needed to run one benchmark.
type Bundle struct {
	ID       string
	Controls *Controls
	// Extras holds checks beyond the benchmark, or nil. They are run and
	// reported apart from Controls and never scored.
	Extras   *Controls
	Policy   Policy
	Releases *Releases
	Config   *Config
}

// Source returns the filesystem to load definitions from: the embedded one,
// or a directory given with --config-dir.
func Source(embedded fs.FS, dir string) fs.FS {
	if dir == "" {
		return embedded
	}
	return os.DirFS(dir)
}

// LoadConfig reads config.yaml.
func LoadConfig(fsys fs.FS) (*Config, error) {
	var c Config
	if err := readYAML(fsys, "config.yaml", &c); err != nil {
		return nil, err
	}
	if c.DefaultBenchmark == "" || len(c.Benchmarks) == 0 {
		return nil, fmt.Errorf("config.yaml: default_benchmark and benchmarks are required")
	}
	return &c, nil
}

// Load reads one benchmark with its default policy and the release table.
func Load(fsys fs.FS, cfg *Config, id string) (*Bundle, error) {
	entry, ok := cfg.Benchmarks[id]
	if !ok {
		var ids []string
		for k := range cfg.Benchmarks {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		return nil, fmt.Errorf("unknown benchmark %q (available: %s)", id, strings.Join(ids, ", "))
	}
	var ctl Controls
	if err := readYAML(fsys, entry.File, &ctl); err != nil {
		return nil, err
	}
	if err := ctl.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", entry.File, err)
	}
	pol := Policy{}
	if entry.Policy != "" {
		if err := readYAML(fsys, entry.Policy, &pol); err != nil {
			return nil, err
		}
	}
	var rel Releases
	if err := readYAML(fsys, "releases.yaml", &rel); err != nil {
		return nil, err
	}
	b := &Bundle{ID: id, Controls: &ctl, Policy: pol, Releases: &rel, Config: cfg}
	if entry.Extras != "" {
		var ex Controls
		if err := readYAML(fsys, entry.Extras, &ex); err != nil {
			return nil, err
		}
		if err := ex.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %w", entry.Extras, err)
		}
		ids := map[string]bool{}
		for _, c := range ctl.AllChecks() {
			ids[c.ID] = true
		}
		for _, c := range ex.AllChecks() {
			if ids[c.ID] {
				return nil, fmt.Errorf("%s: check id %s is already used by %s", entry.Extras, c.ID, entry.File)
			}
		}
		b.Extras = &ex
	}
	return b, nil
}

func readYAML(fsys fs.FS, name string, out any) error {
	data, err := fs.ReadFile(fsys, path.Clean(name))
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	return nil
}

// BenchmarkFor picks the benchmark for a YugabyteDB version string. It returns
// the default benchmark when the version is unknown.
func (c *Config) BenchmarkFor(version string) (id, warning string) {
	s, ok := ParseSeries(version)
	if !ok {
		return c.DefaultBenchmark, ""
	}
	for _, r := range c.VersionMapping {
		min, ok := ParseSeries(r.Min)
		if ok && CompareSeries(s, min) >= 0 {
			return r.Benchmark, r.Warning
		}
	}
	return c.DefaultBenchmark, fmt.Sprintf("no benchmark is mapped to YugabyteDB %s; using %s", version, c.DefaultBenchmark)
}

var versionRe = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

// Series is a release series, e.g. {2025, 2} or {2, 20}.
type Series [2]int

func (s Series) String() string { return fmt.Sprintf("%d.%d", s[0], s[1]) }

// ParseSeries extracts the release series from strings such as
// "2025.2.1.0-b123", "2.20.7.0" or "PostgreSQL 15.2-YB-2025.2.1.0-b0 ...".
func ParseSeries(v string) (Series, bool) {
	if i := strings.Index(v, "-YB-"); i >= 0 {
		v = v[i+4:]
	}
	m := versionRe.FindStringSubmatch(v)
	if m == nil {
		return Series{}, false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return Series{a, b}, true
}

// ParseVersion extracts the full dotted version (e.g. 2025.2.1.0).
func ParseVersion(v string) string {
	if i := strings.Index(v, "-YB-"); i >= 0 {
		v = v[i+4:]
	}
	return versionRe.FindString(v)
}

// CompareSeries orders two series.
func CompareSeries(a, b Series) int {
	for i := 0; i < 2; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// SupportStatus describes where a release series is in its lifecycle.
type SupportStatus struct {
	Release *Release
	// State is one of: supported, extended, eol, preview, unknown-newer,
	// unknown-older.
	State string
}

// Lookup returns the support status of a series at time now.
func (r *Releases) Lookup(s Series, now time.Time) SupportStatus {
	var newest, oldest *Series
	for i := range r.Series {
		rel := &r.Series[i]
		rs, ok := ParseSeries(rel.Series)
		if !ok {
			continue
		}
		if newest == nil || CompareSeries(rs, *newest) > 0 {
			n := rs
			newest = &n
		}
		if oldest == nil || CompareSeries(rs, *oldest) < 0 {
			o := rs
			oldest = &o
		}
		if CompareSeries(rs, s) != 0 {
			continue
		}
		if strings.EqualFold(rel.Kind, "preview") {
			return SupportStatus{Release: rel, State: "preview"}
		}
		eol, err1 := time.Parse("2006-01-02", rel.EndOfLife)
		eom, err2 := time.Parse("2006-01-02", rel.EndOfMaintenance)
		switch {
		case err1 == nil && !now.Before(eol):
			return SupportStatus{Release: rel, State: "eol"}
		case err2 == nil && !now.Before(eom):
			return SupportStatus{Release: rel, State: "extended"}
		default:
			return SupportStatus{Release: rel, State: "supported"}
		}
	}
	if newest != nil && CompareSeries(s, *newest) > 0 {
		return SupportStatus{State: "unknown-newer"}
	}
	if oldest != nil && CompareSeries(s, *oldest) < 0 {
		return SupportStatus{State: "eol"}
	}
	// Unlisted series between known ones: old-style odd minor numbers were
	// preview releases.
	if s[0] < 2024 && s[1]%2 == 1 {
		return SupportStatus{State: "preview"}
	}
	return SupportStatus{State: "unknown-older"}
}
