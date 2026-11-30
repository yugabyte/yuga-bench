// Command e2e is the CI harness for running yuga-bench against real
// YugabyteDB releases. It is not shipped with yuga-bench.
//
//	go run ./test/e2e resolve 2025.2 2026.1 2026.2     # GitHub Actions matrix JSON
//	go run ./test/e2e verify -series 2025.2 report.json
//	go run ./test/e2e consistency -profiles test/e2e/profiles/default a/report.json b/report.json
//	go run ./test/e2e profile -applies-to 2026 -o test/e2e/profiles/default/yugabyted-default-2026.yaml reports/*.json
//	go run ./test/e2e check -profiles test/e2e/profiles/default report.json
//	go run ./test/e2e assert -no-fail -automated-pass report.json      # hardened node
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/e2e"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "resolve":
		err = resolve(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	case "consistency":
		err = consistency(os.Args[2:])
	case "profile":
		err = profile(os.Args[2:])
	case "check":
		err = check(os.Args[2:])
	case "assert":
		err = assertCmd(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "e2e:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: e2e resolve|verify|consistency|profile|check|assert ...")
	os.Exit(2)
}

// resolve prints a GitHub Actions matrix of the newest image per series.
// Series without a published image are skipped with a notice, so a series
// can be listed before it ships and is picked up automatically.
func resolve(args []string) error {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	repo := fs.String("repo", "yugabytedb/yugabyte", "Docker Hub repository")
	_ = fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	type entry struct {
		Series string `json:"series"`
		Image  string `json:"image"`
	}
	var include []entry
	for _, s := range fs.Args() {
		tags, err := e2e.HubTags(ctx, *repo, s+".")
		if err != nil {
			return fmt.Errorf("list tags for %s: %w", s, err)
		}
		tag := e2e.NewestTag(tags, s)
		if tag == "" {
			fmt.Fprintf(os.Stderr, "::notice::YugabyteDB %s has no published image in %s yet; skipping it\n", s, *repo)
			continue
		}
		fmt.Fprintf(os.Stderr, "%s -> %s:%s\n", s, *repo, tag)
		include = append(include, entry{Series: s, Image: *repo + ":" + tag})
	}
	if len(include) == 0 {
		return fmt.Errorf("no images found for %v", fs.Args())
	}
	out, _ := json.Marshal(map[string]any{"include": include})
	fmt.Println(string(out))
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	series := fs.String("series", "", "expected release series")
	checks := fs.Int("checks", 54, "expected number of results")
	_ = fs.Parse(args)
	failed := false
	for _, path := range fs.Args() {
		r, err := e2e.LoadReport(path)
		if err != nil {
			return err
		}
		problems := e2e.Verify(r, *series, *checks)
		for _, p := range problems {
			fmt.Printf("::error title=yuga-bench %s::%s\n", e2e.Series(r), p)
		}
		if len(problems) > 0 {
			failed = true
			continue
		}
		t := r.Totals
		fmt.Printf("%s (%s): OK — PASS %d FAIL %d WARN %d INFO %d SKIP %d, automated compliance %.1f%%\n",
			path, r.Metadata.YBVersion, t.Pass, t.Fail, t.Warn, t.Info, t.Skip, t.Score)
	}
	if failed {
		return fmt.Errorf("yuga-bench run is broken")
	}
	return nil
}

func loadAll(paths []string) (map[string]*bench.Report, error) {
	out := map[string]*bench.Report{}
	for _, p := range paths {
		r, err := e2e.LoadReport(p)
		if err != nil {
			return nil, err
		}
		label := r.Metadata.YBVersion
		if _, dup := out[label]; dup {
			label += " (" + filepath.Base(filepath.Dir(p)) + ")"
		}
		out[label] = r
	}
	return out, nil
}

func loadProfiles(dir string) (e2e.ProfileSet, error) {
	if dir == "" {
		return nil, nil
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, nil //nolint:nilerr // no profiles directory means no profiles
	}
	return e2e.LoadProfiles(dir)
}

func consistency(args []string) error {
	fs := flag.NewFlagSet("consistency", flag.ExitOnError)
	dir := fs.String("profiles", "", "profiles directory; a FAIL difference is accepted when the series' profiles also differ")
	_ = fs.Parse(args)
	profiles, err := loadProfiles(*dir)
	if err != nil {
		return err
	}
	reports, err := loadAll(fs.Args())
	if err != nil {
		return err
	}
	if len(reports) < 2 {
		fmt.Println("only one release series ran; nothing to compare")
		return nil
	}
	hard, expected, soft := e2e.Consistency(reports, profiles)
	for _, d := range expected {
		fmt.Printf("::notice title=expected difference between release families::%s\n", d)
	}
	for _, s := range soft {
		fmt.Printf("::warning title=state differs across series::%s\n", s)
	}
	for _, h := range hard {
		fmt.Printf("::error title=FAIL differs across series::%s\n", h)
	}
	if len(hard) > 0 {
		return fmt.Errorf("%d control(s) FAIL on some release series but not others, and the profiles do not expect it", len(hard))
	}
	fmt.Printf("FAIL sets agree across %d release series (%d expected difference(s) between profiles)\n", len(reports), len(expected))
	return nil
}

func profile(args []string) error {
	fs := flag.NewFlagSet("profile", flag.ExitOnError)
	out := fs.String("o", "", "write the profile here (default stdout)")
	applies := fs.String("applies-to", "", "comma separated series prefixes the profile covers, e.g. 2026 or 2025.2 (required)")
	desc := fs.String("description", "Default single-node yugabyted install (docker image, no flags)", "profile description")
	_ = fs.Parse(args)
	if *applies == "" {
		return fmt.Errorf("-applies-to is required")
	}
	var prefixes []string
	for _, a := range strings.Split(*applies, ",") {
		if a = strings.TrimSpace(a); a != "" {
			prefixes = append(prefixes, a)
		}
	}
	all, err := loadAll(fs.Args())
	if err != nil {
		return err
	}
	// Only use reports from the series this profile covers.
	selector := e2e.ProfileSet{{AppliesTo: prefixes}}
	reports := map[string]*bench.Report{}
	for l, r := range all {
		if selector.For(e2e.Series(r)) != nil {
			reports[l] = r
		}
	}
	if len(reports) == 0 {
		return fmt.Errorf("none of the %d reports is from series %s", len(all), *applies)
	}
	p := e2e.BuildProfile(*desc, prefixes, reports)
	data, err := p.Marshal()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "profile for %s built from %d report(s)\n", *applies, len(reports))
	if u := p.Unstable(); len(u) > 0 {
		fmt.Fprintf(os.Stderr, "controls that varied across runs: %s\n", strings.Join(u, ", "))
	}
	if *out == "" {
		_, err = os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(*out, data, 0o644)
}

func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	dir := fs.String("profiles", "", "profiles directory (the profile is chosen by the report's release series)")
	_ = fs.Parse(args)
	profiles, err := e2e.LoadProfiles(*dir)
	if err != nil {
		return err
	}
	failed := false
	for _, rp := range fs.Args() {
		r, err := e2e.LoadReport(rp)
		if err != nil {
			return err
		}
		series := e2e.Series(r)
		p := profiles.For(series)
		if p == nil {
			fmt.Printf("::error title=no default profile::no profile in %s covers YugabyteDB %s; add one with 'go run ./test/e2e profile -applies-to ...'\n", *dir, series)
			failed = true
			continue
		}
		problems := p.Check(r)
		for _, pr := range problems {
			fmt.Printf("::error title=deviates from %s (%s)::%s\n", p.Path(), r.Metadata.YBVersion, pr)
		}
		if len(problems) > 0 {
			failed = true
		} else {
			fmt.Printf("%s (%s) matches %s\n", rp, r.Metadata.YBVersion, p.Path())
		}
	}
	if failed {
		return fmt.Errorf("results deviate from the default profile; if the change is intended, regenerate the profile")
	}
	return nil
}

// assertCmd enforces the hardened-node bar: no control FAILs and every
// automated (scored) control PASSes.
func assertCmd(args []string) error {
	fs := flag.NewFlagSet("assert", flag.ExitOnError)
	noFail := fs.Bool("no-fail", true, "no control may FAIL")
	autoPass := fs.Bool("automated-pass", true, "every automated control must PASS")
	_ = fs.Parse(args)
	failed := false
	for _, path := range fs.Args() {
		r, err := e2e.LoadReport(path)
		if err != nil {
			return err
		}
		for _, p := range e2e.Assert(r, *noFail, *autoPass) {
			fmt.Printf("::error title=hardened node does not pass (%s)::%s\n", r.Metadata.YBVersion, p)
			failed = true
		}
		if !failed {
			fmt.Printf("%s (%s): no FAIL, all automated controls PASS (score %.1f%%)\n", path, r.Metadata.YBVersion, r.Totals.Score)
		}
	}
	if failed {
		return fmt.Errorf("hardened node does not pass yuga-bench")
	}
	return nil
}
