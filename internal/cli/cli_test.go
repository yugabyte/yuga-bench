package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

func fixtureRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(p, c string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"/opt/yb/bin/yb-tserver", "--flagfile=/opt/yb/conf/server.conf"}
	write("/proc/4242/cmdline", strings.Join(args, "\x00")+"\x00")
	write("/proc/4242/status", "Name:\tyb-tserver\nUmask:\t0077\nUid:\t994\t994\t994\t994\n")
	write("/opt/yb/conf/server.conf", "--ysql_enable_auth=false\n--tserver_master_addrs=127.0.0.1:7100\n")
	write("/etc/passwd", "yugabyte:x:994:991::/home/yugabyte:/bin/bash\n")
	write("/etc/group", "yugabyte:x:991:\n")
	return root
}

func webUI(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/varz":
			fmt.Fprint(w, `{"flags":[{"name":"ysql_enable_auth","value":"true"},{"name":"use_cassandra_authentication","value":"true"}]}`)
		case "/api/v1/version-info":
			fmt.Fprint(w, `{"version_number":"2025.2.1.0","build_number":"7"}`)
		case "/api/v1/masters":
			fmt.Fprint(w, `{"masters":[{"instance_id":{"permanent_uuid":"m"},"role":"LEADER"}]}`)
		case "/api/v1/health-check":
			fmt.Fprint(w, `{"dead_nodes":[],"under_replicated_tablets":[]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewRoot()
	var out, errb bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errb)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String() + errb.String(), err
}

func TestRunAllFormats(t *testing.T) {
	root := fixtureRoot(t)
	srv := webUI(t)
	base := []string{"--host-root", root, "--tserver-url", srv.URL, "--master-url", srv.URL,
		"--skip-ysql", "--skip-ycql", "--no-probes", "--timeout", "2s"}

	out, err := run(t, append(base, "--format", "text", "--no-color")...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"[PASS] 5.6 Ensure ysql_enable_auth is set to true", "YugabyteDB: 2025.2.1.0-b7", "== Summary =="} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}

	dir := t.TempDir()
	for _, f := range []string{"json", "junit", "csv", "html"} {
		file := filepath.Join(dir, "report."+f)
		if out, err := run(t, append(base, "--format", f, "--output", file)...); err != nil {
			t.Fatalf("%s: %v\n%s", f, err, out)
		}
		data, err := os.ReadFile(file)
		if err != nil || len(data) == 0 {
			t.Fatalf("%s: empty report (%v)", f, err)
		}
		switch f {
		case "json":
			var rep bench.Report
			if err := json.Unmarshal(data, &rep); err != nil {
				t.Fatal(err)
			}
			if len(rep.Results) != 54 || rep.Metadata.Benchmark != "cis-2.0" || rep.Metadata.SchemaVersion == "" {
				t.Fatalf("json report: %d results, meta %+v", len(rep.Results), rep.Metadata)
			}
			if len(rep.Extras) != 11 || rep.Totals.Extras == nil || !rep.Extras[0].Extra || rep.Extras[0].Scored {
				t.Fatalf("json report: %d checks beyond CIS, totals %+v", len(rep.Extras), rep.Totals.Extras)
			}
			if out, err := run(t, append(base, "--format", "json", "--no-extras")...); err != nil || strings.Contains(out, `"extras"`) {
				t.Fatalf("--no-extras still reports checks beyond CIS (%v)", err)
			}
		case "junit":
			var v struct {
				Tests int `xml:"tests,attr"`
			}
			if err := xml.Unmarshal(data, &v); err != nil || v.Tests != 54 {
				t.Fatalf("junit: %v tests=%d", err, v.Tests)
			}
		case "html":
			if !strings.Contains(string(data), "<title>yuga-bench report") || strings.Contains(string(data), "http://cdn") {
				t.Fatal("html report malformed or references external assets")
			}
		}
	}
}

func TestExitCode(t *testing.T) {
	root := fixtureRoot(t)
	srv := webUI(t)
	_, err := run(t, "--host-root", root, "--tserver-url", srv.URL, "--master-url", srv.URL,
		"--skip-ysql", "--skip-ycql", "--no-probes", "--exit-code", "3", "--format", "json", "--output", filepath.Join(t.TempDir(), "r.json"))
	var ee ExitError
	if !errors.As(err, &ee) || ee.Code != 3 {
		t.Fatalf("want exit code 3 (fixture has failing checks), got %v", err)
	}
}

func TestPolicyOverride(t *testing.T) {
	root := fixtureRoot(t)
	srv := webUI(t)
	pol := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(pol, []byte("not_a_key: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := run(t, "--host-root", root, "--tserver-url", srv.URL, "--skip-ysql", "--skip-ycql", "--policy", pol)
	if err == nil || !strings.Contains(err.Error(), "not_a_key") {
		t.Fatalf("expected unknown policy key error, got %v", err)
	}
}

// The report must say which policy its results were judged against.
func TestPolicyRecordedInReport(t *testing.T) {
	root := fixtureRoot(t)
	srv := webUI(t)
	dir := t.TempDir()
	base := []string{"--host-root", root, "--tserver-url", srv.URL, "--master-url", srv.URL,
		"--skip-ysql", "--skip-ycql", "--no-probes", "--timeout", "2s", "--format", "json"}
	scan := func(name string, args ...string) *bench.PolicyInfo {
		t.Helper()
		file := filepath.Join(dir, name)
		if out, err := run(t, append(append(base, "--output", file), args...)...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var rep bench.Report
		if err := json.Unmarshal(data, &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Metadata.Policy == nil {
			t.Fatal("report has no policy metadata")
		}
		return rep.Metadata.Policy
	}

	if p := scan("default.json"); p.Source != "default" || p.SHA256 != "" || len(p.Overrides) != 0 {
		t.Errorf("default run: policy = %+v", p)
	}

	pol := filepath.Join(dir, "p.yaml")
	content := "log_destinations: [stderr, syslog]\nlog_hostname: \"off\"\n"
	if err := os.WriteFile(pol, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	p := scan("policy.json", "--policy", pol)
	if p.Source != pol || p.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(content))) {
		t.Errorf("policy run: source = %q, sha256 = %q", p.Source, p.SHA256)
	}
	want := bench.PolicyOverride{Key: "log_destinations", Default: "[stderr]", Value: "[stderr, syslog]"}
	if len(p.Overrides) != 1 || p.Overrides[0] != want {
		t.Errorf("policy run: overrides = %+v, want only %+v", p.Overrides, want)
	}
}

func TestBaseline(t *testing.T) {
	root := fixtureRoot(t)
	srv := webUI(t)
	dir := t.TempDir()
	base := []string{"--host-root", root, "--tserver-url", srv.URL, "--master-url", srv.URL,
		"--skip-ysql", "--skip-ycql", "--no-probes", "--timeout", "2s"}
	first := filepath.Join(dir, "first.json")
	if out, err := run(t, append(base, "--format", "json", "--output", first)...); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}

	// The same node again: nothing changed, so --fail-on-regression passes.
	out, err := run(t, append(base, "--no-color", "--baseline", first, "--fail-on-regression")...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "0 regressed, 0 improved, 54 unchanged") {
		t.Errorf("text output missing the comparison\n%s", out)
	}

	// Make the baseline better than the node is: 5.6 passes in the fixture, so
	// a baseline where every control passed has the failing ones regressed.
	var rep bench.Report
	data, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	fails := 0
	for i := range rep.Results {
		if rep.Results[i].State == bench.Fail {
			fails++
			rep.Results[i].State = bench.Pass
		}
	}
	if fails == 0 {
		t.Fatal("fixture has no failing checks")
	}
	better := filepath.Join(dir, "better.json")
	data, _ = json.Marshal(rep)
	if err := os.WriteFile(better, data, 0o600); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(dir, "second.json")
	args := append(base, "--format", "json", "--output", second, "--baseline", better)
	if out, err := run(t, args...); err != nil {
		t.Fatalf("without --fail-on-regression a regression must not fail the run: %v\n%s", err, out)
	}
	var got bench.Report
	data, _ = os.ReadFile(second)
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.Comparison == nil || got.Comparison.Regressed != fails || got.Comparison.Baseline.File != better {
		t.Fatalf("comparison = %+v, want %d regressed", got.Comparison, fails)
	}

	var ee ExitError
	if _, err := run(t, append(args, "--fail-on-regression")...); !errors.As(err, &ee) || ee.Code != 1 {
		t.Errorf("--fail-on-regression: want exit code 1, got %v", err)
	}
	if _, err := run(t, append(args, "--fail-on-regression", "--exit-code", "4")...); !errors.As(err, &ee) || ee.Code != 4 {
		t.Errorf("--fail-on-regression --exit-code 4: want exit code 4, got %v", err)
	}

	// Bad input is refused before the scan.
	if _, err := run(t, append(base, "--fail-on-regression")...); err == nil || !strings.Contains(err.Error(), "needs --baseline") {
		t.Errorf("--fail-on-regression alone: got %v", err)
	}
	if _, err := run(t, append(base, "--baseline", filepath.Join(dir, "missing.json"))...); err == nil || !strings.Contains(err.Error(), "--baseline") {
		t.Errorf("missing baseline: got %v", err)
	}
}

func TestNoProcesses(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "proc"), 0o755)
	_, err := run(t, "--host-root", root)
	if err == nil || !strings.Contains(err.Error(), "no yb-tserver process") {
		t.Fatalf("got %v", err)
	}
}

func TestMasterOnlyNodeRejected(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "proc", "7")
	_ = os.MkdirAll(dir, 0o755)
	_ = os.WriteFile(filepath.Join(dir, "cmdline"), []byte("/opt/yb/bin/yb-master\x00--master_addresses=127.0.0.1:7100\x00"), 0o644)
	_, err := run(t, "--host-root", root, "--master-url", "http://127.0.0.1:1")
	if err == nil || !strings.Contains(err.Error(), "runs only yb-master") {
		t.Fatalf("got %v", err)
	}
}

func TestListAndPolicyCommands(t *testing.T) {
	out, err := run(t, "list")
	if err != nil || !strings.Contains(out, "8.1") || !strings.Contains(out, "gflag:tserver:ysql_enable_auth") {
		t.Fatalf("list: %v\n%s", err, out)
	}
	out, err = run(t, "policy")
	if err != nil || !strings.Contains(out, "ysql_admin_roles") {
		t.Fatalf("policy: %v\n%s", err, out)
	}
}
