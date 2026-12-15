package harden

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/yugabyte/yuga-bench/internal/collect"
)

// ybReadCSV is a port of yb::ReadCSVValues (src/yb/util/csv_util.cc), the
// parser YugabyteDB applies to ysql_pg_conf_csv and ysql_hba_conf_csv.
func ybReadCSV(t *testing.T, csv string) []string {
	t.Helper()
	exp := regexp.MustCompile(`^(?:([^,"]+)|(?:"((?:[^"]|(?:""))*)"))(?:(?:,)|(?:$))`)
	var out []string
	rest := csv
	for rest != "" {
		m := exp.FindStringSubmatchIndex(rest)
		if m == nil {
			t.Fatalf("malformed CSV at %q", rest)
		}
		if m[4] >= 0 {
			out = append(out, strings.ReplaceAll(rest[m[4]:m[5]], `""`, `"`))
		} else {
			out = append(out, rest[m[2]:m[3]])
		}
		rest = rest[m[1]:]
	}
	return out
}

func TestPgConfCSVParsesLikeYugabyteDB(t *testing.T) {
	s := DefaultSettings()
	s.Yugabyted = true
	want := s.PgConf()
	got := ybReadCSV(t, CSV(want))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("round trip mismatch:\n got %q\nwant %q", got, want)
	}
	if want[0] != "yb_enable_cbo=on" {
		t.Fatal("yugabyted target must set yb_enable_cbo first so yugabyted does not override ysql_pg_conf_csv")
	}
	joined := strings.Join(want, " ")
	for _, k := range []string{"log_connections=on", "log_disconnections=on", "log_truncate_on_rotation=on",
		"log_error_verbosity=verbose", "pgaudit.log='write,ddl,role,misc'", "%m [%p]: [%l-1] db=%d,user=%u,app=%a,client=%h",
		"log_statement='ddl'", "syslog_ident='yugabyte'", "password_encryption='scram-sha-256'"} {
		if !strings.Contains(joined, k) {
			t.Errorf("missing %s", k)
		}
	}
	if got := ybReadCSV(t, CSV(s.HBA())); len(got) != 2 || got[1] != "hostnossl all all all reject" {
		t.Fatalf("hba: %q", got)
	}
}

func TestTServerFlagsCoverControls(t *testing.T) {
	s := DefaultSettings()
	s.CertsDir = "/opt/certs"
	f := s.TServerFlags()
	for k, v := range map[string]string{
		"ysql_enable_auth": "true", "use_cassandra_authentication": "true", "ycql_enable_audit_log": "true",
		"use_node_to_node_encryption": "true", "use_client_to_server_encryption": "true",
		"allow_insecure_connections": "false", "ysql_auth_method": "scram-sha-256", "certs_dir": "/opt/certs",
		"node_to_node_encryption_use_client_certificates": "true",
	} {
		if f[k] != v {
			t.Errorf("--%s=%q, want %q", k, f[k], v)
		}
	}
	m := s.MasterFlags()
	if m["use_node_to_node_encryption"] != "true" || m["allow_insecure_connections"] != "false" ||
		m["node_to_node_encryption_use_client_certificates"] != "true" {
		t.Errorf("master flags: %v", m)
	}
	ff := Flagfile("tserver", f)
	if !strings.Contains(ff, "\n--ysql_hba_conf_csv=hostssl all all all scram-sha-256,hostnossl all all all reject\n") {
		t.Fatalf("flagfile:\n%s", ff)
	}
	// The flagfile must be readable by yuga-bench's own flag parser.
	dir := t.TempDir()
	p := filepath.Join(dir, "ts.flags")
	_ = os.WriteFile(p, []byte(ff), 0o600)
	parsed, _, err := collect.ParseFlags(collect.Host{Root: "/"}, []string{"yb-tserver", "--flagfile=" + p})
	if err != nil || parsed["ysql_pg_conf_csv"] != f["ysql_pg_conf_csv"] {
		t.Fatalf("ParseFlags: %v %q", err, parsed["ysql_pg_conf_csv"])
	}
}

func TestPasswordsAndCredentials(t *testing.T) {
	a, _ := NewPassword(24)
	b, _ := NewPassword(24)
	if len(a) != 24 || a == b || strings.ContainsAny(a, `'"\ $`) {
		t.Fatalf("bad passwords %q %q", a, b)
	}
	p := filepath.Join(t.TempDir(), "credentials.env")
	c := Credentials{KeyYSQLPassword: a, KeyYCQLUser: "ycql_admin"}
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("credentials mode %o", st.Mode().Perm())
	}
	got, err := LoadCredentials(p)
	if err != nil || got[KeyYSQLPassword] != a || got[KeyYCQLUser] != "ycql_admin" {
		t.Fatalf("load: %v %v", got, err)
	}
	if empty, err := LoadCredentials(p + ".missing"); err != nil || len(empty) != 0 {
		t.Fatal("missing credentials file should be empty, not an error")
	}
}

func TestGenerateCerts(t *testing.T) {
	dir, caDir := t.TempDir(), filepath.Join(t.TempDir(), "ca")
	if err := GenerateCerts(dir, caDir, "yb-node-1", []string{"10.0.0.5", "localhost"}, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if !HaveCerts(dir, "yb-node-1") {
		t.Fatal("certs not written with YugabyteDB names")
	}
	caPath, crtPath, keyPath := CertFiles(dir, "yb-node-1")
	if st, _ := os.Stat(keyPath); st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %o", st.Mode().Perm())
	}
	pool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(caPath)
	pool.AppendCertsFromPEM(caPEM)
	crtPEM, _ := os.ReadFile(crtPath)
	blk, _ := pem.Decode(crtPEM)
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"yb-node-1", "10.0.0.5", "localhost"} {
		if _, err := crt.Verify(x509.VerifyOptions{Roots: pool, DNSName: name,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Errorf("verify %s: %v", name, err)
		}
	}
	// A second node reuses the same CA.
	if err := GenerateCerts(dir, caDir, "yb-node-2", nil, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	ca2, _ := os.ReadFile(caPath)
	if !bytes.Equal(caPEM, ca2) {
		t.Fatal("CA was regenerated")
	}
	// The CA's private key is kept apart from the certificates (X.5).
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); err == nil {
		t.Error("ca.key was written to the certificate directory")
	}
	if st, err := os.Stat(filepath.Join(caDir, "ca.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("ca.key in the CA key directory: %v %v", st, err)
	}
}

func TestMoveCAKey(t *testing.T) {
	dir, caDir := t.TempDir(), filepath.Join(t.TempDir(), "ca")
	if moved, err := MoveCAKey(dir, caDir); moved || err != nil {
		t.Fatalf("nothing to move: moved=%v err=%v", moved, err)
	}
	// A node hardened by an earlier version has the key next to the certificates.
	if err := os.WriteFile(filepath.Join(dir, "ca.key"), []byte("key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if moved, err := MoveCAKey(dir, caDir); !moved || err != nil {
		t.Fatalf("moved=%v err=%v", moved, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ca.key")); !os.IsNotExist(err) {
		t.Errorf("ca.key is still in the certificate directory: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(caDir, "ca.key"))
	st, _ := os.Stat(filepath.Join(caDir, "ca.key"))
	dst, _ := os.Stat(caDir)
	if string(got) != "key" || st.Mode().Perm() != 0o600 || dst.Mode().Perm() != 0o700 {
		t.Errorf("moved key %q mode %o, directory mode %o", got, st.Mode().Perm(), dst.Mode().Perm())
	}
}

func TestIncludeFlagfileIdempotent(t *testing.T) {
	dir := t.TempDir()
	server := filepath.Join(dir, "server.conf")
	_ = os.WriteFile(server, []byte("--rpc_bind_addresses=10.0.0.5:9100"), 0o640)
	for i := 0; i < 2; i++ {
		if err := includeFlagfile(server, "/opt/h/tserver.hardening.flags"); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(server)
	if strings.Count(string(data), "--flagfile=/opt/h/tserver.hardening.flags") != 1 {
		t.Fatalf("include not idempotent:\n%s", data)
	}
	if st, _ := os.Stat(server); st.Mode().Perm() != 0o640 {
		t.Fatal("mode changed")
	}
}

func TestPrepareDetectsYugabyted(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "var")
	_ = os.MkdirAll(filepath.Join(base, "conf"), 0o755)
	_ = os.WriteFile(filepath.Join(base, "conf", "yugabyted.conf"), []byte("{}"), 0o644)
	node := &collect.Node{Hostname: "n1", Host: collect.Host{Root: "/"}, TServer: &collect.Server{
		Kind:     "tserver",
		Process:  collect.Process{Exe: "/opt/yb/bin/yb-tserver"},
		CmdFlags: map[string]string{"fs_data_dirs": filepath.Join(base, "data"), "rpc_bind_addresses": "yb-node-1:9100"},
	}}
	var out bytes.Buffer
	e, err := Prepare(context.Background(), node, DefaultOptions(), &out)
	if err != nil {
		t.Fatal(err)
	}
	if e.Target != TargetYugabyted || e.BaseDir != base || e.Host != "yb-node-1" || e.Yugabyted != "/opt/yb/bin/yugabyted" {
		t.Fatalf("env: %+v", e)
	}
	if e.Opts.StateDir != filepath.Join(base, "hardening") || e.Settings.CertsDir != filepath.Join(base, "hardening", "certs") {
		t.Fatalf("dirs: %s %s", e.Opts.StateDir, e.Settings.CertsDir)
	}
	Plan(e)
	for _, want := range []string{"target: yugabyted", "restart", "5.7", "8.1"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("plan missing %q:\n%s", want, out.String())
		}
	}

	// Without yugabyted and without a flagfile there is nothing safe to edit.
	node.TServer.CmdFlags["fs_data_dirs"] = "/mnt/d0"
	if _, err := Prepare(context.Background(), node, DefaultOptions(), &out); err == nil {
		t.Fatal("expected an error for a tserver with no flagfile and no yugabyted")
	}
	node.TServer.FlagFiles = []string{"/home/yugabyte/tserver/conf/server.conf"}
	e, err = Prepare(context.Background(), node, DefaultOptions(), &out)
	if err != nil || e.Target != TargetFlagfile || e.Settings.Yugabyted {
		t.Fatalf("flagfile target: %v %+v", err, e)
	}
}

// chownTree must not follow a symlink out of the tree it was given.
func TestChownTreeStaysInside(t *testing.T) {
	outside := t.TempDir()
	for _, f := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(outside, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	n, err := chownTree(dir, os.Getuid(), os.Getgid(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 { // ".", "file" and the symlink itself
		t.Fatalf("changed %d entries, want 3", n)
	}
	if _, err := chownTree(filepath.Join(dir, "link"), os.Getuid(), os.Getgid(), nil); err == nil {
		t.Fatal("chownTree accepted a symlink as its root")
	}
}

func TestCloseToOthers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	changed, err := closeToOthers(dir)
	st, _ := os.Stat(dir)
	if err != nil || !changed || st.Mode().Perm() != 0o750 {
		t.Fatalf("closeToOthers: changed=%t err=%v mode=%04o, want 0750", changed, err, st.Mode().Perm())
	}
	if changed, err := closeToOthers(dir); err != nil || changed {
		t.Errorf("second call: changed=%t err=%v, want no change", changed, err)
	}
	if changed, err := closeToOthers(filepath.Join(dir, "missing")); err != nil || changed {
		t.Errorf("missing directory: changed=%t err=%v, want it left alone", changed, err)
	}
}

// With another node's processes in view, hardening must not pick one.
func TestPrepareRefusesSeveralNodes(t *testing.T) {
	node := &collect.Node{
		TServer:    &collect.Server{Kind: "tserver", Process: collect.Process{PID: 84, Kind: "yb-tserver"}},
		Duplicates: []collect.Process{{PID: 683, Kind: "yb-tserver"}},
	}
	_, err := Prepare(context.Background(), node, Options{}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "will not guess") || !strings.Contains(err.Error(), "pid 683") {
		t.Fatalf("Prepare with two tservers visible: err = %v, want a refusal naming pid 683", err)
	}
}
