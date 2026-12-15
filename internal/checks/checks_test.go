package checks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yugabyte/yuga-bench/cfg"
	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/collect"
	"github.com/yugabyte/yuga-bench/internal/pgauth"
)

// ---- fakes -----------------------------------------------------------------

type fakeYSQL struct {
	settings map[string]string
	roles    []collect.Row // admin roles
	secdef   []collect.Row
	dml      []collect.Row
	rls      []collect.Row
	bypass   []collect.Row
	authPw   string
	authMore []collect.Row // other pg_authid rows
	members  []collect.Row // privileged role memberships
	profiles []collect.Row // login profile counts; nil = none exist
	pubOpen  bool          // PUBLIC may CREATE in schema public of "app"
	dbACL    []collect.Row // PUBLIC privileges per database; nil = the PostgreSQL default
	logins   []collect.Row // login roles with their limits; nil = one unlimited role
	defACL   []collect.Row // default privileges, database "app"
	colACL   []collect.Row // column grants, database "app"
	hba      []collect.Row
	pgcrypto bool
	pgaudit  bool
	login    map[string]bool // "user:pass" -> accepted
}

func (f *fakeYSQL) Describe() string { return "fake" }

func (f *fakeYSQL) Databases(context.Context) ([]string, error) {
	return []string{"app", "yugabyte"}, nil
}

func (f *fakeYSQL) ProbeLogin(_ context.Context, u, p string) (bool, error) {
	return f.login[u+":"+p], nil
}

var numericSettings = map[string]string{"log_rotation_age": "1440", "log_rotation_size": "10240"}

func (f *fakeYSQL) Query(_ context.Context, db, sql string, args ...any) ([]collect.Row, error) {
	switch {
	case strings.Contains(sql, "has_database_privilege"):
		if f.dbACL == nil {
			return []collect.Row{
				{"datname": "app", "pub_connect": "true", "pub_temp": "true"},
				{"datname": "postgres", "pub_connect": "true", "pub_temp": "true"},
			}, nil
		}
		return f.dbACL, nil
	case strings.Contains(sql, "rolconnlimit"):
		if f.logins == nil {
			return []collect.Row{
				{"rolname": "app", "super": "false", "connlimit": "-1", "has_password": "true", "no_expiry": "true"},
				{"rolname": "yugabyte", "super": "true", "connlimit": "-1", "has_password": "true", "no_expiry": "false"},
				{"rolname": "yb_global_views_user", "super": "false", "connlimit": "-1", "has_password": "false", "no_expiry": "true"},
			}, nil
		}
		return f.logins, nil
	case strings.Contains(sql, "current_setting($1, true)"):
		name := args[0].(string)
		v, ok := f.settings[name]
		if !ok {
			return []collect.Row{{"value": "", "setting": "", "vartype": ""}}, nil
		}
		r := collect.Row{"value": v, "setting": v, "vartype": "string"}
		if _, isNum := numericSettings[name]; isNum {
			r["vartype"] = "integer"
			r["setting"] = f.settings[name+"#raw"]
		}
		return []collect.Row{r}, nil
	case strings.Contains(sql, "FROM pg_settings WHERE name = ANY"):
		var out []collect.Row
		for _, n := range args[0].([]string) {
			if v, ok := f.settings[n]; ok {
				out = append(out, collect.Row{"name": n, "setting": v, "context": "sighup"})
			}
		}
		return out, nil
	case strings.Contains(sql, "pg_extension WHERE extname = 'pgaudit'"):
		if f.pgaudit {
			return []collect.Row{{"extversion": "1.7"}}, nil
		}
		return nil, nil
	case strings.Contains(sql, "rolsuper OR rolcreaterole"):
		return f.roles, nil
	case strings.Contains(sql, "prosecdef"):
		if db == "app" {
			return f.secdef, nil
		}
		return nil, nil
	case strings.Contains(sql, "pg_yb_role_profile"):
		if f.profiles == nil {
			return []collect.Row{{"profiles": "0", "attached": "0"}}, nil
		}
		return f.profiles, nil
	case strings.Contains(sql, "has_schema_privilege"):
		if db == "app" && f.pubOpen {
			return []collect.Row{{"nspname": "public"}}, nil
		}
		return nil, nil
	case strings.Contains(sql, "pg_default_acl"):
		if db == "app" {
			return f.defACL, nil
		}
		return nil, nil
	case strings.Contains(sql, "at.attacl"):
		if db == "app" {
			return f.colACL, nil
		}
		return nil, nil
	case strings.Contains(sql, "aclexplode"):
		if db == "app" {
			return f.dml, nil
		}
		return nil, nil
	case strings.Contains(sql, "WHERE c.relrowsecurity"):
		if db == "app" {
			return f.rls, nil
		}
		return nil, nil
	case strings.Contains(sql, "rolbypassrls AND NOT rolsuper"):
		return f.bypass, nil
	case strings.Contains(sql, "pg_auth_members"):
		return f.members, nil
	case strings.Contains(sql, "pg_authid"):
		return append([]collect.Row{{"rolname": "yugabyte", "pw": f.authPw, "canlogin": "true", "super": "true"}}, f.authMore...), nil
	case strings.Contains(sql, "pg_hba_file_rules"):
		return f.hba, nil
	case strings.Contains(sql, "pg_available_extensions"):
		if f.pgcrypto {
			return []collect.Row{{"default_version": "1.3", "installed": "1.3"}}, nil
		}
		return []collect.Row{{"default_version": "1.3", "installed": ""}}, nil
	}
	return nil, fmt.Errorf("fakeYSQL: unexpected query %q", sql)
}

type fakeYCQL struct {
	roles []collect.Row
	login map[string]bool
}

func (f *fakeYCQL) Describe() string { return "fake ycql" }
func (f *fakeYCQL) ProbeLogin(_ context.Context, u, p string) (bool, error) {
	return f.login[u+":"+p], nil
}
func (f *fakeYCQL) Query(_ context.Context, cql string) ([]collect.Row, error) {
	if strings.Contains(cql, "role_permissions") {
		return []collect.Row{{"role": "app", "resource": "data/app", "permissions": "SELECT"}}, nil
	}
	return f.roles, nil
}

type fakeRunner map[string]string

func (f fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := filepath.Base(name) + " " + args[len(args)-1]
	if out, ok := f[key]; ok {
		return []byte(out), nil
	}
	return nil, fmt.Errorf("command not found: %s", key)
}

var auditTime = time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)

// testCert returns a self-signed PEM certificate that expires at notAfter.
func testCert(t *testing.T, notAfter time.Time, ca ...bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "10.0.0.5"},
		NotBefore: notAfter.Add(-2 * 365 * 24 * time.Hour), NotAfter: notAfter}
	if len(ca) > 0 && ca[0] {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// ---- fixtures --------------------------------------------------------------

type scenario struct {
	tserverFlags map[string]string
	masterFlags  map[string]string
	uid          int
	umask        string
	ysql         *fakeYSQL
	ycql         *fakeYCQL
	runner       fakeRunner
	version      string
	deadNodes    string
	sudoers      string
	systemd      bool
	underRep     string                 // JSON list items for under_replicated_tablets
	certExpires  time.Duration          // certificate lifetime left at audit time; 0 = one year
	keyMode      os.FileMode            // private key mode; 0 = 0600
	dataMode     os.FileMode            // mode of the data directory; 0 = 0700
	ybDataMode   os.FileMode            // mode of yb-data inside it; 0 = 0755
	logFiles     map[string]os.FileMode // files in /var/log/yb
	container    bool                   // the node is a container
	caKey        bool                   // the CA and its private key are in the certs directory
	movedCAKey   bool                   // the CA key is where yuga-hardening keeps it
	coreLimit    string                 // core file size limit of the servers; "" = 0
	listeners    []string               // host:port the node listens on, besides nothing by default
	ui           bool                   // yugabyted-ui is running
}

func hardened() *scenario {
	tls := map[string]string{"use_node_to_node_encryption": "true", "allow_insecure_connections": "false",
		"certs_dir": "/opt/yb/certs"}
	ts := map[string]string{"ysql_enable_auth": "true", "use_cassandra_authentication": "true",
		"ycql_enable_audit_log": "true", "use_client_to_server_encryption": "true",
		"cql_proxy_bind_address": "10.0.0.5:9042", "tserver_master_addrs": "10.0.0.5:7100",
		"fs_data_dirs": "/mnt/d0", "time_source": "clockbound"}
	for k, v := range tls {
		ts[k] = v
	}
	ms := map[string]string{"master_addresses": "10.0.0.5:7100"}
	for k, v := range tls {
		ms[k] = v
	}
	return &scenario{
		tserverFlags: ts, masterFlags: ms, uid: 994, umask: "0077", version: "2025.2.9.1",
		systemd: true,
		sudoers: "%dba ALL= /bin/su - yugabyte\n",
		ysql: &fakeYSQL{
			settings: map[string]string{
				"log_destination": "stderr", "log_filename": "postgresql-%Y-%m-%d_%H%M%S.log",
				"log_file_mode": "0600", "log_truncate_on_rotation": "on",
				"log_rotation_age": "1d", "log_rotation_age#raw": "1440",
				"log_rotation_size": "10MB", "log_rotation_size#raw": "10240",
				"syslog_facility": "local0", "syslog_sequence_numbers": "on", "syslog_split_messages": "on",
				"syslog_ident": "yugabyte", "log_min_messages": "warning", "log_min_error_statement": "error",
				"debug_print_parse": "off", "debug_print_rewritten": "off", "debug_print_plan": "off",
				"debug_pretty_print": "on", "log_connections": "on", "log_disconnections": "on",
				"log_error_verbosity": "verbose", "log_hostname": "off",
				"log_line_prefix": "%m [%p]: [%l-1] db=%d,user=%u,app=%a,client=%h ",
				"log_statement":   "ddl", "log_timezone": "UTC",
				"shared_preload_libraries": "pg_stat_statements,yb_pg_metrics,pgaudit,pg_hint_plan",
				"pgaudit.log":              "WRITE, DDL, ROLE, MISC", "password_encryption": "scram-sha-256",
				"ssl": "on", "ignore_system_indexes": "off", "jit_debugging_support": "off",
				"jit_profiling_support": "off", "allow_system_table_mods": "off", "logging_collector": "on",
				"session_preload_libraries": "", "local_preload_libraries": "",
			},
			roles: []collect.Row{
				{"rolname": "postgres", "attrs": "SUPERUSER,CREATEROLE", "canlogin": "true"},
				{"rolname": "yugabyte", "attrs": "SUPERUSER", "canlogin": "true"},
			},
			authPw:   "SCRAM-SHA-256$4096:abc",
			pgcrypto: true, pgaudit: true,
			hba: []collect.Row{
				{"line": "1", "type": "local", "database": "all", "user_name": "yugabyte", "address": "", "auth_method": "trust"},
				{"line": "2", "type": "hostssl", "database": "all", "user_name": "all", "address": "0.0.0.0", "auth_method": "scram-sha-256"},
			},
			login: map[string]bool{},
		},
		ycql: &fakeYCQL{
			roles: []collect.Row{
				{"role": "cassandra", "is_superuser": "false", "can_login": "false", "member_of": ""},
				{"role": "dba", "is_superuser": "true", "can_login": "true", "member_of": ""},
			},
			login: map[string]bool{},
		},
		runner: fakeRunner{
			"timedatectl --value":              "yes\n",
			"yb-admin list_snapshot_schedules": `{"schedules":[{"id":"6eaaa4fb-397f-41e2-a8fe-a93e0c9f5256","options":{"filter":"ysql.app","interval":"1440 min","retention":"10080 min"},"snapshots":[{"id":"x","snapshot_time":"t"}]}]}`,
			"yb-admin list_snapshots":          "Snapshot UUID                    \tState     \tCreation Time\n0d4b4935-2c95-4523-95ab-9ead1e95e794 \tCOMPLETE \t2026-11-29 00:20:38\n",
			"yb-admin list_namespaces":         namespacesOut,
			"yb-admin is_encryption_enabled":   "Encryption status: ENABLED with key id 6fdb2a35\n",
		},
	}
}

func defaults() *scenario {
	s := hardened()
	s.tserverFlags = map[string]string{"tserver_master_addrs": "10.0.0.5:7100"}
	s.masterFlags = map[string]string{"master_addresses": "10.0.0.5:7100"}
	s.uid, s.umask, s.version, s.systemd, s.sudoers = 0, "0022", "2.20.1.0", false, ""
	y := s.ysql
	for k, v := range map[string]string{"log_truncate_on_rotation": "off", "syslog_ident": "postgres",
		"log_connections": "off", "log_disconnections": "off", "log_error_verbosity": "default",
		"log_line_prefix": "%m [%p] ", "log_statement": "none", "log_timezone": "America/New_York",
		"shared_preload_libraries": "pg_stat_statements,yb_pg_metrics", "password_encryption": "md5", "ssl": "off"} {
		y.settings[k] = v
	}
	delete(y.settings, "pgaudit.log")
	y.pgaudit = false
	y.authPw = pgauth.MD5("yugabyte", "yugabyte")
	y.login = map[string]bool{"yugabyte:yugabyte": true}
	y.secdef = []collect.Row{{"fn": "public.delete_customer", "args": "integer", "owner": "app_owner", "acl": "<default: PUBLIC EXECUTE>"}}
	y.dml = []collect.Row{{"tbl": "public.customer", "grantee": "PUBLIC", "privs": "DELETE,INSERT,UPDATE"}}
	y.roles = append(y.roles, collect.Row{"rolname": "appuser", "attrs": "CREATEROLE,CREATEDB", "canlogin": "true"})
	y.hba = []collect.Row{{"line": "1", "type": "host", "database": "all", "user_name": "all", "address": "all", "auth_method": "trust"}}
	s.ycql.roles = []collect.Row{{"role": "cassandra", "is_superuser": "true", "can_login": "true"}}
	s.deadNodes = `"aaaa"`
	s.runner = fakeRunner{}
	return s
}

func (s *scenario) env(t *testing.T) *Env {
	t.Helper()
	root := t.TempDir()
	write := func(p, c string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/passwd", "root:x:0:0::/root:/bin/bash\nyugabyte:x:994:991::/home/yugabyte:/bin/bash\n")
	write("/etc/group", "root:x:0:\nyugabyte:x:991:\ndba:x:992:alice\n")
	write("/opt/yb/bin/yb-admin", "#!/bin/sh\n")
	if s.sudoers != "" {
		write("/etc/sudoers", s.sudoers)
	}
	if s.systemd {
		write("/etc/systemd/system/multi-user.target.wants/yb-tserver.service", "")
		write("/etc/systemd/system/multi-user.target.wants/yb-master.service", "")
	}
	write("/proc/400/comm", "chronyd\n")
	core := s.coreLimit
	if core == "" {
		core = "0"
	}
	write("/proc/100/limits", "Limit                     Soft Limit           Hard Limit           Units     \n"+
		"Max cpu time              unlimited            unlimited            seconds   \n"+
		fmt.Sprintf("Max core file size        %-20s unlimited            bytes     \n", core))
	write("/proc/sys/kernel/core_pattern", "core\n")
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue\n"
	for i, l := range s.listeners {
		tcp += fmt.Sprintf("%4d: %s 00000000:0000 0A 00000000:00000000\n", i, procNetAddr(t, l))
	}
	// An established connection, which is not a listener.
	tcp += "  99: 0100007F:32C8 0100007F:D431 01 00000000:00000000\n"
	write("/proc/100/net/tcp", tcp)
	if s.ui {
		write("/proc/500/cmdline", "/opt/yb/bin/yugabyted-ui\x00-database_host=10.0.0.5\x00")
		write("/proc/500/net/tcp", tcp)
	}

	left, mode := s.certExpires, s.keyMode
	if left == 0 {
		left = 365 * 24 * time.Hour
	}
	if mode == 0 {
		mode = 0o600
	}
	write("/opt/yb/certs/node.10.0.0.5.crt", testCert(t, auditTime.Add(left)))
	key := filepath.Join(root, "/opt/yb/certs/node.10.0.0.5.key")
	if err := os.WriteFile(key, []byte("key"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, mode); err != nil {
		t.Fatal(err)
	}

	if s.container {
		write("/run/.containerenv", "")
	}
	if s.movedCAKey {
		write(hardeningCAKey, "key")
	}
	if s.caKey {
		write("/opt/yb/certs/ca.crt", testCert(t, auditTime.Add(365*24*time.Hour), true))
		caKey := filepath.Join(root, "/opt/yb/certs/ca.key")
		if err := os.WriteFile(caKey, []byte("key"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, m := range s.logFiles {
		write("/var/log/yb/"+name, "log")
		if err := os.Chmod(filepath.Join(root, "/var/log/yb", name), m); err != nil {
			t.Fatal(err)
		}
	}
	dataMode, ybDataMode := s.dataMode, s.ybDataMode
	if dataMode == 0 {
		dataMode = 0o700
	}
	if ybDataMode == 0 {
		ybDataMode = 0o755
	}
	for dir, m := range map[string]os.FileMode{"/mnt/d0/yb-data": ybDataMode, "/mnt/d0": dataMode} {
		full := filepath.Join(root, dir)
		if err := os.MkdirAll(full, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, m); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(full, 0o755) })
	}

	dead := s.deadNodes
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/masters":
			fmt.Fprint(w, `{"masters":[{"instance_id":{"permanent_uuid":"m1"},"registration":{"private_rpc_addresses":[{"host":"10.0.0.5","port":7100}]},"role":"LEADER"}]}`)
		case "/api/v1/health-check":
			fmt.Fprintf(w, `{"dead_nodes":[%s],"most_recent_uptime":100,"under_replicated_tablets":[%s]}`, dead, s.underRep)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(master.Close)

	proc := func(kind string) collect.Process {
		return collect.Process{PID: 100, Kind: "yb-" + kind, Exe: root + "/opt/yb/bin/yb-" + kind, UID: s.uid, Umask: s.umask}
	}
	node := &collect.Node{
		Hostname: "test-node", Host: collect.Host{Root: root}, Web: master.Client(), Runner: s.runner, HostCommands: true,
		Version: s.version, VersionSource: "test",
		Master:  &collect.Server{Kind: "master", Process: proc("master"), Effective: s.masterFlags, CmdFlags: map[string]string{}},
		TServer: &collect.Server{Kind: "tserver", Process: proc("tserver"), Effective: s.tserverFlags, CmdFlags: map[string]string{}},
	}
	c, err := bench.LoadConfig(cfg.FS)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bench.Load(cfg.FS, c, "cis-2.0")
	if err != nil {
		t.Fatal(err)
	}
	return &Env{Node: node, Policy: b.Policy, Releases: b.Releases,
		Now:  auditTime,
		YSQL: s.ysql, YCQL: s.ycql, YCQLHasCreds: true, Probes: true, MasterURL: master.URL}
}

func runAll(t *testing.T, env *Env) map[string]bench.Result {
	t.Helper()
	c, _ := bench.LoadConfig(cfg.FS)
	b, err := bench.Load(cfg.FS, c, "cis-2.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(b.Controls); err != nil {
		t.Fatal(err)
	}
	out := map[string]bench.Result{}
	for _, r := range Run(context.Background(), env, b.Controls, Filter{Level: 2}) {
		out[r.ID] = r
	}
	if len(out) != 54 {
		t.Fatalf("expected 54 results, got %d", len(out))
	}
	return out
}

// ---- tests -----------------------------------------------------------------

func TestHardenedNodePassesAllAutomatedChecks(t *testing.T) {
	res := runAll(t, hardened().env(t))
	for id, r := range res {
		// The syslog controls do not apply: the fixture logs to stderr.
		if r.Type == bench.Automated && r.State != bench.Pass && id != "3.1.10" {
			t.Errorf("%s %s: %s — %s %v", id, r.Text, r.State, r.Reason, r.Evidence)
		}
		if r.State == bench.Fail {
			t.Errorf("%s unexpectedly FAIL: %s", id, r.Reason)
		}
	}
	// Manual checks with explicit criteria should pass too.
	for _, id := range []string{"1.2", "1.4", "1.7", "2.1", "3.3", "5.2", "5.7", "5.8", "7.1", "8.1"} {
		if res[id].State != bench.Pass {
			t.Errorf("%s: want PASS, got %s — %s %v", id, res[id].State, res[id].Reason, res[id].Evidence)
		}
	}
}

func TestDefaultInstallFailures(t *testing.T) {
	res := runAll(t, defaults().env(t))
	wantFail := []string{
		"1.3", // dead tserver
		"1.4", // processes run as root, not yugabyte
		"1.5", // 2.20 is end of life
		"1.6", // root
		"2.1", // umask 0022
		"3.1.4", "3.1.17", "3.1.18", "3.1.19", "3.1.21", "3.1.22", "3.1.23",
		"3.2",        // pgaudit missing
		"3.3",        // ycql audit off
		"4.3",        // security definer
		"4.4",        // PUBLIC DML
		"5.1", "5.6", // auth disabled
		"5.2",        // YCQL auth disabled
		"5.3",        // cassandra superuser
		"5.7",        // default password
		"5.8", "6.2", // trust over TCP
		"5.9", // md5
		"7.2", "7.3",
	}
	for _, id := range wantFail {
		if res[id].State != bench.Fail {
			t.Errorf("%s %s: want FAIL, got %s — %s", id, res[id].Text, res[id].State, res[id].Reason)
		}
	}
	for _, id := range []string{"1.2", "4.1", "4.2", "8.1"} {
		if res[id].State == bench.Pass {
			t.Errorf("%s should not PASS on a default install: %s", id, res[id].Reason)
		}
	}
	if !strings.Contains(res["3.1.21"].Reason, "%d") {
		t.Errorf("3.1.21 should list missing escapes: %s", res["3.1.21"].Reason)
	}
}

func TestTargetsSkip(t *testing.T) {
	env := hardened().env(t)
	env.Node.TServer = nil
	res := runAll(t, env)
	if res["3.1.1"].State != bench.Skip || res["5.6"].State != bench.Skip {
		t.Fatalf("tserver checks should SKIP on a master-only node: %v / %v", res["3.1.1"], res["5.6"])
	}
	if res["7.2"].State != bench.Pass {
		t.Fatalf("7.2 should still evaluate the master: %v", res["7.2"])
	}
}

func TestYSQLUnavailableWarns(t *testing.T) {
	env := hardened().env(t)
	env.YSQL, env.YSQLErr = nil, fmt.Errorf("connection refused")
	res := runAll(t, env)
	if res["3.1.1"].State != bench.Warn || !strings.Contains(res["3.1.1"].Reason, "connection refused") {
		t.Fatalf("want WARN with reason, got %v", res["3.1.1"])
	}
	// gflag-based checks are unaffected.
	if res["5.6"].State != bench.Pass {
		t.Fatalf("5.6 should pass from gflags: %v", res["5.6"])
	}
}

func TestLevelAndIncludeFilters(t *testing.T) {
	env := hardened().env(t)
	c, _ := bench.LoadConfig(cfg.FS)
	b, _ := bench.Load(cfg.FS, c, "cis-2.0")
	l1 := Run(context.Background(), env, b.Controls, Filter{Level: 1})
	for _, r := range l1 {
		if r.Level != 1 {
			t.Fatalf("level 1 run included %s", r.ID)
		}
	}
	sec := Run(context.Background(), env, b.Controls, Filter{Level: 2, Include: []string{"3.1"}, Exclude: []string{"3.1.7"}})
	if len(sec) != 22 {
		t.Fatalf("want 22 checks in 3.1 minus 3.1.7, got %d", len(sec))
	}
}

func TestPgauditClasses(t *testing.T) {
	c := pgauditClasses("all, -misc")
	if !c["write"] || c["misc"] {
		t.Fatalf("%v", c)
	}
	c = pgauditClasses("'write,ddl'")
	if !c["write"] || !c["ddl"] || c["role"] {
		t.Fatalf("%v", c)
	}
}

func TestParseHBA(t *testing.T) {
	rules := ParseHBA(`# comment
local   all  yugabyte              trust
host    all  all   10.0.0.0 255.0.0.0 md5
hostssl all  all   0.0.0.0/0  scram-sha-256  # trailing
`)
	if len(rules) != 3 || rules[1].Address != "10.0.0.0/255.0.0.0" || rules[1].Method != "md5" || rules[2].Method != "scram-sha-256" {
		t.Fatalf("%+v", rules)
	}
}

const namespacesOut = `name | UUID | language | state | colocated

User Namespaces:
postgres 00000005000030008000000000000000 ysql RUNNING false
template0 00000004000030008000000000000000 ysql RUNNING false
system_platform 00003562000030008000000000000000 ysql RUNNING false
template1 00000001000030008000000000000000 ysql RUNNING false
app 00004000000030008000000000000000 ysql RUNNING false
old 00004001000030008000000000000000 ysql DELETED false

System Namespaces:
system_auth 00000000000000000000000000000003 ycql RUNNING false
system 00000000000000000000000000000001 ycql RUNNING false
`

func TestUserNamespaces(t *testing.T) {
	got := strings.Join(userNamespaces(namespacesOut), " ")
	want := "ysql.app ysql.postgres ysql.system_platform ysql.template0 ysql.template1"
	if got != want {
		t.Errorf("userNamespaces = %q, want %q", got, want)
	}
}

// 8.1 must not pass on the strength of one schedule when other databases
// and keyspaces have none.
func TestBackupCoverage(t *testing.T) {
	run := func(s *scenario, policy map[string]any) bench.Result {
		env := s.env(t)
		for k, v := range policy {
			env.Policy[k] = v
		}
		return runAll(t, env)["8.1"]
	}

	if r := run(hardened(), nil); r.State != bench.Pass {
		t.Errorf("all databases covered: got %s (%s), want PASS", r.State, r.Reason)
	}

	s := hardened()
	s.runner["yb-admin list_namespaces"] = namespacesOut +
		"\nUser Namespaces:\norders 00004002000030008000000000000000 ysql RUNNING false\nevents 00004003000030008000000000000000 ycql RUNNING false\n"
	r := run(s, nil)
	if r.State != bench.Fail || !strings.Contains(r.Reason, "ysql.orders") || !strings.Contains(r.Reason, "ycql.events") {
		t.Errorf("uncovered namespaces: got %s (%s), want FAIL naming ysql.orders and ycql.events", r.State, r.Reason)
	}
	if strings.Contains(r.Reason, "ysql.postgres") {
		t.Errorf("exempt namespace reported as uncovered: %s", r.Reason)
	}

	// The exemption list is policy: clearing it makes postgres count.
	if r := run(hardened(), map[string]any{"backup_exempt_namespaces": []any{}}); r.State != bench.Fail || !strings.Contains(r.Reason, "ysql.postgres") {
		t.Errorf("no exemptions: got %s (%s), want FAIL naming ysql.postgres", r.State, r.Reason)
	}

	// Coverage that cannot be read is not a pass.
	s = hardened()
	delete(s.runner, "yb-admin list_namespaces")
	if r := run(s, nil); r.State != bench.Warn {
		t.Errorf("list_namespaces unavailable: got %s (%s), want WARN", r.State, r.Reason)
	}
}

// The tests below cover checks that used to pass on a setting or a flag
// alone while the thing the control is about was still wrong.

func state(t *testing.T, s *scenario, id string) bench.Result {
	t.Helper()
	return runAll(t, s.env(t))[id]
}

func wantState(t *testing.T, name string, r bench.Result, want bench.State, substr string) {
	t.Helper()
	if r.State != want || !strings.Contains(r.Reason, substr) {
		t.Errorf("%s: got %s (%s), want %s mentioning %q", name, r.State, r.Reason, want, substr)
	}
}

func TestStoredMD5HashesFail59(t *testing.T) {
	s := hardened()
	s.ysql.authMore = []collect.Row{{"rolname": "legacy_app", "pw": pgauth.MD5("s3cret-long", "legacy_app"), "canlogin": "true", "super": "false"}}
	wantState(t, "5.9", state(t, s, "5.9"), bench.Fail, "legacy_app")
}

func TestGuessablePasswordsFail57(t *testing.T) {
	s := hardened()
	s.ysql.authMore = []collect.Row{
		{"rolname": "postgres", "pw": "", "canlogin": "true", "super": "true"},
		{"rolname": "reports", "pw": pgauth.MD5("reports", "reports"), "canlogin": "true", "super": "false"},
		{"rolname": "batch", "pw": pgauth.MD5("batch", "batch"), "canlogin": "false", "super": "false"},
	}
	r := state(t, s, "5.7")
	wantState(t, "5.7", r, bench.Fail, "login role reports is the role name")
	if strings.Contains(r.Reason, "batch") {
		t.Errorf("5.7 reported a role that cannot log in: %s", r.Reason)
	}
	if !strings.Contains(strings.Join(r.Evidence, "\n"), "login superuser postgres has no password") {
		t.Errorf("5.7 evidence does not mention the passwordless superuser: %v", r.Evidence)
	}
}

func TestPrivilegedMembershipWarns42(t *testing.T) {
	s := hardened()
	s.ysql.members = []collect.Row{
		{"member": "etl", "granted": "pg_execute_server_program"},
		{"member": "yugabyte", "granted": "postgres"},
	}
	r := state(t, s, "4.2")
	wantState(t, "4.2", r, bench.Warn, "1 role(s)")
	if !strings.Contains(strings.Join(r.Evidence, "\n"), "etl: member of pg_execute_server_program") {
		t.Errorf("4.2 evidence: %v", r.Evidence)
	}
}

func TestPlainHostRuleWarns62(t *testing.T) {
	scram := func(line, typ string) collect.Row {
		return collect.Row{"line": line, "type": typ, "database": "all", "user_name": "all", "address": "all", "auth_method": "scram-sha-256"}
	}
	reject := collect.Row{"line": "1", "type": "hostnossl", "database": "all", "user_name": "all", "address": "all", "auth_method": "reject"}

	s := hardened()
	s.ysql.hba = []collect.Row{scram("1", "hostssl"), scram("2", "host")}
	wantState(t, "host beside hostssl", state(t, s, "6.2"), bench.Warn, "accept logins without TLS")

	s = hardened()
	s.ysql.hba = []collect.Row{reject, scram("2", "host")}
	wantState(t, "host after a reject of all non-TLS", state(t, s, "6.2"), bench.Info, "")

	s = hardened()
	s.ysql.hba = []collect.Row{scram("1", "host"), reject}
	wantState(t, "reject placed too late", state(t, s, "6.2"), bench.Warn, "accept logins without TLS")
}

func TestCertificateProblems(t *testing.T) {
	day := 24 * time.Hour
	for _, id := range []string{"7.2", "7.3"} {
		s := hardened()
		s.certExpires = -day
		wantState(t, id+" expired", state(t, s, id), bench.Fail, "expired on 2026-11-29")

		s = hardened()
		s.certExpires = 10 * day
		wantState(t, id+" expiring", state(t, s, id), bench.Warn, "in 10 day(s)")

		s = hardened()
		s.keyMode = 0o644
		wantState(t, id+" key mode", state(t, s, id), bench.Fail, "mode 0644")

		s = hardened()
		s.tserverFlags["certs_dir"], s.masterFlags["certs_dir"] = "/opt/yb/missing", "/opt/yb/missing"
		wantState(t, id+" unreadable directory", state(t, s, id), bench.Warn, "could not be read")
	}
}

func TestOldTLSProtocolsFail(t *testing.T) {
	s := hardened()
	s.tserverFlags["ssl_protocols"], s.masterFlags["ssl_protocols"] = "tls10,tls12", "tls10,tls12"
	wantState(t, "7.2", state(t, s, "7.2"), bench.Fail, "allows tls10")
	wantState(t, "7.3", state(t, s, "7.3"), bench.Fail, "allows tls10")

	s = hardened()
	s.ysql.settings["ssl_min_protocol_version"] = "TLSv1"
	wantState(t, "7.3 ysql floor", state(t, s, "7.3"), bench.Fail, "TLSv1.2 or later")
}

func TestWeakCipherTokens(t *testing.T) {
	if got := strings.Join(weakCipherTokens("HIGH:MEDIUM:+3DES:!aNULL"), ","); got != "MEDIUM,3DES" {
		t.Errorf("weakCipherTokens = %q", got)
	}
	if got := weakCipherTokens("HIGH:!MEDIUM:!3DES:!aNULL"); len(got) != 0 {
		t.Errorf("removed tokens reported as weak: %v", got)
	}
}

func TestUnderReplicatedWarns13(t *testing.T) {
	s := hardened()
	s.underRep = `"t1","t2"`
	wantState(t, "1.3", state(t, s, "1.3"), bench.Warn, "2 tablet(s) are under-replicated")
}

func TestBehindLatestPatchWarns15(t *testing.T) {
	s := hardened()
	s.version = "2025.2.1.0"
	wantState(t, "1.5", state(t, s, "1.5"), bench.Warn, "behind its latest patch release 2025.2.9.1")
	if bench.CompareVersions("2025.2.10.0", "2025.2.9.1") <= 0 || bench.CompareVersions("2025.2.9.1-b3", "2025.2.9.1") != 0 {
		t.Error("CompareVersions orders versions as text or counts the build suffix")
	}
}

// ---- checks beyond the benchmark --------------------------------------------

// procNetAddr encodes host:port the way /proc/<pid>/net/tcp prints it.
func procNetAddr(t *testing.T, hostport string) string {
	t.Helper()
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP(host).To4()
	p, err := strconv.Atoi(port)
	if ip == nil || err != nil {
		t.Fatalf("bad listener %q", hostport)
	}
	return fmt.Sprintf("%02X%02X%02X%02X:%04X", ip[3], ip[2], ip[1], ip[0], p)
}

func extras(t *testing.T, s *scenario) map[string]bench.Result {
	t.Helper()
	// The fixture's data directory belongs to whoever runs the tests.
	s.uid = os.Getuid()
	env := s.env(t)
	c, err := bench.LoadConfig(cfg.FS)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bench.Load(cfg.FS, c, "cis-2.0")
	if err != nil {
		t.Fatal(err)
	}
	if b.Extras == nil {
		t.Fatal("cis-2.0 has no checks beyond the benchmark")
	}
	if err := Validate(b.Extras); err != nil {
		t.Fatal(err)
	}
	out := map[string]bench.Result{}
	// A Level 1 run still gets them: the profile level is a CIS notion.
	for _, r := range RunExtras(context.Background(), env, b.Extras, Filter{Level: 1}) {
		if !r.Extra || r.Scored {
			t.Errorf("%s: Extra=%t Scored=%t, want true and false", r.ID, r.Extra, r.Scored)
		}
		out[r.ID] = r
	}
	if len(out) != 11 {
		t.Fatalf("expected 11 checks beyond the benchmark, got %d", len(out))
	}
	return out
}

func TestWebUIExposure(t *testing.T) {
	// No webserver flags: the server default is every interface, no login.
	wantState(t, "default binding", extras(t, hardened())["X.1"], bench.Warn, "yb-master web UI on 0.0.0.0:7000")

	s := hardened()
	s.tserverFlags["webserver_interface"], s.masterFlags["webserver_interface"] = "127.0.0.1", "127.0.0.1"
	wantState(t, "loopback", extras(t, s)["X.1"], bench.Pass, "")

	s = hardened()
	for _, f := range []map[string]string{s.tserverFlags, s.masterFlags} {
		f["webserver_interface"], f["webserver_password_file"] = "10.0.0.5", "/opt/yb/htpasswd"
	}
	wantState(t, "password over plain HTTP", extras(t, s)["X.1"], bench.Warn, "plain HTTP")

	for _, f := range []map[string]string{s.tserverFlags, s.masterFlags} {
		f["webserver_certificate_file"] = "/opt/yb/certs/node.10.0.0.5.crt"
	}
	wantState(t, "password over TLS", extras(t, s)["X.1"], bench.Pass, "")
}

func TestEncryptionAtRest(t *testing.T) {
	wantState(t, "enabled", extras(t, hardened())["X.2"], bench.Pass, "enabled")

	s := hardened()
	s.runner["yb-admin is_encryption_enabled"] = "Encryption status: DISABLED\n"
	wantState(t, "disabled", extras(t, s)["X.2"], bench.Warn, "encryption at rest is off")

	s = hardened()
	delete(s.runner, "yb-admin is_encryption_enabled")
	wantState(t, "yb-admin fails", extras(t, s)["X.2"], bench.Warn, "failed")
}

func TestDataDirPermissions(t *testing.T) {
	wantState(t, "closed top directory", extras(t, hardened())["X.3"], bench.Pass, "")

	s := hardened()
	s.dataMode = 0o755
	wantState(t, "open top directory and open yb-data", extras(t, s)["X.3"], bench.Fail, "yb-data is mode 0755")

	s = hardened()
	s.dataMode, s.ybDataMode = 0o755, 0o750
	wantState(t, "open top directory, closed yb-data", extras(t, s)["X.3"], bench.Pass, "")

	s = hardened()
	s.tserverFlags["fs_data_dirs"] = "/mnt/missing"
	wantState(t, "missing directory", extras(t, s)["X.3"], bench.Warn, "could not be read")
}

// ---- more checks that looked at a setting and not at the state ---------------

func TestExistingLogFilesFail313(t *testing.T) {
	s := hardened()
	s.ysql.settings["log_directory"] = "/var/log/yb"
	s.logFiles = map[string]os.FileMode{"postgresql-2026-11-29_000000.log": 0o600, "postgresql-2026-11-30_000000.log": 0o640}
	wantState(t, "files within the allowed modes", state(t, s, "3.1.3"), bench.Pass, "")

	s = hardened()
	s.ysql.settings["log_directory"] = "/var/log/yb"
	s.logFiles = map[string]os.FileMode{"postgresql-2026-11-29_000000.log": 0o644, "yb-tserver.log": 0o664}
	r := state(t, s, "3.1.3")
	wantState(t, "world-readable collector file", r, bench.Fail, "postgresql-2026-11-29_000000.log (0644)")
	if strings.Contains(r.Reason, "yb-tserver.log") {
		t.Errorf("3.1.3 reported a file the logging collector does not write: %s", r.Reason)
	}

	// A relative log_directory is under data_directory.
	s = hardened()
	s.ysql.settings["log_directory"], s.ysql.settings["data_directory"] = "yb", "/var/log"
	s.logFiles = map[string]os.FileMode{"postgresql-a.log": 0o666}
	wantState(t, "relative log_directory", state(t, s, "3.1.3"), bench.Fail, "(0666)")

	s = hardened()
	s.ysql.settings["log_file_mode"] = "0644"
	wantState(t, "setting", state(t, s, "3.1.3"), bench.Fail, "log_file_mode = 0644")
}

func TestStaleSnapshotsFail81(t *testing.T) {
	sched := func(newest string) string {
		return `{"schedules":[{"id":"6eaaa4fb-397f-41e2-a8fe-a93e0c9f5256","options":{"filter":"ysql.app","interval":"1440 min","retention":"10080 min"},"snapshots":[{"id":"a","snapshot_time":"2026-11-20 00:20:38.000001"},{"id":"b","snapshot_time":"` + newest + `"}]}]}`
	}
	local := func(d time.Duration) string {
		return auditTime.Add(d).In(time.Local).Format("2006-01-02 15:04:05.000000")
	}

	s := hardened()
	s.runner["yb-admin list_snapshot_schedules"] = sched(local(-30 * time.Hour))
	wantState(t, "one missed run", state(t, s, "8.1"), bench.Pass, "")

	s = hardened()
	s.runner["yb-admin list_snapshot_schedules"] = sched(local(-72 * time.Hour))
	wantState(t, "snapshots stopped", state(t, s, "8.1"), bench.Fail, "ysql.app: newest snapshot is 72h0m0s old")

	// The most recent snapshot is the newest by time, wherever it is listed.
	s = hardened()
	s.runner["yb-admin list_snapshots"] = "Snapshot UUID \tState \tCreation Time\n" +
		"0d4b4935-2c95-4523-95ab-9ead1e95e794 \tFAILED \t2026-11-29 00:20:38.000001\n" +
		"1d4b4935-2c95-4523-95ab-9ead1e95e794 \tCOMPLETE \t2026-11-28 00:20:38.000001\n"
	wantState(t, "newest snapshot failed, listed first", state(t, s, "8.1"), bench.Fail, "most recent snapshot is FAILED")
}

func TestRLSWithoutPolicyWarns45(t *testing.T) {
	s := hardened()
	s.ysql.rls = []collect.Row{
		{"tbl": "public.orders", "forced": "false", "policies": "2"},
		{"tbl": "public.invoices", "forced": "false", "policies": "0"},
	}
	r := state(t, s, "4.5")
	wantState(t, "4.5", r, bench.Warn, "app: public.invoices")
	if strings.Contains(r.Reason, "public.orders") {
		t.Errorf("4.5 reported a table that has policies: %s", r.Reason)
	}
}

func TestDefaultAndColumnPrivileges44(t *testing.T) {
	s := hardened()
	s.ysql.defACL = []collect.Row{{"owner": "app_owner", "schema": "public", "grantee": "PUBLIC", "privs": "INSERT,UPDATE"}}
	wantState(t, "default privileges to PUBLIC", state(t, s, "4.4"), bench.Fail, "1 grant(s) give DML to PUBLIC")

	s = hardened()
	s.ysql.colACL = []collect.Row{{"col": "public.customer.email", "grantee": "support", "privs": "UPDATE"}}
	r := state(t, s, "4.4")
	wantState(t, "column grant", r, bench.Warn, "1 non-owner DML grant(s)")
	if !strings.Contains(strings.Join(r.Evidence, "\n"), "column public.customer.email -> support [UPDATE]") {
		t.Errorf("4.4 evidence: %v", r.Evidence)
	}
}

func TestIdentAndInvalidRules58(t *testing.T) {
	rule := func(typ, method, errText string) collect.Row {
		return collect.Row{"line": "3", "type": typ, "database": "all", "user_name": "all", "address": "all", "auth_method": method, "error": errText}
	}
	s := hardened()
	s.ysql.hba = append(s.ysql.hba, rule("hostssl", "ident", ""))
	wantState(t, "ident over TCP", state(t, s, "5.8"), bench.Fail, "hostssl all all all ident")

	s = hardened()
	s.ysql.hba = append(s.ysql.hba, rule("hostssl", "", "invalid authentication method \"scram\""))
	wantState(t, "unparsable line", state(t, s, "5.8"), bench.Warn, "1 HBA line(s) are invalid")
}

func TestNarrowedYCQLAuditWarns33(t *testing.T) {
	s := hardened()
	s.tserverFlags["ycql_audit_excluded_keyspaces"] = "system,system_schema,system_virtual_schema,system_auth"
	wantState(t, "default exclusions", state(t, s, "3.3"), bench.Pass, "")

	s.tserverFlags["ycql_audit_excluded_categories"] = "DML,QUERY"
	wantState(t, "categories excluded", state(t, s, "3.3"), bench.Warn, "ycql_audit_excluded_categories=DML,QUERY")

	s = hardened()
	s.tserverFlags["ycql_enable_audit_log"] = "false"
	wantState(t, "off", state(t, s, "3.3"), bench.Fail, "expected true")
}

// ---- controls that do not apply, and controls counted twice ------------------

func TestSyslogControlsSkippedWithoutSyslog(t *testing.T) {
	// The default install has syslog_ident=postgres, which fails 3.1.10 when
	// the server logs to syslog, and is irrelevant when it does not.
	res := runAll(t, defaults().env(t))
	for _, id := range []string{"3.1.7", "3.1.8", "3.1.9", "3.1.10"} {
		wantState(t, id+" logging to stderr", res[id], bench.Skip, "does not log to syslog")
	}
	wantState(t, "3.1.1 still judged", res["3.1.1"], bench.Pass, "")

	s := defaults()
	s.ysql.settings["log_destination"] = "stderr,syslog"
	res = runAll(t, s.env(t))
	wantState(t, "3.1.10 logging to syslog", res["3.1.10"], bench.Fail, "")
	wantState(t, "3.1.7 logging to syslog", res["3.1.7"], bench.Pass, "")
}

func TestContainerNodes(t *testing.T) {
	// No time daemon and no systemd unit: a FAIL and a WARN on a host...
	s := hardened()
	s.systemd = false
	delete(s.runner, "timedatectl --value")
	host := s.env(t)
	if err := os.RemoveAll(host.Node.Host.Path("/proc/400")); err != nil {
		t.Fatal(err)
	}
	res := runAll(t, host)
	wantState(t, "1.7 on a host", res["1.7"], bench.Fail, "No time synchronization daemon")
	wantState(t, "1.2 on a host", res["1.2"], bench.Warn, "No YugabyteDB systemd unit")

	// ...and things the node cannot observe or do when it is a container.
	s = hardened()
	s.systemd, s.container = false, true
	delete(s.runner, "timedatectl --value")
	c := s.env(t)
	if err := os.RemoveAll(c.Node.Host.Path("/proc/400")); err != nil {
		t.Fatal(err)
	}
	res = runAll(t, c)
	wantState(t, "1.7 in a container", res["1.7"], bench.Warn, "Check time sync on the host")
	wantState(t, "1.2 in a container", res["1.2"], bench.Info, "container runtime or orchestrator")

	// A daemon that is visible is judged as before, container or not.
	s = hardened()
	s.container = true
	wantState(t, "1.7 in a container that sees the daemon", runAll(t, s.env(t))["1.7"], bench.Pass, "")
}

func TestRuntimeParametersCountedOnce71(t *testing.T) {
	// log_connections=off is 3.1.17's failure, not also 7.1's.
	s := hardened()
	s.ysql.settings["log_connections"] = "off"
	res := runAll(t, s.env(t))
	wantState(t, "3.1.17", res["3.1.17"], bench.Fail, "")
	wantState(t, "7.1", res["7.1"], bench.Pass, "1 other mismatch(es) are counted under their own controls")
	if !strings.Contains(strings.Join(res["7.1"].Evidence, "\n"), "MISMATCH, counted under 3.1.17") {
		t.Errorf("7.1 evidence does not show the mismatch: %v", res["7.1"].Evidence)
	}

	// A setting only 7.1 judges still fails it.
	s = hardened()
	s.ysql.settings["allow_system_table_mods"] = "on"
	wantState(t, "7.1 own setting", runAll(t, s.env(t))["7.1"], bench.Fail, "allow_system_table_mods")
}

// ---- more checks beyond the benchmark ----------------------------------------

func TestRPCClientCerts(t *testing.T) {
	wantState(t, "encryption only", extras(t, hardened())["X.4"], bench.Fail, "present no certificate")

	s := hardened()
	for _, f := range []map[string]string{s.tserverFlags, s.masterFlags} {
		f["node_to_node_encryption_use_client_certificates"] = "true"
	}
	wantState(t, "client certificates required", extras(t, s)["X.4"], bench.Pass, "")

	wantState(t, "no TLS at all", extras(t, defaults())["X.4"], bench.Fail, "neither encrypted nor authenticated")
}

func TestCAPrivateKeyOnNode(t *testing.T) {
	wantState(t, "node certificate only", extras(t, hardened())["X.5"], bench.Pass, "")

	s := hardened()
	s.caKey = true
	wantState(t, "CA key present", extras(t, s)["X.5"], bench.Fail, "/opt/yb/certs/ca.key")

	wantState(t, "no TLS configured", extras(t, defaults())["X.5"], bench.Skip, "no certificate directory")

	// Moved out of the database user's reach by yuga-hardening: better, not done.
	s = hardened()
	s.movedCAKey = true
	wantState(t, "CA key kept by yuga-hardening", extras(t, s)["X.5"], bench.Warn, "root on this node can")
}

func TestClientNodeName(t *testing.T) {
	dir := t.TempDir()
	touch := func(names ...string) {
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := clientNodeName(dir, "10.0.0.5"); got != "" {
		t.Errorf("empty directory: %q", got)
	}
	touch("ca.crt", "node.10.0.0.5.crt", "node.10.0.0.5.key")
	if got := clientNodeName(dir, "yb-1"); got != "10.0.0.5" {
		t.Errorf("the only pair: %q", got)
	}
	touch("node.yb-1.crt", "node.yb-1.key", "node.orphan.key")
	if got := clientNodeName(dir, "yb-1"); got != "yb-1" {
		t.Errorf("the pair named after the bind host: %q", got)
	}
	if got := clientNodeName(dir, "elsewhere"); got != "" {
		t.Errorf("two pairs and no match should not guess: %q", got)
	}
}

func TestLoginProtection(t *testing.T) {
	wantState(t, "nothing configured", extras(t, hardened())["X.6"], bench.Warn, "login profiles are off")

	s := hardened()
	s.tserverFlags["ysql_enable_profile"] = "true"
	s.ysql.settings["shared_preload_libraries"] += ",passwordcheck"
	wantState(t, "profiles on, none attached", extras(t, s)["X.6"], bench.Warn, "no role has one")

	s.ysql.profiles = []collect.Row{{"profiles": "1", "attached": "3"}}
	wantState(t, "profiles attached and passwordcheck loaded", extras(t, s)["X.6"], bench.Pass, "")
}

func TestPublicSchemaCreate(t *testing.T) {
	wantState(t, "closed", extras(t, hardened())["X.7"], bench.Pass, "")

	s := hardened()
	s.ysql.pubOpen = true
	wantState(t, "open in one database", extras(t, s)["X.7"], bench.Fail, "1 database(s): app")
}

func TestWebEndpointsBeyondTheUIs(t *testing.T) {
	loop := func() *scenario {
		s := hardened()
		s.tserverFlags["webserver_interface"], s.masterFlags["webserver_interface"] = "127.0.0.1", "127.0.0.1"
		return s
	}
	// The server UIs are on loopback, the metrics ports are not.
	s := loop()
	s.listeners = []string{"10.0.0.5:13000", "10.0.0.5:12000", "10.0.0.5:5433"}
	r := extras(t, s)["X.1"]
	wantState(t, "metrics ports open", r, bench.Warn, "YSQL metrics endpoint on 10.0.0.5:13000")
	if !strings.Contains(r.Reason, "YCQL metrics endpoint on 10.0.0.5:12000") || strings.Contains(r.Reason, "5433") {
		t.Errorf("reason = %q", r.Reason)
	}

	s = loop()
	s.listeners = []string{"127.0.0.1:13000", "127.0.0.1:12000"}
	wantState(t, "metrics on loopback", extras(t, s)["X.1"], bench.Pass, "")

	s = loop()
	s.tserverFlags["pgsql_proxy_webserver_port"] = "13001"
	s.listeners = []string{"0.0.0.0:13001"}
	wantState(t, "moved metrics port", extras(t, s)["X.1"], bench.Warn, "YSQL metrics endpoint on 0.0.0.0:13001")

	s = loop()
	s.ui, s.listeners = true, []string{"10.0.0.5:15433"}
	wantState(t, "yugabyted UI", extras(t, s)["X.1"], bench.Warn, "yugabyted UI on 10.0.0.5:15433")

	// The UI port is listening, but yugabyted-ui is not running: not ours.
	s = loop()
	s.listeners = []string{"10.0.0.5:15433"}
	wantState(t, "port 15433 without the UI", extras(t, s)["X.1"], bench.Pass, "")
}

func TestCoreDumps(t *testing.T) {
	wantState(t, "off", extras(t, hardened())["X.8"], bench.Pass, "")

	s := hardened()
	s.coreLimit = "unlimited"
	wantState(t, "unlimited", extras(t, s)["X.8"], bench.Warn, "yb-master (unlimited)")
}

func TestPublicDBConnect(t *testing.T) {
	// The PostgreSQL default: PUBLIC connects everywhere. postgres is exempt.
	r := extras(t, hardened())["X.9"]
	wantState(t, "default", r, bench.Warn, "1 database(s): app")

	s := hardened()
	s.ysql.dbACL = []collect.Row{
		{"datname": "app", "pub_connect": "false", "pub_temp": "false"},
		{"datname": "postgres", "pub_connect": "true", "pub_temp": "true"},
	}
	wantState(t, "revoked", extras(t, s)["X.9"], bench.Pass, "")
}

func TestLoginRoleLimits(t *testing.T) {
	r := extras(t, hardened())["X.10"]
	wantState(t, "no limits", r, bench.Warn, "1 login role(s) have no connection limit")
	// The superuser has no limit either, but a limit does not bind it.
	if !strings.Contains(r.Reason, "1 password(s) never expire: app") || strings.Contains(r.Reason, "limit, so one of them can use up every connection: app, yugabyte") {
		t.Errorf("reason = %q", r.Reason)
	}

	s := hardened()
	s.ysql.logins = []collect.Row{
		{"rolname": "app", "super": "false", "connlimit": "50", "has_password": "true", "no_expiry": "false"},
		{"rolname": "cert_only", "super": "false", "connlimit": "10", "has_password": "false", "no_expiry": "true"},
	}
	wantState(t, "limited", extras(t, s)["X.10"], bench.Pass, "")
}

func TestServerFileAccess(t *testing.T) {
	wantState(t, "default", extras(t, hardened())["X.11"], bench.Warn, "read and write files")

	s := hardened()
	s.tserverFlags["ysql_disable_server_file_access"] = "true"
	wantState(t, "disabled", extras(t, s)["X.11"], bench.Pass, "")
}
