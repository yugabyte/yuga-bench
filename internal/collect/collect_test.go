package collect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FakeProc writes a minimal /proc/<pid> entry under root.
func FakeProc(t *testing.T, root string, pid string, args []string, uid, umask string) {
	t.Helper()
	dir := filepath.Join(root, "proc", pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o644))
	status := "Name:\tx\nUmask:\t" + umask + "\nUid:\t" + uid + "\t" + uid + "\t" + uid + "\t" + uid + "\n"
	must(t, os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "comm"), []byte(filepath.Base(args[0])+"\n"), 0o644))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	must(t, os.MkdirAll(filepath.Dir(full), 0o755))
	must(t, os.WriteFile(full, []byte(content), 0o644))
}

func TestFindProcessesAndFlags(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/home/yugabyte/tserver/conf/server.conf",
		"# yba generated\n--ysql_enable_auth=true\n--use_cassandra_authentication=false\n--rpc_bind_addresses=10.0.0.5:9100\n")
	FakeProc(t, root, "100", []string{"/home/yugabyte/tserver/bin/yb-tserver",
		"--flagfile", "/home/yugabyte/tserver/conf/server.conf", "--use_cassandra_authentication=true", "--nostart_cql_proxy"}, "994", "0077")
	FakeProc(t, root, "200", []string{"/opt/yb/bin/yb-master", "--master_addresses=10.0.0.5:7100"}, "0", "0022")
	FakeProc(t, root, "300", []string{"/usr/bin/python3", "/opt/yb/bin/yugabyted", "start"}, "994", "0022")
	FakeProc(t, root, "400", []string{"/usr/sbin/chronyd"}, "0", "0022")
	h := Host{Root: root}
	procs, err := FindProcesses(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(procs) != 3 {
		t.Fatalf("want 3 yb processes, got %+v", procs)
	}
	ts := procs[0]
	if ts.Kind != "yb-tserver" || ts.UID != 994 || ts.Umask != "0077" {
		t.Fatalf("bad tserver %+v", ts)
	}
	if procs[2].Kind != "yugabyted" {
		t.Fatalf("yugabyted not detected: %+v", procs[2])
	}
	flags, files, err := ParseFlags(h, ts.Args)
	if err != nil {
		t.Fatal(err)
	}
	if flags["ysql_enable_auth"] != "true" || flags["use_cassandra_authentication"] != "true" {
		t.Fatalf("command line should override flagfile: %v", flags)
	}
	if flags["start_cql_proxy"] != "false" {
		t.Fatalf("--noX should set X=false: %v", flags)
	}
	if len(files) != 1 {
		t.Fatalf("flagfile not recorded: %v", files)
	}
	if got := h.TimeSyncProcesses(); len(got) != 1 || got[0] != "chronyd" {
		t.Fatalf("time sync: %v", got)
	}
}

func TestMissingFlagfileReported(t *testing.T) {
	_, _, err := ParseFlags(Host{Root: t.TempDir()}, []string{"yb-tserver", "--flagfile=/nope.conf"})
	if err == nil {
		t.Fatal("expected error for missing flagfile")
	}
}

func TestFetchVarz(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/varz":
			_, _ = w.Write([]byte(`{"flags":[{"name":"ysql_enable_auth","value":"true","type":"Custom"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, _ := WebOptions{}.client()
	f, err := fetchVarz(context.Background(), c, srv.URL)
	if err != nil || f["ysql_enable_auth"] != "true" {
		t.Fatalf("json varz: %v %v", f, err)
	}

	raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/varz" {
			_, _ = w.Write([]byte("--ysql_enable_auth=false\n--ysql_pg_conf_csv=log_connections=on,log_statement='ddl'\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer raw.Close()
	f, err = fetchVarz(context.Background(), c, raw.URL)
	if err != nil || f["ysql_enable_auth"] != "false" || !strings.Contains(f["ysql_pg_conf_csv"], "log_statement") {
		t.Fatalf("raw varz: %v %v", f, err)
	}
}

func TestServerFlagPrecedence(t *testing.T) {
	s := &Server{Kind: "tserver", CmdFlags: map[string]string{"a": "cmd"}, Effective: map[string]string{"a": "varz"}}
	if v, src, _ := s.Flag("a"); v != "varz" || src != "varz" {
		t.Fatalf("got %s %s", v, src)
	}
	s.Effective = nil
	if v, src, _ := s.Flag("a"); v != "cmd" || src != "cmdline" {
		t.Fatalf("got %s %s", v, src)
	}
	if v, src, _ := s.Flag("ysql_enable_auth"); v != "false" || src != "default" {
		t.Fatalf("default: got %s %s", v, src)
	}
}

func TestWebCandidates(t *testing.T) {
	got := webCandidates("tserver", map[string]string{"rpc_bind_addresses": "10.1.2.3:9100", "webserver_certificate_file": "/c"})
	if got[0] != "https://10.1.2.3:9000" || got[len(got)-1] != "https://127.0.0.1:9000" {
		t.Fatalf("candidates %v", got)
	}
}

func TestUsersGroupsSystemd(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nyugabyte:x:994:991::/home/yugabyte:/bin/bash\n")
	writeFile(t, root, "/etc/group", "root:x:0:\nyugabyte:x:991:\nwheel:x:10:yugabyte\n")
	writeFile(t, root, "/home/yugabyte/.config/systemd/user/yb-tserver.service", "[Unit]\n")
	must(t, os.MkdirAll(filepath.Join(root, "/home/yugabyte/.config/systemd/user/default.target.wants"), 0o755))
	must(t, os.Symlink("../yb-tserver.service", filepath.Join(root, "/home/yugabyte/.config/systemd/user/default.target.wants/yb-tserver.service")))
	writeFile(t, root, "/etc/systemd/system/yb-master.service", "[Unit]\n")
	h := Host{Root: root}
	users, err := h.Users()
	must(t, err)
	groups, err := h.Groups()
	must(t, err)
	u := UserByUID(users, 994)
	if u == nil || strings.Join(GroupsOf(*u, groups), ",") != "wheel,yugabyte" {
		t.Fatalf("groups of yugabyte: %v", GroupsOf(*u, groups))
	}
	units := h.SystemdUnits(users)
	enabled := map[string]bool{}
	for _, un := range units {
		enabled[un.Name] = un.Enabled
	}
	if !enabled["yb-tserver.service"] || enabled["yb-master.service"] {
		t.Fatalf("units %+v", units)
	}
}

// A malformed id must not turn an account into uid 0.
func TestUsersSkipsMalformedIDs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/etc/passwd", "yugabyte:x:abc:991::/home/yugabyte:/bin/bash\nbig:x:4294967296:0::/:/bin/sh\nok:x:1000:1000::/home/ok:/bin/sh\n")
	writeFile(t, root, "/etc/group", "bad:x:-1:\nok:x:1000:\n")
	h := Host{Root: root}
	users, err := h.Users()
	must(t, err)
	if len(users) != 1 || users[0].Name != "ok" || users[0].UID != 1000 {
		t.Fatalf("users %+v", users)
	}
	groups, err := h.Groups()
	must(t, err)
	if len(groups) != 1 || groups[0].Name != "ok" {
		t.Fatalf("groups %+v", groups)
	}
}

func TestYSQLSocketDir(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "/tmp/.yb.10.0.0.5:5433/.s.PGSQL.5433", "")
	dir, port := YSQLSocketDir(Host{Root: root}, map[string]string{"pgsql_proxy_bind_address": "10.0.0.5:5433"})
	if port != "5433" || !strings.HasSuffix(dir, "/tmp/.yb.10.0.0.5:5433") {
		t.Fatalf("got %s %s", dir, port)
	}
	dir, _ = YSQLSocketDir(Host{Root: root}, map[string]string{"pgsql_proxy_bind_address": "0.0.0.0:5433"})
	if !strings.HasSuffix(dir, "/tmp/.yb.10.0.0.5:5433") {
		t.Fatalf("glob fallback: %s", dir)
	}
}
