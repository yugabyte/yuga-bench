package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/collect"
)

func init() {
	register("cluster_health", checkClusterHealth)
	register("tls_node_to_node", checkTLSNodeToNode)
	register("backups", checkBackups)
	register("ycql_default_password", checkYCQLDefaultPassword)
	register("ycql_superusers", checkYCQLSuperusers)
	register("ycql_roles", checkYCQLRoles)
	register("ycql_bind_address", checkYCQLBind)
	register("ycql_audit", checkYCQLAudit)
}

type mastersDoc struct {
	Masters []struct {
		InstanceID struct {
			PermanentUUID string `json:"permanent_uuid"`
		} `json:"instance_id"`
		Registration struct {
			PrivateRPCAddresses []struct {
				Host string `json:"host"`
				Port int    `json:"port"`
			} `json:"private_rpc_addresses"`
		} `json:"registration"`
		Role  json.RawMessage `json:"role"`
		Error json.RawMessage `json:"error"`
	} `json:"masters"`
}

type healthDoc struct {
	DeadNodes              []string `json:"dead_nodes"`
	UnderReplicatedTablets []string `json:"under_replicated_tablets"`
	Error                  string   `json:"error"`
}

func roleName(raw json.RawMessage) string {
	s := strings.Trim(string(raw), `"`)
	switch s {
	case "0":
		return "FOLLOWER"
	case "1":
		return "LEADER"
	case "2":
		return "LEARNER"
	}
	return s
}

// 1.3
func checkClusterHealth(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	urls := env.Node.MasterWebURLs(env.MasterURL)
	var errs []string
	for _, base := range urls {
		var m mastersDoc
		if err := collect.GetJSON(ctx, env.Node.Web, base+"/api/v1/masters", &m); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		var h healthDoc
		herr := collect.GetJSON(ctx, env.Node.Web, base+"/api/v1/health-check", &h)
		var ev, problems []string
		leaders := 0
		for _, ms := range m.Masters {
			addr := ms.InstanceID.PermanentUUID
			if len(ms.Registration.PrivateRPCAddresses) > 0 {
				a := ms.Registration.PrivateRPCAddresses[0]
				addr = fmt.Sprintf("%s:%d", a.Host, a.Port)
			}
			role := roleName(ms.Role)
			if role == "LEADER" {
				leaders++
			}
			hasErr := len(ms.Error) > 0 && string(ms.Error) != "null"
			ev = append(ev, fmt.Sprintf("master %s role=%s error=%t", addr, role, hasErr))
			if hasErr {
				problems = append(problems, fmt.Sprintf("master %s is unreachable/errored: %s", addr, string(ms.Error)))
			}
		}
		if len(m.Masters) == 0 {
			problems = append(problems, "master list is empty")
		} else if leaders != 1 {
			problems = append(problems, fmt.Sprintf("expected exactly one master leader, found %d", leaders))
		}
		switch {
		case herr != nil:
			ev = append(ev, "health-check unavailable: "+herr.Error())
		case h.Error != "":
			ev = append(ev, "health-check error: "+h.Error)
		default:
			if len(h.DeadNodes) > 0 {
				problems = append(problems, fmt.Sprintf("%d dead tserver(s): %s", len(h.DeadNodes), strings.Join(h.DeadNodes, ", ")))
			}
			ev = append(ev, fmt.Sprintf("dead tservers: %d, under-replicated tablets: %d", len(h.DeadNodes), len(h.UnderReplicatedTablets)))
		}
		o := Outcome{Source: base, Evidence: ev}
		if len(problems) > 0 {
			o.State, o.Reason = bench.Fail, strings.Join(problems, "; ")
		} else if herr != nil || h.Error != "" {
			o.State, o.Reason = bench.Warn, "masters are healthy but tserver health could not be read"
		} else if n := len(h.UnderReplicatedTablets); n > 0 {
			o.State, o.Reason = bench.Warn, fmt.Sprintf("%d tablet(s) are under-replicated: the cluster is up but has fewer copies of that data than configured. Re-check once it settles; if it persists, find the missing replicas.", n)
		} else {
			o.State, o.Reason = bench.Pass, fmt.Sprintf("%d master(s) with one leader; no dead tservers", len(m.Masters))
		}
		return o
	}
	// Fallback: ask YSQL which tservers it can see.
	if env.YSQL != nil {
		if rows, err := env.YSQL.Query(ctx, "", `SELECT host, port::text AS port, node_type FROM yb_servers() ORDER BY host`); err == nil {
			var ev []string
			for _, r := range rows {
				ev = append(ev, fmt.Sprintf("tserver %s:%s (%s)", r["host"], r["port"], r["node_type"]))
			}
			ev = append(ev, "master web UI errors: "+strings.Join(errs, "; "))
			return warn(fmt.Sprintf("master web UI unreachable; YSQL reports %d live tserver(s). Verify masters with yb-admin list_all_masters.", len(rows)), ev...)
		}
	}
	if len(urls) == 0 {
		return warn("no master address known on this node (tserver_master_addrs/master_addresses); use --master-url")
	}
	return warn("could not reach the master web UI: " + strings.Join(errs, "; "))
}

// 7.2
func checkTLSNodeToNode(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, problems []string
	fallback := false
	for _, s := range servers(env.Node) {
		for _, f := range []struct{ name, want string }{
			{"use_node_to_node_encryption", "true"},
			{"allow_insecure_connections", "false"},
		} {
			v, src, _ := s.Flag(f.name)
			if src != "varz" {
				fallback = true
			}
			ev = append(ev, fmt.Sprintf("yb-%s --%s=%s (%s)", s.Kind, f.name, v, src))
			if !strings.EqualFold(v, f.want) {
				problems = append(problems, fmt.Sprintf("yb-%s --%s=%s (want %s)", s.Kind, f.name, v, f.want))
			}
		}
		if certs, _, ok := s.Flag("certs_dir"); ok && certs != "" {
			ev = append(ev, fmt.Sprintf("yb-%s --certs_dir=%s", s.Kind, certs))
		}
	}
	if fallback {
		for _, s := range servers(env.Node) {
			if s.VarzErr != nil {
				ev = append(ev, flagSourceNote(s))
			}
		}
	}
	var dirs []string
	for _, s := range servers(env.Node) {
		if p := oldProtocols(s); p != "" {
			problems = append(problems, fmt.Sprintf("yb-%s %s", s.Kind, p))
		}
		if d, _, _ := s.Flag("certs_dir"); d != "" && !contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	if len(problems) > 0 {
		return fail("Server-to-server TLS is not enforced: "+strings.Join(problems, "; "), ev...)
	}
	cev, cproblems, cwarns := certFindings(env, dirs)
	ev = append(ev, cev...)
	switch {
	case len(cproblems) > 0:
		return fail("Server-to-server TLS is on, but: "+strings.Join(cproblems, "; "), ev...)
	case len(cwarns) > 0:
		return warn("Server-to-server TLS is on, but: "+strings.Join(cwarns, "; "), ev...)
	}
	return pass("Server-to-server TLS is enabled, insecure connections are refused and the certificates are valid.", ev...)
}

// ybAdminCommand locates yb-admin next to the server binaries and returns
// it with the arguments every call needs. why is set when it cannot be run.
func ybAdminCommand(env *Env) (bin string, args []string, why string) {
	if !env.Node.HostCommands {
		return "", nil, "yb-admin is not run when reading a relocated --host-root; run yuga-bench on the host"
	}
	for _, s := range servers(env.Node) {
		if d := s.Process.BinDir(); d != "" {
			p := filepath.Join(d, "yb-admin")
			if _, err := os.Stat(p); err == nil {
				bin = p
				break
			}
		}
	}
	if bin == "" {
		return "", nil, "yb-admin not found next to the server binaries"
	}
	masters := env.Node.MasterAddresses()
	if masters == "" {
		return "", nil, "no master addresses known on this node"
	}
	args = []string{"--master_addresses", masters}
	for _, s := range servers(env.Node) {
		if v, _, _ := s.Flag("use_node_to_node_encryption"); isTrue(v) {
			if certs, _, ok := s.Flag("certs_dir"); ok && certs != "" {
				args = append(args, "--certs_dir_name", certs)
				// A server that asks for client certificates only answers
				// yb-admin when it presents the node's own.
				if cc, _, _ := s.Flag("node_to_node_encryption_use_client_certificates"); isTrue(cc) {
					if name := clientNodeName(env.Node.Host.Path(certs), rpcHost(s)); name != "" {
						args = append(args, "--client_node_name", name)
					}
				}
			}
			break
		}
	}
	return bin, args, ""
}

// rpcHost is the host of the server's first RPC bind address.
func rpcHost(s *collect.Server) string {
	v, _, _ := s.Flag("rpc_bind_addresses")
	first := strings.TrimSpace(strings.Split(v, ",")[0])
	if h, _, err := net.SplitHostPort(first); err == nil {
		return h
	}
	return first
}

// clientNodeName picks the <name> of a node.<name>.crt/.key pair in dir for
// yb-admin to present: the one named after the server's bind host, else the
// only one there is.
func clientNodeName(dir, host string) string {
	keys, _ := filepath.Glob(filepath.Join(dir, "node.*.key"))
	var names []string
	for _, k := range keys {
		name := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(k), "node."), ".key")
		if _, err := os.Stat(filepath.Join(dir, "node."+name+".crt")); err != nil {
			continue
		}
		if name == host {
			return name
		}
		names = append(names, name)
	}
	if len(names) == 1 {
		return names[0]
	}
	return ""
}

var snapshotLine = regexp.MustCompile(`^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\s+(\S+)\s*(.*)$`)

// snapshotTime parses a time as yb-admin prints it, in the node's time zone.
func snapshotTime(s string) (time.Time, bool) {
	t, err := time.ParseInLocation("2006-01-02 15:04:05.999999", strings.TrimSpace(s), time.Local)
	return t, err == nil
}

// 8.1
func checkBackups(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	ybAdmin, args, why := ybAdminCommand(env)
	if why != "" {
		return warn(why + "; verify snapshot schedules or YugabyteDB Anywhere backup schedules manually.")
	}
	ev := []string{"yb-admin: " + ybAdmin}
	out, err := env.Node.Runner.Run(ctx, ybAdmin, append(args, "list_snapshot_schedules")...)
	if err != nil {
		return warn(fmt.Sprintf("yb-admin list_snapshot_schedules failed: %v: %s", err, firstLine(out)), ev...)
	}
	var sched struct {
		Schedules []struct {
			ID      string `json:"id"`
			Options struct {
				Filter    string `json:"filter"`
				Interval  string `json:"interval"`
				Retention string `json:"retention"`
				Delete    string `json:"delete_time"`
			} `json:"options"`
			Snapshots []struct {
				Time string `json:"snapshot_time"`
			} `json:"snapshots"`
		} `json:"schedules"`
	}
	if err := json.Unmarshal(jsonPart(out), &sched); err != nil {
		return warn("could not parse list_snapshot_schedules output: "+err.Error(), append(ev, firstLine(out))...)
	}
	active := 0
	covered := map[string]bool{}
	var stale []string
	for _, s := range sched.Schedules {
		state := "active"
		if s.Options.Delete != "" {
			state = "deleting"
		} else {
			active++
			// A schedule that exists but stopped producing snapshots is
			// not a backup. Allow one missed run before calling it stale.
			var newest time.Time
			for _, sn := range s.Snapshots {
				if t, ok := snapshotTime(sn.Time); ok && t.After(newest) {
					newest = t
				}
			}
			if mins, err := strconv.Atoi(strings.Fields(s.Options.Interval + " x")[0]); err == nil && mins > 0 && !newest.IsZero() {
				interval := time.Duration(mins) * time.Minute
				if age := env.Now.Sub(newest); age > 2*interval {
					stale = append(stale, fmt.Sprintf("%s: newest snapshot is %s old, the schedule runs every %s",
						s.Options.Filter, age.Round(time.Minute), interval))
				}
			}
			for _, f := range strings.FieldsFunc(s.Options.Filter, func(r rune) bool { return r == ',' || r == ' ' }) {
				covered[strings.ToLower(f)] = true
			}
		}
		ev = append(ev, fmt.Sprintf("schedule %s %s every %s, retention %s, %d snapshot(s), %s",
			s.ID, s.Options.Filter, s.Options.Interval, s.Options.Retention, len(s.Snapshots), state))
	}
	out, err = env.Node.Runner.Run(ctx, ybAdmin, append(args, "list_snapshots")...)
	if err != nil {
		return warn(fmt.Sprintf("yb-admin list_snapshots failed: %v", err), ev...)
	}
	// "Most recent" goes by creation time where yb-admin prints one, and by
	// position in the list otherwise.
	complete, last := 0, ""
	var lastTime time.Time
	for _, l := range strings.Split(string(out), "\n") {
		m := snapshotLine.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		if t, ok := snapshotTime(m[3]); !ok || !t.Before(lastTime) {
			last, lastTime = m[2], t
		}
		if m[2] == "COMPLETE" {
			complete++
		}
	}
	ev = append(ev, fmt.Sprintf("snapshots COMPLETE: %d, most recent state: %s", complete, orDash(last)))
	var problems []string
	if active == 0 {
		problems = append(problems, "no active snapshot schedule")
	}
	// Every database and keyspace needs its own schedule: one schedule on
	// one database says nothing about the others.
	var uncovered []string
	coverageErr := ""
	if out, err := env.Node.Runner.Run(ctx, ybAdmin, append(args, "list_namespaces")...); err != nil {
		coverageErr = fmt.Sprintf("yb-admin list_namespaces failed: %v", err)
	} else if all := userNamespaces(string(out)); len(all) == 0 {
		coverageErr = "yb-admin list_namespaces listed no user namespaces"
	} else {
		exempt := env.Policy.Strings("backup_exempt_namespaces")
		var have, skipped []string
		for _, ns := range all {
			switch {
			case covered[strings.ToLower(ns)]:
				have = append(have, ns)
			case contains(exempt, ns):
				skipped = append(skipped, ns)
			default:
				uncovered = append(uncovered, ns)
			}
		}
		ev = append(ev, fmt.Sprintf("namespaces with a schedule: %s", orDash(strings.Join(have, ", "))))
		if len(skipped) > 0 {
			ev = append(ev, "exempt by policy (backup_exempt_namespaces): "+strings.Join(skipped, ", "))
		}
		if len(uncovered) > 0 {
			ev = append(ev, "namespaces without a schedule: "+strings.Join(uncovered, ", "))
		}
	}
	if active > 0 && len(uncovered) > 0 {
		problems = append(problems, fmt.Sprintf("%d namespace(s) have no snapshot schedule: %s", len(uncovered), strings.Join(capList(uncovered, 20), ", ")))
	}
	if complete == 0 {
		problems = append(problems, "no COMPLETE snapshot")
	}
	if last == "FAILED" || last == "CREATING" {
		problems = append(problems, "most recent snapshot is "+last)
	}
	if len(stale) > 0 {
		problems = append(problems, "snapshots have stopped: "+strings.Join(stale, "; "))
	}
	if len(problems) > 0 {
		return fail(strings.Join(problems, "; ")+". If backups are taken by YugabyteDB Anywhere or another tool, record an exception.", ev...)
	}
	if coverageErr != "" {
		return warn("Snapshot schedules exist, but which databases they cover could not be confirmed: "+coverageErr, ev...)
	}
	return pass("Every database and keyspace has a snapshot schedule and snapshots completed. Test restores regularly.", ev...)
}

// userNamespaces parses "yb-admin list_namespaces" and returns the running
// user namespaces as "ysql.<db>" / "ycql.<keyspace>", the form snapshot
// schedule filters use. System namespaces are left out.
func userNamespaces(out string) []string {
	var res []string
	user := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "User Namespaces"):
			user = true
			continue
		case strings.HasPrefix(l, "System Namespaces"):
			user = false
			continue
		}
		f := strings.Fields(l)
		if !user || len(f) < 3 {
			continue
		}
		lang := strings.ToLower(f[2])
		if lang != "ysql" && lang != "ycql" {
			continue
		}
		if len(f) >= 4 && f[3] != "RUNNING" {
			continue
		}
		res = append(res, lang+"."+f[0])
	}
	sort.Strings(res)
	return res
}

func jsonPart(out []byte) []byte {
	s := string(out)
	if i := strings.IndexByte(s, '{'); i >= 0 {
		return []byte(s[i:])
	}
	return out
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func ycqlEnabled(env *Env) (bool, string) {
	s := env.Node.TServer
	v, _, _ := s.Flag("start_cql_proxy")
	if v != "" && !isTrue(v) {
		return false, "YCQL is disabled on this tserver (--start_cql_proxy=false)"
	}
	return true, ""
}

func ycqlAuth(env *Env) bool {
	v, _, _ := env.Node.TServer.Flag("use_cassandra_authentication")
	return isTrue(v)
}

// 5.2
func checkYCQLDefaultPassword(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if ok, why := ycqlEnabled(env); !ok {
		return Outcome{State: bench.Skip, Reason: why}
	}
	if !ycqlAuth(env) {
		return fail("YCQL authentication is disabled (5.1): any client can connect without a password.")
	}
	if !env.Probes {
		return warn("login probes disabled (--no-probes); verify manually with ycqlsh -u cassandra -p cassandra")
	}
	if env.YCQL == nil {
		return unavailable("YCQL", env.YCQLErr)
	}
	var ev []string
	for _, cred := range env.Policy.Strings("ycql_default_credentials") {
		user, pass, _ := strings.Cut(cred, ":")
		ok, err := env.YCQL.ProbeLogin(ctx, user, pass)
		switch {
		case err != nil:
			return warn(fmt.Sprintf("YCQL login probe as %s could not run: %v", user, err), ev...)
		case ok:
			return fail(fmt.Sprintf("YCQL login as %s with the default password succeeded", user), ev...)
		default:
			ev = append(ev, fmt.Sprintf("login as %s with the default password was rejected", user))
		}
	}
	return pass("Default YCQL credentials are rejected.", ev...)
}

func ycqlQuery(ctx context.Context, env *Env, cql string) ([]collect.Row, *Outcome) {
	if ok, why := ycqlEnabled(env); !ok {
		return nil, &Outcome{State: bench.Skip, Reason: why}
	}
	if env.YCQL == nil {
		o := unavailable("YCQL", env.YCQLErr)
		return nil, &o
	}
	if ycqlAuth(env) && !env.YCQLHasCreds {
		o := warn("YCQL authentication is on; pass --ycql-user and a password (YB_YCQL_PASSWORD) to inspect roles")
		return nil, &o
	}
	rows, err := env.YCQL.Query(ctx, cql)
	if err != nil {
		o := unavailable("YCQL query", err)
		return nil, &o
	}
	return rows, nil
}

// 5.3
func checkYCQLSuperusers(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	rows, o := ycqlQuery(ctx, env, "SELECT role, is_superuser, can_login FROM system_auth.roles")
	if o != nil {
		return *o
	}
	allowed := env.Policy.Strings("ycql_superusers")
	var ev, unapproved []string
	cassandraSuper := false
	for _, r := range rows {
		if !isTrue(r["is_superuser"]) {
			continue
		}
		ev = append(ev, fmt.Sprintf("superuser %s (can_login=%s)", r["role"], r["can_login"]))
		if r["role"] == "cassandra" {
			cassandraSuper = true
		} else if len(allowed) > 0 && !contains(allowed, r["role"]) {
			unapproved = append(unapproved, r["role"])
		}
	}
	switch {
	case cassandraSuper:
		return fail("The well-known cassandra role is a superuser.", ev...)
	case len(unapproved) > 0:
		return warn("Superuser roles not in ycql_superusers: "+strings.Join(unapproved, ", "), ev...)
	case len(allowed) == 0:
		return info("cassandra is not a superuser. Confirm the remaining superusers are approved (list them in ycql_superusers).", ev...)
	}
	return pass("cassandra is not a superuser and all superusers are approved.", ev...)
}

// 5.4
func checkYCQLRoles(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	rows, o := ycqlQuery(ctx, env, "SELECT role, can_login, is_superuser, member_of FROM system_auth.roles")
	if o != nil {
		return *o
	}
	var ev []string
	for _, r := range rows {
		ev = append(ev, fmt.Sprintf("role %s login=%s superuser=%s member_of=[%s]", r["role"], r["can_login"], r["is_superuser"], r["member_of"]))
	}
	perms, err := env.YCQL.Query(ctx, "SELECT role, resource, permissions FROM system_auth.role_permissions")
	if err == nil {
		for _, p := range perms {
			ev = append(ev, fmt.Sprintf("grant %s on %s: %s", p["role"], p["resource"], p["permissions"]))
		}
	} else {
		ev = append(ev, "role_permissions not readable: "+err.Error())
	}
	return info(fmt.Sprintf("%d YCQL role(s); confirm each is needed and has only required permissions.", len(rows)), capList(ev, 80)...)
}

// 3.3
func checkYCQLAudit(_ context.Context, env *Env, _ *bench.Check) Outcome {
	s := env.Node.TServer
	v, src, _ := s.Flag("ycql_enable_audit_log")
	actual := v
	if actual == "" {
		actual = "<not set>"
	}
	o := Outcome{Actual: actual, Expected: "true", Source: "gflag:tserver:ycql_enable_audit_log",
		Evidence: []string{fmt.Sprintf("yb-tserver --ycql_enable_audit_log=%s (%s)", actual, src)}}
	if !isTrue(v) {
		o.State, o.Reason = bench.Fail, fmt.Sprintf("ycql_enable_audit_log = %s, expected true", actual)
		return o
	}
	// Auditing can be on and still record almost nothing.
	var narrowed []string
	for _, f := range []string{"ycql_audit_excluded_categories", "ycql_audit_included_categories",
		"ycql_audit_excluded_users", "ycql_audit_included_users", "ycql_audit_included_keyspaces"} {
		if fv, _, _ := s.Flag(f); strings.TrimSpace(fv) != "" {
			narrowed = append(narrowed, f+"="+fv)
		}
	}
	if fv, _, _ := s.Flag("ycql_audit_excluded_keyspaces"); fv != "" {
		o.Evidence = append(o.Evidence, "ycql_audit_excluded_keyspaces="+fv)
	}
	if len(narrowed) > 0 {
		o.Evidence = append(o.Evidence, narrowed...)
		o.State, o.Reason = bench.Warn, "YCQL auditing is on but narrowed by "+strings.Join(narrowed, ", ")+"; confirm nothing that must be audited is left out."
		return o
	}
	o.State, o.Reason = bench.Pass, "YCQL auditing is on for every statement category and user."
	return o
}

// 5.5
func checkYCQLBind(_ context.Context, env *Env, _ *bench.Check) Outcome {
	if ok, why := ycqlEnabled(env); !ok {
		return Outcome{State: bench.Skip, Reason: why}
	}
	s := env.Node.TServer
	v, src, _ := s.Flag("cql_proxy_bind_address")
	if v == "" {
		rpc, _, _ := s.Flag("rpc_bind_addresses")
		h, _ := collect.SplitHostPortDefault(rpc, "")
		v = h + ":9042"
		src += ", derived from rpc_bind_addresses"
	}
	host, _ := collect.SplitHostPortDefault(v, "9042")
	o := Outcome{Actual: v, Source: src, Evidence: []string{fmt.Sprintf("cql_proxy_bind_address=%s (%s)", v, src)}}
	allowed := env.Policy.Strings("ycql_allowed_bind_addresses")
	switch {
	case host == "0.0.0.0" || host == "::" || host == "":
		o.State, o.Reason = bench.Warn, "YCQL listens on all interfaces; bind it to an approved address."
	case len(allowed) > 0 && !contains(allowed, host) && !contains(allowed, v):
		o.State, o.Reason = bench.Fail, fmt.Sprintf("YCQL binds to %s, which is not in ycql_allowed_bind_addresses", v)
	case len(allowed) > 0:
		o.State, o.Reason = bench.Pass, "YCQL binds to an approved address."
	default:
		o.State, o.Reason = bench.Info, fmt.Sprintf("YCQL binds to %s; confirm it is approved (or list it in ycql_allowed_bind_addresses).", v)
	}
	return o
}
