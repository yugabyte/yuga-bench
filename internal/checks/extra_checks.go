package checks

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

// Checks beyond the CIS benchmark (cfg/<benchmark>/extras.yaml). They are
// reported in their own group and never scored.

func init() {
	register("web_ui_exposure", checkWebUI)
	register("encryption_at_rest", checkEncryptionAtRest)
	register("data_dir_permissions", checkDataDirs)
	register("rpc_client_certs", checkRPCClientCerts)
	register("ca_private_key", checkCAPrivateKey)
	register("login_protection", checkLoginProtection)
	register("public_schema_create", checkPublicSchemaCreate)
	register("core_dumps", checkCoreDumps)
	register("public_db_connect", checkPublicDBConnect)
	register("login_role_limits", checkLoginRoleLimits)
	register("server_file_access", checkServerFileAccess)
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// X.1
func checkWebUI(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, open, plain []string
	judge := func(name, iface, port, pw, cert string) {
		addr := net.JoinHostPort(iface, port)
		ev = append(ev, fmt.Sprintf("%s on %s: password file %s, TLS certificate %s", name, addr, setOrNot(pw), setOrNot(cert)))
		switch {
		case isLoopback(iface):
		case pw == "":
			open = append(open, fmt.Sprintf("%s on %s", name, addr))
		case cert == "":
			plain = append(plain, fmt.Sprintf("%s on %s", name, addr))
		}
	}
	// extra reports a web port that is not the server's own UI, at the
	// addresses it really listens on.
	extra := func(name string, pid int, port string) {
		l, err := env.Node.Host.Listeners(pid)
		if err != nil {
			ev = append(ev, fmt.Sprintf("%s (port %s): listening sockets not readable: %v", name, port, err))
			return
		}
		for _, a := range l[port] {
			addr := net.JoinHostPort(a, port)
			ev = append(ev, fmt.Sprintf("%s on %s: no login", name, addr))
			if !isLoopback(a) {
				open = append(open, fmt.Sprintf("%s on %s", name, addr))
			}
		}
	}
	for _, s := range servers(env.Node) {
		iface, _, _ := s.Flag("webserver_interface")
		if iface == "" {
			iface = "0.0.0.0" // the server default: every interface
		}
		port, _, _ := s.Flag("webserver_port")
		if port == "" {
			port = map[string]string{"master": "7000", "tserver": "9000"}[s.Kind]
		}
		pw, _, _ := s.Flag("webserver_password_file")
		cert, _, _ := s.Flag("webserver_certificate_file")
		judge(fmt.Sprintf("yb-%s web UI", s.Kind), iface, port, pw, cert)
		if s.Kind != "tserver" {
			continue
		}
		// The YSQL and YCQL metrics endpoints are separate web servers.
		for _, m := range []struct{ name, flag, def string }{
			{"YSQL metrics endpoint", "pgsql_proxy_webserver_port", "13000"},
			{"YCQL metrics endpoint", "cql_proxy_webserver_port", "12000"},
		} {
			p, _, _ := s.Flag(m.flag)
			if p == "" {
				p = m.def
			}
			extra(m.name, s.Process.PID, p)
		}
	}
	for _, p := range env.Node.Host.ProcessesNamed("yugabyted-ui") {
		extra("yugabyted UI", p.PID, yugabytedUIPort)
	}
	switch {
	case len(open) > 0:
		return warn("Web endpoint without a login, reachable from the network: "+strings.Join(open, ", ")+". They show flags, tables, metrics and logs to anyone who can reach the port. Confirm a firewall restricts these ports.", ev...)
	case len(plain) > 0:
		return warn("Web UI asks for a password but serves plain HTTP, so the password crosses the network unencrypted: "+strings.Join(plain, ", ")+".", ev...)
	}
	return pass("The web endpoints are bound to loopback, or need a password over TLS.", ev...)
}

// yugabytedUIPort is where yugabyted-ui listens; it has no flag for it.
const yugabytedUIPort = "15433"

func setOrNot(v string) string {
	if v == "" {
		return "not set"
	}
	return "set"
}

// X.2
func checkEncryptionAtRest(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	bin, args, why := ybAdminCommand(env)
	if why != "" {
		return warn(why + "; check with 'yb-admin is_encryption_enabled'.")
	}
	out, err := env.Node.Runner.Run(ctx, bin, append(args, "is_encryption_enabled")...)
	if err != nil {
		return warn(fmt.Sprintf("yb-admin is_encryption_enabled failed: %v: %s", err, firstLine(out)))
	}
	status := ""
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "Encryption status") {
			status = strings.TrimSpace(l)
		}
	}
	ev := []string{"yb-admin is_encryption_enabled: " + orDash(status)}
	up := strings.ToUpper(status)
	switch {
	case strings.Contains(up, "ENABLED"):
		return pass("Cluster-wide encryption at rest is enabled.", ev...)
	case strings.Contains(up, "DISABLED"):
		return warn("YugabyteDB encryption at rest is off. Data files and WALs are written in clear unless the volumes are encrypted by the platform; confirm that they are.", ev...)
	}
	return warn("could not read the encryption status from yb-admin", append(ev, firstLine(out))...)
}

// X.3
func checkDataDirs(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, problems []string
	seen := map[string]bool{}
	unread := false
	for _, s := range servers(env.Node) {
		for _, flag := range []string{"fs_data_dirs", "fs_wal_dirs"} {
			v, _, _ := s.Flag(flag)
			for _, d := range splitCSV(v) {
				if seen[d] {
					continue
				}
				seen[d] = true
				root, err := os.Stat(env.Node.Host.Path(d))
				if err != nil {
					unread = true
					ev = append(ev, fmt.Sprintf("%s: %v", d, err))
					continue
				}
				ev = append(ev, fmt.Sprintf("%s: mode %04o%s", d, root.Mode().Perm(), ownerNote(root)))
				if uid, ok := ownerUID(root); ok && s.Process.UID >= 0 && uid != s.Process.UID {
					problems = append(problems, fmt.Sprintf("%s is owned by uid %d, not the uid %d that runs yb-%s", d, uid, s.Process.UID, s.Kind))
				}
				if root.Mode().Perm()&0o007 == 0 {
					continue // nothing below is reachable by other users
				}
				// The top directory lets others in, so the directories
				// that hold the data must each keep them out.
				for _, sub := range []string{"yb-data", "pg_data"} {
					p := filepath.Join(d, sub)
					st, err := os.Stat(env.Node.Host.Path(p))
					if err != nil {
						continue
					}
					ev = append(ev, fmt.Sprintf("%s: mode %04o", p, st.Mode().Perm()))
					if st.Mode().Perm()&0o007 != 0 {
						problems = append(problems, fmt.Sprintf("%s is mode %04o: other OS users can reach the files in it", p, st.Mode().Perm()))
					}
				}
			}
		}
	}
	o := Outcome{Expected: "no access for other OS users; owned by the server account", Evidence: ev}
	switch {
	case len(problems) > 0:
		o.State, o.Reason = bench.Fail, strings.Join(problems, "; ")
	case len(seen) == 0:
		o.State, o.Reason = bench.Warn, "fs_data_dirs is not known for the servers on this node"
	case unread:
		o.State, o.Reason = bench.Warn, "a data directory could not be read; run yuga-bench as root or as the YugabyteDB OS user"
	default:
		o.State, o.Reason = bench.Pass, "Data and WAL directories are closed to other OS users."
	}
	return o
}

func ownerUID(fi os.FileInfo) (int, bool) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), true
	}
	return 0, false
}

func ownerNote(fi os.FileInfo) string {
	if uid, ok := ownerUID(fi); ok {
		return fmt.Sprintf(", owner uid %d", uid)
	}
	return ""
}

// X.4
func checkRPCClientCerts(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, problems []string
	for _, s := range servers(env.Node) {
		enc, _, _ := s.Flag("use_node_to_node_encryption")
		cc, src, _ := s.Flag("node_to_node_encryption_use_client_certificates")
		if cc == "" {
			cc = "false" // the server default
		}
		ev = append(ev, fmt.Sprintf("yb-%s --node_to_node_encryption_use_client_certificates=%s (%s)", s.Kind, cc, src))
		switch {
		case !isTrue(enc):
			problems = append(problems, fmt.Sprintf("yb-%s RPC is neither encrypted nor authenticated (see 7.2)", s.Kind))
		case !isTrue(cc):
			problems = append(problems, fmt.Sprintf("yb-%s accepts RPC connections from clients that present no certificate", s.Kind))
		}
	}
	if len(problems) > 0 {
		return fail(strings.Join(problems, "; ")+". Anyone who can reach the RPC ports can run administrative commands such as yb-admin.", ev...)
	}
	return pass("Server-to-server connections require a client certificate.", ev...)
}

// hardeningCAKey is yuga-hardening's default --ca-key-dir.
const hardeningCAKey = "/var/lib/yuga-hardening/ca/ca.key"

// X.5
func checkCAPrivateKey(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var dirs, ev, found, unread []string
	for _, s := range servers(env.Node) {
		for _, f := range []string{"certs_dir", "certs_for_client_dir"} {
			if d, _, _ := s.Flag(f); d != "" && !contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
	}
	if len(dirs) == 0 {
		return Outcome{State: bench.Skip, Reason: "not applicable: no certificate directory is configured (see 7.2)"}
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(env.Node.Host.Path(dir))
		if err != nil {
			unread = append(unread, fmt.Sprintf("%s (%v)", dir, err))
			continue
		}
		cas := 0
		for _, e := range entries {
			ext := filepath.Ext(e.Name())
			if e.IsDir() || (ext != ".crt" && ext != ".pem") {
				continue
			}
			data, err := env.Node.Host.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			block, _ := pem.Decode(data)
			if block == nil || block.Type != "CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil || !c.IsCA {
				continue
			}
			cas++
			key := filepath.Join(dir, strings.TrimSuffix(e.Name(), ext)+".key")
			if _, err := os.Stat(env.Node.Host.Path(key)); err == nil {
				found = append(found, fmt.Sprintf("%s (key of CA %q)", key, c.Subject.CommonName))
			}
		}
		ev = append(ev, fmt.Sprintf("%s: %d CA certificate(s)", dir, cas))
	}
	switch {
	case len(found) > 0:
		return fail("A CA private key is stored on this node: "+strings.Join(found, ", ")+". Whoever compromises the node can issue certificates for every node and client.", ev...)
	case len(unread) > 0:
		return warn("certificate directory could not be read: "+strings.Join(unread, ", "), ev...)
	}
	// Where yuga-hardening keeps the key of a CA it generated: out of the
	// database user's reach, and still on the node.
	if _, err := os.Stat(env.Node.Host.Path(hardeningCAKey)); err == nil {
		return warn(fmt.Sprintf("No CA private key is in the certificate directories, but one is kept on this node in %s. The database user cannot read it; root on this node can. Move it off the node once every node has its certificate.", hardeningCAKey), ev...)
	}
	return pass("No CA private key is stored in the certificate directories.", ev...)
}

// X.6
func checkLoginProtection(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, gaps []string
	flag, src, _ := env.Node.TServer.Flag("ysql_enable_profile")
	if flag == "" {
		flag = "false" // the server default
	}
	ev = append(ev, fmt.Sprintf("yb-tserver --ysql_enable_profile=%s (%s)", flag, src))
	attached := ""
	if env.YSQL != nil {
		rows, err := env.YSQL.Query(ctx, "", `
			SELECT (SELECT count(*) FROM pg_yb_profile)::text AS profiles,
			       (SELECT count(*) FROM pg_yb_role_profile)::text AS attached`)
		if err != nil {
			ev = append(ev, "login profiles not readable: "+err.Error())
		} else if len(rows) == 1 {
			attached = rows[0]["attached"]
			ev = append(ev, fmt.Sprintf("%s login profile(s), attached to %s role(s)", rows[0]["profiles"], attached))
		}
	}
	switch {
	case !isTrue(flag):
		gaps = append(gaps, "login profiles are off, so failed logins never lock an account")
	case attached == "0":
		gaps = append(gaps, "login profiles are on but no role has one, so failed logins never lock an account")
	}
	spl, err := env.Setting(ctx, "shared_preload_libraries")
	switch {
	case err != nil:
		ev = append(ev, "shared_preload_libraries not readable: "+err.Error())
	case !contains(splitCSV(spl.Text), "passwordcheck"):
		gaps = append(gaps, "passwordcheck is not loaded, so weak passwords are accepted")
	default:
		ev = append(ev, "passwordcheck is in shared_preload_libraries")
	}
	if len(gaps) > 0 {
		return warn(strings.Join(gaps, "; ")+". If logins are checked by LDAP or certificates, confirm that system enforces this instead.", ev...)
	}
	return pass("Failed logins lock accounts and weak passwords are refused.", ev...)
}

// X.7
func checkPublicSchemaCreate(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	var open, ev []string
	checked := 0
	errs, err := forEachDB(ctx, env, func(db string) error {
		rows, err := env.YSQL.Query(ctx, db, `
			SELECT n.nspname FROM pg_namespace n
			WHERE n.nspname = 'public' AND has_schema_privilege('public', n.oid, 'CREATE')`)
		if err != nil {
			return err
		}
		checked++
		if len(rows) > 0 {
			open = append(open, db)
		}
		return nil
	})
	if err != nil {
		return unavailable("database list", err)
	}
	for _, e := range errs {
		ev = append(ev, "error: "+e)
	}
	ev = append(ev, fmt.Sprintf("%d database(s) checked", checked))
	switch {
	case len(open) > 0:
		return fail(fmt.Sprintf("PUBLIC can create objects in schema public of %d database(s): %s", len(open), strings.Join(capList(open, 20), ", ")), ev...)
	case len(errs) > 0:
		return warn("could not inspect every database", ev...)
	}
	return pass("PUBLIC cannot create objects in the public schema of any database.", ev...)
}

// X.8
func checkCoreDumps(_ context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, on, unread []string
	for _, s := range servers(env.Node) {
		lim, err := env.Node.Host.CoreLimit(s.Process.PID)
		if err != nil {
			unread = append(unread, fmt.Sprintf("yb-%s (%v)", s.Kind, err))
			continue
		}
		ev = append(ev, fmt.Sprintf("yb-%s core file size limit: %s", s.Kind, lim))
		if lim != "0" {
			on = append(on, fmt.Sprintf("yb-%s (%s)", s.Kind, lim))
		}
	}
	if pat, err := env.Node.Host.ReadFile("/proc/sys/kernel/core_pattern"); err == nil {
		ev = append(ev, "kernel.core_pattern: "+strings.TrimSpace(string(pat)))
	}
	switch {
	case len(on) > 0:
		return warn("Core dumps are enabled for "+strings.Join(on, ", ")+". A crash writes the process memory, which holds table data, passwords and encryption keys, to disk. Confirm that the place core files go to is restricted and cleaned up, or turn them off.", ev...)
	case len(unread) > 0:
		return warn("core file limit could not be read: "+strings.Join(unread, ", "), ev...)
	case len(ev) == 0:
		return warn("no server process found on this node")
	}
	return pass("Core dumps are off for the server processes.", ev...)
}

// publicConnectExempt are the databases the platform itself keeps and that
// clients connect to by default; they are not expected to hold user data.
var publicConnectExempt = []string{"postgres", "system_platform"}

// X.9
func checkPublicDBConnect(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	rows, err := env.YSQL.Query(ctx, "", `
		SELECT datname,
		       has_database_privilege('public', datname, 'CONNECT')::text AS pub_connect,
		       has_database_privilege('public', datname, 'TEMP')::text AS pub_temp
		FROM pg_database
		WHERE datallowconn AND NOT datistemplate
		ORDER BY datname`)
	if err != nil {
		return unavailable("database privileges", err)
	}
	var open, ev []string
	for _, r := range rows {
		ev = append(ev, fmt.Sprintf("%s: PUBLIC CONNECT=%s TEMP=%s", r["datname"], r["pub_connect"], r["pub_temp"]))
		if isTrue(r["pub_connect"]) && !contains(publicConnectExempt, r["datname"]) {
			open = append(open, r["datname"])
		}
	}
	if len(open) > 0 {
		return warn(fmt.Sprintf("Every role can connect to %d database(s): %s. A role made for one application can log in to the others and read whatever PUBLIC may read there. Confirm this is intended.", len(open), strings.Join(capList(open, 20), ", ")), ev...)
	}
	return pass("PUBLIC cannot connect to any database that holds user data.", ev...)
}

// X.10
func checkLoginRoleLimits(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	rows, err := env.YSQL.Query(ctx, "", `
		SELECT rolname, rolsuper::text AS super, rolconnlimit::text AS connlimit,
		       (rolpassword IS NOT NULL)::text AS has_password,
		       (rolvaliduntil IS NULL OR rolvaliduntil = 'infinity')::text AS no_expiry
		FROM pg_authid
		WHERE rolcanlogin
		ORDER BY rolname`)
	if err != nil {
		return unavailable("login roles (pg_authid)", err)
	}
	var noLimit, noExpiry, supers, ev []string
	for _, r := range rows {
		name := r["rolname"]
		ev = append(ev, fmt.Sprintf("%s: superuser=%s connection limit=%s password=%s no expiry=%s", name, r["super"], r["connlimit"], r["has_password"], r["no_expiry"]))
		switch {
		case isTrue(r["super"]):
			supers = append(supers, name)
		case strings.HasPrefix(name, "yb_") || strings.HasPrefix(name, "pg_"):
			// Roles the server creates for itself; not for the operator to limit.
		case r["connlimit"] == "-1":
			// A connection limit does not bind superusers.
			noLimit = append(noLimit, name)
		}
		if isTrue(r["has_password"]) && isTrue(r["no_expiry"]) {
			noExpiry = append(noExpiry, name)
		}
	}
	ev = append(ev, fmt.Sprintf("%d login role(s), %d of them superuser", len(rows), len(supers)))
	var gaps []string
	if len(noLimit) > 0 {
		gaps = append(gaps, fmt.Sprintf("%d login role(s) have no connection limit, so one of them can use up every connection: %s", len(noLimit), strings.Join(capList(noLimit, 20), ", ")))
	}
	if len(noExpiry) > 0 {
		gaps = append(gaps, fmt.Sprintf("%d password(s) never expire: %s", len(noExpiry), strings.Join(capList(noExpiry, 20), ", ")))
	}
	if len(gaps) > 0 {
		return warn(strings.Join(gaps, "; ")+". Accept this where passwords are rotated by another system or connections are capped by a pooler.", ev...)
	}
	return pass("Login roles have connection limits and their passwords expire.", ev...)
}

// X.11
func checkServerFileAccess(_ context.Context, env *Env, _ *bench.Check) Outcome {
	if env.Node.TServer == nil {
		return Outcome{State: bench.Skip, Reason: "not applicable: no yb-tserver on this node"}
	}
	v, src, _ := env.Node.TServer.Flag("ysql_disable_server_file_access")
	if v == "" {
		v, src = "false", "default" // the server default
	}
	ev := []string{fmt.Sprintf("yb-tserver --ysql_disable_server_file_access=%s (%s)", v, src)}
	if isTrue(v) {
		return pass("YSQL sessions cannot read or write files on the node.", ev...)
	}
	return warn("A superuser session can read and write files on this node as the database OS user (COPY to and from server files, pg_read_file, file_fdw), so a stolen superuser password also exposes the node's files. Turn it off unless server-side COPY is in use.", ev...)
}
