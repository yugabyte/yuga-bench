package harden

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/yugabyte/yuga-bench/internal/collect"
)

func (e *Env) run(ctx context.Context, name string, args ...string) (string, error) {
	out, err := e.Runner.Run(ctx, name, args...)
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func lookPath(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// ---- 1.4 / 1.6 --------------------------------------------------------------

func stepOSUser(ctx context.Context, e *Env) error {
	h := e.Node.Host
	groups, err := h.Groups()
	if err != nil {
		return err
	}
	hasGroup := false
	for _, g := range groups {
		if g.Name == e.Opts.OSGroup {
			hasGroup = true
		}
	}
	if !hasGroup {
		if _, err := e.run(ctx, "groupadd", "--system", e.Opts.OSGroup); err != nil {
			return err
		}
		e.logf("os-user", "created group %s", e.Opts.OSGroup)
	}
	users, err := h.Users()
	if err != nil {
		return err
	}
	var u *collect.User
	for i := range users {
		if users[i].Name == e.Opts.OSUser {
			u = &users[i]
		}
	}
	if u == nil {
		home := "/home/" + e.Opts.OSUser
		args := []string{"-g", e.Opts.OSGroup, "-d", home, "-s", "/bin/bash"}
		if _, err := os.Stat(home); err == nil {
			args = append(args, "-M")
		} else {
			args = append(args, "-m")
		}
		if _, err := e.run(ctx, "useradd", append(args, e.Opts.OSUser)...); err != nil {
			return err
		}
		e.logf("os-user", "created user %s (home %s)", e.Opts.OSUser, home)
		return nil
	}
	if u.UID == 0 {
		return fmt.Errorf("OS user %q has uid 0", e.Opts.OSUser)
	}
	groups, _ = h.Groups()
	for _, g := range collect.GroupsOf(*u, groups) {
		if g == e.Opts.OSGroup {
			e.logf("os-user", "user %s already in group %s", u.Name, e.Opts.OSGroup)
			return nil
		}
	}
	if _, err := e.run(ctx, "usermod", "-a", "-G", e.Opts.OSGroup, e.Opts.OSUser); err != nil {
		return err
	}
	e.logf("os-user", "added %s to group %s", e.Opts.OSUser, e.Opts.OSGroup)
	return nil
}

// ---- 1.7 ----------------------------------------------------------------------

func systemdRunning() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

func stepTimeSync(ctx context.Context, e *Env) error {
	if running := e.Node.Host.TimeSyncProcesses(); len(running) > 0 {
		e.logf("time-sync", "already running: %s", strings.Join(running, ", "))
		return nil
	}
	if lookPath("chronyd", "/usr/sbin/chronyd") == "" {
		pm := lookPath("dnf", "yum", "microdnf", "apt-get", "zypper")
		if pm == "" {
			return softf("no chronyd and no package manager to install it; install chrony manually")
		}
		if strings.HasSuffix(pm, "apt-get") {
			_, _ = e.run(ctx, pm, "update")
		}
		if _, err := e.run(ctx, pm, "install", "-y", "chrony"); err != nil {
			return soft(err)
		}
		e.logf("time-sync", "installed chrony with %s", filepath.Base(pm))
	}
	if systemdRunning() {
		for _, unit := range []string{"chronyd", "chrony"} {
			if _, err := e.run(ctx, "systemctl", "enable", "--now", unit); err == nil {
				e.logf("time-sync", "enabled and started %s.service", unit)
				return nil
			}
		}
		return softf("could not enable chronyd/chrony with systemctl")
	}
	if _, err := e.run(ctx, lookPath("chronyd", "/usr/sbin/chronyd")); err != nil {
		return soft(err)
	}
	time.Sleep(2 * time.Second)
	if len(e.Node.Host.TimeSyncProcesses()) == 0 {
		return softf("chronyd exited right after start (in containers it needs CAP_SYS_TIME)")
	}
	e.logf("time-sync", "started chronyd")
	return nil
}

// ---- 7.2 / 7.3 ------------------------------------------------------------------

func stepTLS(_ context.Context, e *Env) error {
	dir := e.Settings.CertsDir
	switch {
	case e.Opts.CertsDir != "":
		// The operator's own certificates: report, do not move their files.
		if _, err := os.Stat(filepath.Join(dir, "ca.key")); err == nil {
			e.logf("tls", "WARNING: %s holds a CA private key (ca.key). A node does not need it; move it to where your certificates are issued (yuga-bench X.5)", dir)
		}
	default:
		moved, err := MoveCAKey(dir, e.Opts.CAKeyDir)
		if err != nil {
			return fmt.Errorf("moving the CA private key out of %s: %w", dir, err)
		}
		if moved {
			e.logf("tls", "moved the CA private key out of %s to %s, which the database user cannot read", dir, e.Opts.CAKeyDir)
		}
	}
	if HaveCerts(dir, e.Host) {
		e.logf("tls", "using existing certificates in %s", dir)
		return nil
	}
	if e.Opts.CertsDir != "" {
		ca, crt, key := CertFiles(dir, e.Host)
		return fmt.Errorf("--certs-dir %s must contain %s, %s and %s", dir, filepath.Base(ca), filepath.Base(crt), filepath.Base(key))
	}
	if err := GenerateCerts(dir, e.Opts.CAKeyDir, e.Host, localNames(e.Host), e.Opts.CertValidity); err != nil {
		return err
	}
	e.logf("tls", "generated a private CA and a certificate for %s in %s (replace with your organisation's CA for production)", e.Host, dir)
	e.logf("tls", "the CA private key is in %s, outside the certificate directory. It is still on this node: once every node has its certificate, move it to a safe place off the node (yuga-bench X.5)", e.Opts.CAKeyDir)
	return nil
}

// ---- flags --------------------------------------------------------------------

func stepFlags(_ context.Context, e *Env) error {
	for server, flags := range map[string]map[string]string{
		"master": e.Settings.MasterFlags(), "tserver": e.Settings.TServerFlags(),
	} {
		path := e.FlagfilePath(server)
		if err := os.WriteFile(path, []byte(Flagfile(server, flags)), 0o600); err != nil {
			return err
		}
		e.logf("flags", "wrote %s", path)
		if e.Target != TargetFlagfile {
			continue
		}
		s := e.Node.Server(server)
		if s == nil || len(s.FlagFiles) == 0 {
			continue
		}
		if err := includeFlagfile(s.FlagFiles[0], path); err != nil {
			return err
		}
		e.logf("flags", "included it from %s", s.FlagFiles[0])
	}
	return nil
}

// includeFlagfile appends --flagfile=<include> to a server flagfile once.
func includeFlagfile(serverFlagfile, include string) error {
	data, err := os.ReadFile(serverFlagfile)
	if err != nil {
		return err
	}
	line := "--flagfile=" + include
	for _, l := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(l) == line {
			return nil
		}
	}
	if len(data) > 0 && !strings.HasSuffix(string(data), "\n") {
		data = append(data, '\n')
	}
	data = append(data, []byte("# CIS hardening (yuga-hardening); keep last so it takes precedence\n"+line+"\n")...)
	st, err := os.Stat(serverFlagfile)
	if err != nil {
		return err
	}
	// The flagfile is the one the running server was started with (root-only /proc).
	return os.WriteFile(serverFlagfile, data, st.Mode().Perm()) //nolint:gosec // G703, see above
}

// ---- ownership (yugabyted) ---------------------------------------------------------

func (e *Env) osIDs() (uid, gid int, home string, err error) {
	users, err := e.Node.Host.Users()
	if err != nil {
		return 0, 0, "", err
	}
	groups, err := e.Node.Host.Groups()
	if err != nil {
		return 0, 0, "", err
	}
	uid, gid = -1, -1
	for _, u := range users {
		if u.Name == e.Opts.OSUser {
			uid, home = u.UID, u.Home
		}
	}
	for _, g := range groups {
		if g.Name == e.Opts.OSGroup {
			gid = g.GID
		}
	}
	if uid < 0 || gid < 0 {
		return 0, 0, "", fmt.Errorf("OS user %s or group %s not found (run the os-user step)", e.Opts.OSUser, e.Opts.OSGroup)
	}
	return uid, gid, home, nil
}

func stepOwnership(_ context.Context, e *Env) error {
	uid, gid, _, err := e.osIDs()
	if err != nil {
		return err
	}
	dirs := []string{e.BaseDir, e.Opts.StateDir}
	if e.Opts.CertsDir != "" {
		dirs = append(dirs, e.Opts.CertsDir)
	}
	// yugabyted runs bin/post_install.sh on every start, which writes the
	// OpenSSL FIPS module config into <install>/openssl-config. Some images
	// ship the install tree owned by root; only this directory needs to be
	// writable by the OS user (the binaries stay root-owned).
	if bin := e.Node.TServer.Process.BinDir(); bin != "" {
		ossl := filepath.Join(filepath.Dir(bin), "openssl-config")
		if st, err := os.Stat(ossl); err == nil && st.IsDir() {
			dirs = append(dirs, ossl)
		}
	}
	for _, d := range dirs {
		if err := checkTraversable(d, uid); err != nil {
			return err
		}
		n, err := chownTree(d, uid, gid, nil)
		if err != nil {
			return err
		}
		e.logf("ownership", "%s: %d entries now owned by %s:%s", d, n, e.Opts.OSUser, e.Opts.OSGroup)
	}
	// The umask (2.1) only applies to files created from now on. Files the
	// servers wrote before it was tightened stay world-readable, so close
	// the data and WAL directories themselves to other OS users.
	for _, d := range dataDirs(e.Node) {
		closed, err := closeToOthers(d)
		if err != nil {
			return err
		}
		if closed {
			e.logf("ownership", "%s: removed access for other OS users", d)
		}
	}
	return nil
}

// dataDirs lists the fs_data_dirs and fs_wal_dirs of the local servers.
func dataDirs(n *collect.Node) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range []*collect.Server{n.Master, n.TServer} {
		if s == nil {
			continue
		}
		for _, flag := range []string{"fs_data_dirs", "fs_wal_dirs"} {
			v, _, _ := s.Flag(flag)
			for _, d := range strings.Split(v, ",") {
				if d = strings.TrimSpace(d); d != "" && !seen[d] {
					seen[d] = true
					out = append(out, d)
				}
			}
		}
	}
	return out
}

// closeToOthers removes the "other" permission bits from dir. It reports
// whether the mode changed. A directory that does not exist is left alone.
func closeToOthers(dir string) (bool, error) {
	st, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	mode := st.Mode().Perm()
	if !st.IsDir() || mode&0o007 == 0 {
		return false, nil
	}
	return true, os.Chmod(dir, mode&^0o007)
}

// checkTraversable fails early when a parent directory would stop the OS
// user from reaching dir (e.g. a yugabyted base dir under /root).
func checkTraversable(dir string, uid int) error {
	for p := filepath.Dir(dir); p != "/" && p != "."; p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			return err
		}
		if st.Mode().Perm()&0o001 == 0 && !ownedBy(st, uid) {
			return fmt.Errorf("%s is not accessible to uid %d (mode %o); move the yugabyted --base_dir outside it", p, uid, st.Mode().Perm())
		}
	}
	return nil
}

// ---- restart (flagfile deployments) -------------------------------------------------

func stepRestartManual(_ context.Context, e *Env) error {
	e.logf("restart", "restart yb-master and yb-tserver to load the new flags, one node at a time.")
	e.logf("restart", "systemd units must run them as %s with UMask=0077 (2.1, 1.6).", e.Opts.OSUser)
	return nil
}

// ---- 8.1 ------------------------------------------------------------------------------

var snapshotRow = regexp.MustCompile(`^([0-9a-f]{8}-[0-9a-f-]{27})\s+(\S+)`)

func (e *Env) ybAdmin(ctx context.Context, args ...string) (string, error) {
	bin := filepath.Join(e.Node.TServer.Process.BinDir(), "yb-admin")
	base := []string{"--master_addresses", e.Node.MasterAddresses()}
	// The servers ask for a client certificate (X.4): present the node's own.
	withCerts := append(append([]string{}, base...), "--certs_dir_name", e.Settings.CertsDir, "--client_node_name", e.Host)
	tries := [][]string{base, withCerts}
	if e.tlsActive() {
		tries = [][]string{withCerts, base}
	}
	var lastErr error
	for _, b := range tries {
		out, err := e.run(ctx, bin, append(b, args...)...)
		if err == nil {
			return out, nil
		}
		lastErr = err
	}
	return "", lastErr
}

// tlsActive reports whether the servers run with node-to-node TLS after
// this run (restarted with the hardening flags).
func (e *Env) tlsActive() bool {
	if e.Target == TargetYugabyted && !e.Opts.Skip["restart"] && !e.Opts.Skip["tls"] {
		return true
	}
	v, _, _ := e.Node.TServer.Flag("use_node_to_node_encryption")
	return strings.EqualFold(v, "true")
}

// secured reports whether authentication and client TLS are active, either
// already (re-run) or because this run restarted the servers with them.
func (e *Env) secured() bool {
	if e.Target == TargetYugabyted && !e.Opts.Skip["restart"] {
		return true
	}
	a, _, _ := e.Node.TServer.Flag("use_cassandra_authentication")
	t, _, _ := e.Node.TServer.Flag("use_client_to_server_encryption")
	return strings.EqualFold(a, "true") && strings.EqualFold(t, "true")
}

func stepSnapshots(ctx context.Context, e *Env) error {
	if e.Node.MasterAddresses() == "" {
		return softf("no master addresses known")
	}
	out, err := e.ybAdmin(ctx, "list_snapshot_schedules")
	if err != nil {
		return soft(err)
	}
	var doc struct {
		Schedules []struct {
			Options struct {
				Filter string `json:"filter"`
				Delete string `json:"delete_time"`
			} `json:"options"`
		} `json:"schedules"`
	}
	if i := strings.IndexByte(out, '{'); i >= 0 {
		_ = json.Unmarshal([]byte(out[i:]), &doc)
	}
	have := map[string]bool{}
	for _, s := range doc.Schedules {
		if s.Options.Delete == "" {
			have[s.Options.Filter] = true
		}
	}
	y, err := e.ysql(ctx)
	if err != nil {
		return soft(err)
	}
	dbs, err := y.Databases(ctx)
	if err != nil {
		return soft(err)
	}
	created := 0
	for _, db := range dbs {
		if db == "postgres" || db == "system_platform" || strings.HasPrefix(db, "template") {
			continue
		}
		filter := "ysql." + db
		if have[filter] {
			e.logf("snapshots", "schedule for %s already exists", filter)
			continue
		}
		if _, err := e.ybAdmin(ctx, "create_snapshot_schedule", fmt.Sprint(e.Opts.SnapshotIntervalMin),
			fmt.Sprint(e.Opts.SnapshotRetentionMin), filter); err != nil {
			return soft(err)
		}
		created++
		e.logf("snapshots", "created schedule for %s", filter)
	}
	// Wait for a completed snapshot so the configuration is proven to work.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, err := e.ybAdmin(ctx, "list_snapshots")
		if err == nil {
			for _, l := range strings.Split(out, "\n") {
				if m := snapshotRow.FindStringSubmatch(strings.TrimSpace(l)); m != nil && m[2] == "COMPLETE" {
					e.logf("snapshots", "snapshot %s is COMPLETE", m[1])
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return softf("no COMPLETE snapshot after 3 minutes (created %d schedule(s))", created)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

// ---- yuga-bench policy ------------------------------------------------------------------

func stepBenchPolicy(_ context.Context, e *Env) error {
	bind, _, _ := e.Node.TServer.Flag("cql_proxy_bind_address")
	host, _ := collect.SplitHostPortDefault(bind, "9042")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = e.Host
	}
	content := fmt.Sprintf(`# yuga-bench policy describing what yuga-hardening configured on this node.
#   yuga-bench --policy %s
ycql_superusers: [%s]
ycql_allowed_bind_addresses: [%q]
`, e.BenchPolicyPath(), e.Opts.YCQLAdminRole, host)
	if err := os.WriteFile(e.BenchPolicyPath(), []byte(content), 0o600); err != nil {
		return err
	}
	e.logf("bench-policy", "wrote %s", e.BenchPolicyPath())
	return nil
}

// ---- soft errors ------------------------------------------------------------------------

// SoftError marks a step failure that does not stop the run (the matching
// control stays FAIL/WARN in yuga-bench and the operator is told why).
type SoftError struct{ Err error }

func (s SoftError) Error() string { return s.Err.Error() }
func (s SoftError) Unwrap() error { return s.Err }

func soft(err error) error           { return SoftError{err} }
func softf(f string, a ...any) error { return SoftError{fmt.Errorf(f, a...)} }
