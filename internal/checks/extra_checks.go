package checks

import (
	"context"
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
		addr := net.JoinHostPort(iface, port)
		ev = append(ev, fmt.Sprintf("yb-%s web UI on %s: password file %s, TLS certificate %s", s.Kind, addr, setOrNot(pw), setOrNot(cert)))
		switch {
		case isLoopback(iface):
		case pw == "":
			open = append(open, fmt.Sprintf("yb-%s on %s", s.Kind, addr))
		case cert == "":
			plain = append(plain, fmt.Sprintf("yb-%s on %s", s.Kind, addr))
		}
	}
	switch {
	case len(open) > 0:
		return warn("Web UI without a login, reachable from the network: "+strings.Join(open, ", ")+". It shows flags, tables and logs to anyone who can reach the port. Confirm a firewall restricts these ports.", ev...)
	case len(plain) > 0:
		return warn("Web UI asks for a password but serves plain HTTP, so the password crosses the network unencrypted: "+strings.Join(plain, ", ")+".", ev...)
	}
	return pass("The web UIs are bound to loopback, or need a password over TLS.", ev...)
}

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
