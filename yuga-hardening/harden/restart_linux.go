//go:build linux

package harden

import (
	"context"
	"fmt"
	"io/fs"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/yugabyte/yuga-bench/internal/collect"
)

func ownedBy(st fs.FileInfo, uid int) bool {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid) == uid
	}
	return false
}

// UnitPath is where the systemd unit is installed.
const UnitPath = "/etc/systemd/system/yugabyted.service"

// yugabytedArgs are the start arguments. yugabyted always runs in the
// foreground: in background mode it daemonizes with umask(0), and the
// servers inherit that (CIS 2.1). The supervisor (systemd, or a detached
// session) provides the umask instead.
func (e *Env) yugabytedArgs() []string {
	return []string{"start", "--base_dir", e.BaseDir, "--background", "false",
		"--secure", "--certs_dir", e.Settings.CertsDir,
		"--master_flags", "flagfile=" + e.FlagfilePath("master"),
		"--tserver_flags", "flagfile=" + e.FlagfilePath("tserver")}
}

// yugabytedEnv is what yugabyted needs to log in for its own status checks.
// On the first run the YCQL admin role does not exist yet, so it uses
// cassandra's default password (locked down right after by ycql-accounts).
func (e *Env) yugabytedEnv() []string {
	env := []string{"YSQL_PASSWORD=" + e.Creds[KeyYSQLPassword]}
	if e.Creds[KeyYCQLUser] != "" {
		env = append(env, "YCQL_USER="+e.Creds[KeyYCQLUser], "YCQL_PASSWORD="+e.Creds[KeyYCQLPassword])
	} else {
		env = append(env, "YCQL_USER=cassandra", "YCQL_PASSWORD=cassandra")
	}
	return env
}

// stepRestartYugabyted restarts yugabyted in secure mode as the dedicated OS
// user with umask 077, under systemd when available.
func stepRestartYugabyted(ctx context.Context, e *Env) error {
	uid, gid, home, err := e.osIDs()
	if err != nil {
		return err
	}
	envFile := filepath.Join(e.Opts.StateDir, "yugabyted.env")
	if err := os.WriteFile(envFile, []byte(strings.Join(e.yugabytedEnv(), "\n")+"\n"), 0o600); err != nil {
		return err
	}
	_ = os.Chown(envFile, uid, gid)

	if systemdRunning() {
		if err := e.writeUnit(envFile, home); err != nil {
			return err
		}
		_, _ = e.run(ctx, e.Yugabyted, "stop", "--base_dir", e.BaseDir)
		e.fixSharedMemory(uid, gid)
		for _, args := range [][]string{{"daemon-reload"}, {"enable", "yugabyted.service"}, {"restart", "yugabyted.service"}} {
			if _, err := e.run(ctx, "systemctl", args...); err != nil {
				return err
			}
		}
		e.logf("restart", "installed and started %s (User=%s, UMask=0077)", UnitPath, e.Opts.OSUser)
	} else {
		if _, err := e.run(ctx, e.Yugabyted, "stop", "--base_dir", e.BaseDir); err != nil {
			e.logf("restart", "yugabyted stop: %v (continuing)", err)
		}
		e.fixSharedMemory(uid, gid)
		if err := e.startDetached(uid, gid, home); err != nil {
			return err
		}
		e.logf("restart", "no systemd: started yugabyted in a detached session as %s with umask 077", e.Opts.OSUser)
	}
	return e.waitReady(ctx)
}

func (e *Env) writeUnit(envFile, home string) error {
	unit := fmt.Sprintf(`# Written by yuga-hardening (CIS YugabyteDB 1.2, 1.6, 2.1).
[Unit]
Description=YugabyteDB (yugabyted)
After=network-online.target time-sync.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
UMask=0077
WorkingDirectory=%s
Environment=HOME=%s
EnvironmentFile=%s
ExecStart=%s %s
ExecStop=%s stop --base_dir %s
Restart=on-failure
RestartSec=10
LimitNOFILE=1048576
TimeoutStartSec=600

[Install]
WantedBy=multi-user.target
`, e.Opts.OSUser, e.Opts.OSGroup, e.BaseDir, home, envFile,
		e.Yugabyted, strings.Join(e.yugabytedArgs(), " "), e.Yugabyted, e.BaseDir)
	// Units are world-readable by convention; the passwords are in the 0600 EnvironmentFile.
	return os.WriteFile(UnitPath, []byte(unit), 0o644) //nolint:gosec // G306, see above
}

// startDetached launches foreground yugabyted in its own session so it
// outlives this process, with output going to a log file.
func (e *Env) startDetached(uid, gid int, home string) error {
	logPath := filepath.Join(e.BaseDir, "logs", "yugabyted-supervisor.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	_ = os.Chown(logPath, uid, gid)
	cmd := exec.Command(e.Yugabyted, e.yugabytedArgs()...) //nolint:gosec // G204: the yugabyted of the running node
	cmd.Dir = e.BaseDir
	cmd.Env = append([]string{"HOME=" + home, "USER=" + e.Opts.OSUser, "LOGNAME=" + e.Opts.OSUser,
		"PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8"}, e.yugabytedEnv()...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, logf, logf
	cred, err := credential(uid, gid)
	if err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: cred}
	old := syscall.Umask(0o077) // inherited by yugabyted and the servers (2.1)
	err = cmd.Start()
	syscall.Umask(old)
	if err != nil {
		return err
	}
	return cmd.Process.Release()
}

// credential is who yugabyted runs as: the dedicated OS user, never root.
func credential(uid, gid int) (*syscall.Credential, error) {
	if uid <= 0 || uid > math.MaxUint32 || gid < 0 || gid > math.MaxUint32 {
		return nil, fmt.Errorf("refusing to start yugabyted as uid %d, gid %d", uid, gid)
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

// fixSharedMemory hands runtime files left by servers that ran as another
// user to the OS user: shared memory segments (/dev/shm/yb_shm-*, see
// src/yb/util/shmem/shared_mem_allocator.cc) and YSQL socket directories
// (<tmp_dir>/.yb.<host>:<port>, see src/yb/util/pg_util.cc). Otherwise the
// restarted tserver fails with "shm_open: Permission denied" or postgres
// cannot create its Unix socket. Called only after the servers stopped.
//
// Both locations are writable by other users, so only entries owned by root
// (left by servers that ran as root) are taken, symlinks are never followed,
// and directories go through chownTree.
func (e *Env) fixSharedMemory(uid, gid int) {
	tmp, _, _ := e.Node.TServer.Flag("tmp_dir")
	if tmp == "" {
		tmp = "/tmp"
	}
	segs, _ := filepath.Glob("/dev/shm/yb_shm-*")
	socks, _ := filepath.Glob(filepath.Join(tmp, ".yb.*"))
	n := 0
	for _, p := range append(segs, socks...) {
		st, err := os.Lstat(p)
		if err != nil || !ownedBy(st, 0) {
			continue
		}
		switch {
		case st.Mode().IsRegular():
			if os.Lchown(p, uid, gid) == nil {
				n++
			}
		case st.IsDir():
			c, err := chownTree(p, uid, gid, func(st fs.FileInfo) bool { return ownedBy(st, uid) })
			if err != nil {
				e.logf("restart", "%s: %v", p, err)
			}
			n += c
		}
	}
	if n > 0 {
		e.logf("restart", "handed %d stale shared memory / socket file(s) to %s", n, e.Opts.OSUser)
	}
}

// waitReady waits until the restarted servers run and accept YSQL and YCQL
// connections, so a failed start is reported here instead of later.
func (e *Env) waitReady(ctx context.Context) error {
	s := e.Node.TServer
	ysqlBind, _, _ := s.Flag("pgsql_proxy_bind_address")
	cqlBind, _, _ := s.Flag("cql_proxy_bind_address")
	targets := map[string]string{}
	for name, bind := range map[string]string{"YSQL": ysqlBind, "YCQL": cqlBind} {
		def := map[string]string{"YSQL": "5433", "YCQL": "9042"}[name]
		h, p := collect.SplitHostPortDefault(bind, def)
		if h == "" || h == "0.0.0.0" || h == "::" {
			h = e.Host
		}
		targets[name] = net.JoinHostPort(h, p)
	}
	deadline := time.Now().Add(5 * time.Minute)
	for {
		procs, _ := collect.FindProcesses(e.Node.Host)
		ready := 0
		for _, p := range procs {
			if p.Kind == "yb-tserver" || p.Kind == "yb-master" {
				ready++
			}
		}
		if ready >= len(e.Node.Roles()) {
			ok := true
			for _, addr := range targets {
				c, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					ok = false
					break
				}
				_ = c.Close()
			}
			if ok {
				e.logf("restart", "servers are up (YSQL %s, YCQL %s)", targets["YSQL"], targets["YCQL"])
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("servers did not come back within 5 minutes; see %s/logs/yugabyted.log and yugabyted-supervisor.log", e.BaseDir)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}
