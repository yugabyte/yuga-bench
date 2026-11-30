//go:build linux

package harden

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func ownedBy(st fs.FileInfo, uid int) bool {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid) == uid
	}
	return false
}

// stepRestartYugabyted stops yugabyted and starts it again in secure mode
// as the dedicated OS user with umask 077, passing the hardening flagfiles.
func stepRestartYugabyted(ctx context.Context, e *Env) error {
	uid, gid, home, err := e.osIDs()
	if err != nil {
		return err
	}
	if _, err := e.run(ctx, e.Yugabyted, "stop", "--base_dir", e.BaseDir); err != nil {
		e.logf("restart", "yugabyted stop: %v (continuing)", err)
	}
	args := []string{"start", "--base_dir", e.BaseDir, "--background", "true",
		"--secure", "--certs_dir", e.Settings.CertsDir,
		"--master_flags", "flagfile=" + e.FlagfilePath("master"),
		"--tserver_flags", "flagfile=" + e.FlagfilePath("tserver")}
	cmd := exec.CommandContext(ctx, e.Yugabyted, args...)
	cmd.Dir = e.BaseDir
	cmd.Env = []string{
		"HOME=" + home, "USER=" + e.Opts.OSUser, "LOGNAME=" + e.Opts.OSUser,
		"PATH=" + os.Getenv("PATH"), "LANG=C.UTF-8",
		"YSQL_PASSWORD=" + e.Creds[KeyYSQLPassword],
	}
	// yugabyted logs in to YCQL to check the node. On the first run the
	// admin role does not exist yet, so it uses cassandra's default password
	// (locked down right after by the ycql-accounts step).
	if e.Creds[KeyYCQLUser] != "" {
		cmd.Env = append(cmd.Env, "YCQL_USER="+e.Creds[KeyYCQLUser], "YCQL_PASSWORD="+e.Creds[KeyYCQLPassword])
	} else {
		cmd.Env = append(cmd.Env, "YCQL_USER=cassandra", "YCQL_PASSWORD=cassandra")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	// The servers inherit the umask (CIS 2.1).
	old := syscall.Umask(0o077)
	out, err := cmd.CombinedOutput()
	syscall.Umask(old)
	if err != nil {
		return fmt.Errorf("yugabyted %s: %w\n%s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	e.logf("restart", "yugabyted restarted in secure mode as %s (umask 077)", e.Opts.OSUser)
	return nil
}
