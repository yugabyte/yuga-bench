package harden

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/yugabyte/yuga-bench/internal/collect"
)

// Target is how the node's servers are managed.
type Target string

const (
	// TargetYugabyted: servers started by yugabyted (flags go through
	// yugabyted's --master_flags/--tserver_flags flagfile, restart through
	// yugabyted --secure).
	TargetYugabyted Target = "yugabyted"
	// TargetFlagfile: servers started with --flagfile (manual or systemd
	// deployments). The hardening flagfile is included from the server's
	// own flagfile; the restart is left to the operator or systemd.
	TargetFlagfile Target = "flagfile"
)

// Options configures a run.
type Options struct {
	OSUser               string
	OSGroup              string
	StateDir             string
	CertsDir             string // bring-your-own certificates
	CAKeyDir             string // where the generated CA's private key is kept
	CertValidity         time.Duration
	YCQLAdminRole        string
	SnapshotIntervalMin  int
	SnapshotRetentionMin int
	Skip                 map[string]bool
	Timeout              time.Duration
}

// DefaultOptions returns the defaults used by the CLI.
func DefaultOptions() Options {
	return Options{OSUser: "yugabyte", OSGroup: "yugabyte", CertValidity: 365 * 24 * time.Hour,
		YCQLAdminRole: "ycql_admin", SnapshotIntervalMin: 1440, SnapshotRetentionMin: 10080,
		Skip: map[string]bool{}, Timeout: 10 * time.Minute}
}

// Env is the discovered node plus run state.
type Env struct {
	Node      *collect.Node
	Opts      Options
	Target    Target
	BaseDir   string // yugabyted base dir
	Yugabyted string // yugabyted binary
	Host      string // tserver RPC host (certificate name)
	Settings  Settings
	Creds     Credentials
	Out       io.Writer
	Runner    collect.Runner
}

func (e *Env) logf(step, format string, a ...any) {
	fmt.Fprintf(e.Out, "[%s] %s\n", step, fmt.Sprintf(format, a...))
}

// CredsPath is the credentials file.
func (e *Env) CredsPath() string { return filepath.Join(e.Opts.StateDir, "credentials.env") }

// FlagfilePath is the hardening flagfile of a server ("master"/"tserver").
func (e *Env) FlagfilePath(server string) string {
	return filepath.Join(e.Opts.StateDir, server+".hardening.flags")
}

// BenchPolicyPath is the yuga-bench policy file describing what was applied.
func (e *Env) BenchPolicyPath() string {
	return filepath.Join(e.Opts.StateDir, "yuga-bench-policy.yaml")
}

// Prepare discovers the node and fills in defaults.
func Prepare(ctx context.Context, node *collect.Node, opts Options, out io.Writer) (*Env, error) {
	if node.TServer == nil {
		return nil, errors.New("no yb-tserver on this node; run yuga-hardening on a DB node")
	}
	// Changing the wrong node is worse than changing none.
	if w := node.DuplicateWarning(); w != "" {
		return nil, errors.New(w + "; yuga-hardening changes one node and will not guess which")
	}
	e := &Env{Node: node, Opts: opts, Out: out, Runner: node.Runner, Settings: DefaultSettings()}
	rpc, _, _ := node.TServer.Flag("rpc_bind_addresses")
	e.Host, _ = collect.SplitHostPortDefault(rpc, "")
	if e.Host == "" {
		return nil, errors.New("cannot determine the tserver RPC host (--rpc_bind_addresses)")
	}

	// yugabyted keeps its config in <base_dir>/conf/yugabyted.conf and sets
	// --fs_data_dirs=<base_dir>/data.
	if dirs, _, _ := node.TServer.Flag("fs_data_dirs"); dirs != "" {
		base := filepath.Dir(strings.TrimRight(strings.Split(dirs, ",")[0], "/"))
		if _, err := os.Stat(filepath.Join(base, "conf", "yugabyted.conf")); err == nil {
			e.Target, e.BaseDir = TargetYugabyted, base
			e.Settings.Yugabyted = true
			e.Yugabyted = filepath.Join(node.TServer.Process.BinDir(), "yugabyted")
		}
	}
	if e.Target == "" {
		if len(node.TServer.FlagFiles) == 0 {
			return nil, errors.New("yb-tserver was not started by yugabyted and has no --flagfile; " +
				"use 'yuga-hardening plan --out DIR' and add the generated flags to your deployment tooling")
		}
		e.Target = TargetFlagfile
	}
	if e.Opts.StateDir == "" {
		if e.Target == TargetYugabyted {
			e.Opts.StateDir = filepath.Join(e.BaseDir, "hardening")
		} else {
			e.Opts.StateDir = "/opt/yugabyte/hardening"
		}
	}
	if e.Opts.CAKeyDir == "" {
		e.Opts.CAKeyDir = DefaultCAKeyDir
	}
	e.Settings.CertsDir = e.Opts.CertsDir
	if e.Settings.CertsDir == "" {
		e.Settings.CertsDir = filepath.Join(e.Opts.StateDir, "certs")
	}
	creds, err := LoadCredentials(e.CredsPath())
	if err != nil {
		return nil, err
	}
	e.Creds = creds
	return e, nil
}

// Step is one hardening action.
type Step struct {
	Name     string
	Controls []string
	Summary  string
	Apply    func(ctx context.Context, e *Env) error
}

// Steps returns the ordered hardening steps for the environment.
func Steps(e *Env) []Step {
	steps := []Step{
		{Name: "os-user", Controls: []string{"1.4", "1.6"},
			Summary: fmt.Sprintf("ensure OS group %q and user %q exist and the user is in the group", e.Opts.OSGroup, e.Opts.OSUser),
			Apply:   stepOSUser},
		{Name: "time-sync", Controls: []string{"1.7"},
			Summary: "ensure a time synchronization daemon (chrony) is installed and running",
			Apply:   stepTimeSync},
		{Name: "tls", Controls: []string{"7.2", "7.3"},
			Summary: fmt.Sprintf("ensure TLS certificates for %s in %s (generated by a private CA unless --certs-dir is given)", e.Host, e.Settings.CertsDir),
			Apply:   stepTLS},
		{Name: "ysql-accounts", Controls: []string{"5.7", "3.2", "7.4"},
			Summary: "set a random password for the yugabyte role (stored as a SCRAM hash), create the pgaudit and pgcrypto extensions",
			Apply:   stepYSQLAccounts},
		{Name: "flags", Controls: []string{"3.1.x", "3.2", "3.3", "5.1", "5.6", "5.8", "5.9", "6.2", "7.1", "7.2", "7.3"},
			Summary: fmt.Sprintf("write hardening flagfiles %s and %s", e.FlagfilePath("master"), e.FlagfilePath("tserver")),
			Apply:   stepFlags},
	}
	if e.Target == TargetYugabyted {
		steps = append(steps,
			Step{Name: "ownership", Controls: []string{"1.6"},
				Summary: fmt.Sprintf("give %s ownership of %s, %s and the install's openssl-config; close the data directories to other OS users", e.Opts.OSUser, e.BaseDir, e.Opts.StateDir),
				Apply:   stepOwnership},
			Step{Name: "restart", Controls: []string{"1.2", "1.6", "2.1", "all flags"},
				Summary: fmt.Sprintf("restart 'yugabyted start --secure' in the foreground as %s with umask 077 (systemd unit when available)", e.Opts.OSUser),
				Apply:   stepRestartYugabyted},
		)
	} else {
		steps = append(steps, Step{Name: "restart", Controls: []string{"2.1", "all flags"},
			Summary: "restart is left to the operator (systemd: add UMask=0077 and User=; rolling restart)",
			Apply:   stepRestartManual})
	}
	steps = append(steps,
		Step{Name: "ycql-accounts", Controls: []string{"5.2", "5.3"},
			Summary: fmt.Sprintf("after the secure restart: create YCQL superuser %q; give cassandra a random password, no superuser, no login", e.Opts.YCQLAdminRole),
			Apply:   stepYCQLAccounts},
		Step{Name: "snapshots", Controls: []string{"8.1"},
			Summary: fmt.Sprintf("create snapshot schedules (every %d min, keep %d min) for YSQL databases", e.Opts.SnapshotIntervalMin, e.Opts.SnapshotRetentionMin),
			Apply:   stepSnapshots},
		Step{Name: "bench-policy", Controls: []string{"5.3", "5.5"},
			Summary: "write a yuga-bench policy file listing the approved YCQL superuser and bind address",
			Apply:   stepBenchPolicy},
	)
	return steps
}

// Plan prints the steps without changing anything.
func Plan(e *Env) {
	fmt.Fprintf(e.Out, "Node: %s  target: %s  tserver host: %s\n", e.Node.Hostname, e.Target, e.Host)
	if e.BaseDir != "" {
		fmt.Fprintf(e.Out, "yugabyted base dir: %s\n", e.BaseDir)
	}
	fmt.Fprintf(e.Out, "State dir: %s\n\n", e.Opts.StateDir)
	for i, s := range Steps(e) {
		skip := ""
		if e.Opts.Skip[s.Name] {
			skip = "  (skipped)"
		}
		fmt.Fprintf(e.Out, "%2d. %-14s CIS %-28s %s%s\n", i+1, s.Name, strings.Join(s.Controls, ","), s.Summary, skip)
	}
}

// Apply runs every step that is not skipped. A SoftError is reported and
// the run continues; any other error stops it. It returns the soft failures.
func Apply(ctx context.Context, e *Env) ([]string, error) {
	if err := os.MkdirAll(e.Opts.StateDir, 0o700); err != nil {
		return nil, err
	}
	var warnings []string
	for _, s := range Steps(e) {
		if e.Opts.Skip[s.Name] {
			e.logf(s.Name, "skipped")
			continue
		}
		e.logf(s.Name, "%s", s.Summary)
		err := s.Apply(ctx, e)
		var se SoftError
		switch {
		case err == nil:
		case errors.As(err, &se):
			msg := fmt.Sprintf("%s (CIS %s): %v", s.Name, strings.Join(s.Controls, ","), se.Err)
			e.logf(s.Name, "WARNING: %v", se.Err)
			warnings = append(warnings, msg)
		default:
			return warnings, fmt.Errorf("step %s: %w", s.Name, err)
		}
	}
	return warnings, nil
}

// StepNames lists step names for --skip validation.
func StepNames() []string {
	names := []string{"os-user", "time-sync", "tls", "ysql-accounts", "ycql-accounts", "flags",
		"ownership", "restart", "snapshots", "bench-policy"}
	sort.Strings(names)
	return names
}

// localNames returns names and IPs to put in the node certificate.
func localNames(host string) []string {
	names := []string{host, "localhost", "127.0.0.1"}
	if hn, err := os.Hostname(); err == nil {
		names = append(names, hn)
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
				names = append(names, ipn.IP.String())
			}
		}
	}
	return names
}
