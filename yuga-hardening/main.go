// Command yuga-hardening configures a YugabyteDB DB node so that it meets
// the CIS YugabyteDB Benchmark as checked by yuga-bench.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/yugabyte/yuga-bench/internal/collect"
	"github.com/yugabyte/yuga-bench/yuga-hardening/harden"
)

// Version is set at build time.
var Version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := root().ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "yuga-hardening:", err)
		os.Exit(1)
	}
}

type flags struct {
	opts      harden.Options
	skip      []string
	out       string
	yes       bool
	masterURL string
	tsURL     string
}

func root() *cobra.Command {
	f := &flags{opts: harden.DefaultOptions()}
	r := &cobra.Command{
		Use:   "yuga-hardening",
		Short: "Configure a YugabyteDB DB node to meet the CIS YugabyteDB Benchmark",
		Long: `yuga-hardening configures the YugabyteDB DB node it runs on so that yuga-bench
passes the CIS YugabyteDB Benchmark v2.0.0.

  yuga-hardening plan                show what will change, per CIS control
  yuga-hardening plan --out DIR      also write the hardening flagfiles to DIR
  sudo yuga-hardening apply --yes    apply it (restarts the node)

It changes passwords, enables TLS and authentication and restarts the
database. Apply it to one node at a time; every node of a universe needs the
same configuration.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := r.PersistentFlags()
	pf.StringVar(&f.opts.OSUser, "os-user", f.opts.OSUser, "dedicated OS user to run YugabyteDB (1.4, 1.6)")
	pf.StringVar(&f.opts.OSGroup, "os-group", f.opts.OSGroup, "dedicated OS group (1.4)")
	pf.StringVar(&f.opts.StateDir, "state-dir", "", "where flagfiles, generated certs and credentials go (default <yugabyted base_dir>/hardening)")
	pf.StringVar(&f.opts.CAKeyDir, "ca-key-dir", "", "where the private key of the generated CA is kept, outside the certificate directory and closed to the database user (default "+harden.DefaultCAKeyDir+")")
	pf.StringVar(&f.opts.CertsDir, "certs-dir", "", "use existing certificates (ca.crt, node.<host>.crt/.key) instead of generating a private CA")
	pf.StringVar(&f.opts.YCQLAdminRole, "ycql-admin-role", f.opts.YCQLAdminRole, "YCQL superuser that replaces cassandra (5.3)")
	pf.IntVar(&f.opts.SnapshotIntervalMin, "snapshot-interval", f.opts.SnapshotIntervalMin, "snapshot schedule interval in minutes (8.1)")
	pf.IntVar(&f.opts.SnapshotRetentionMin, "snapshot-retention", f.opts.SnapshotRetentionMin, "snapshot retention in minutes (8.1)")
	pf.StringSliceVar(&f.skip, "skip", nil, "steps to skip: "+strings.Join(harden.StepNames(), ", "))
	pf.StringVar(&f.masterURL, "master-url", "", "master web UI URL (default: derived from flags)")
	pf.StringVar(&f.tsURL, "tserver-url", "", "tserver web UI URL (default: derived from flags)")

	plan := &cobra.Command{
		Use:   "plan",
		Short: "Show the hardening steps without changing anything",
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := prepare(cmd.Context(), f)
			if err != nil {
				return err
			}
			harden.Plan(e)
			if f.out != "" {
				return writeArtifacts(e, f.out)
			}
			return nil
		},
	}
	plan.Flags().StringVar(&f.out, "out", "", "write the hardening flagfiles here")

	apply := &cobra.Command{
		Use:   "apply",
		Short: "Apply the hardening (requires --yes and root)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := prepare(cmd.Context(), f)
			if err != nil {
				return err
			}
			harden.Plan(e)
			if !f.yes {
				return errors.New("this changes passwords, enables TLS and restarts the database; re-run with --yes")
			}
			if os.Geteuid() != 0 {
				return errors.New("apply must run as root (it manages OS users, file ownership and restarts)")
			}
			fmt.Fprintln(cmd.OutOrStdout())
			ctx, cancel := context.WithTimeout(cmd.Context(), f.opts.Timeout)
			defer cancel()
			warnings, err := harden.Apply(ctx, e)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout())
			if len(warnings) > 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "Completed with warnings (these controls may still fail):")
				for _, w := range warnings {
					fmt.Fprintln(cmd.OutOrStdout(), "  - "+w)
				}
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "Hardening complete.")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Credentials: %s (move them to your secrets manager)\n", e.CredsPath())
			fmt.Fprintf(cmd.OutOrStdout(), "Verify:      yuga-bench --policy %s --ycql-user %s --ycql-password-file <file>\n",
				e.BenchPolicyPath(), e.Opts.YCQLAdminRole)
			return nil
		},
	}
	apply.Flags().BoolVar(&f.yes, "yes", false, "confirm that the database may be reconfigured and restarted")
	apply.Flags().DurationVar(&f.opts.Timeout, "timeout", f.opts.Timeout, "overall timeout")

	version := &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Run:   func(cmd *cobra.Command, _ []string) { fmt.Fprintln(cmd.OutOrStdout(), "yuga-hardening", Version) },
	}
	r.AddCommand(plan, apply, version)
	return r
}

func prepare(ctx context.Context, f *flags) (*harden.Env, error) {
	valid := map[string]bool{}
	for _, n := range harden.StepNames() {
		valid[n] = true
	}
	for _, s := range f.skip {
		if !valid[s] {
			return nil, fmt.Errorf("unknown step %q (valid: %s)", s, strings.Join(harden.StepNames(), ", "))
		}
		f.opts.Skip[s] = true
	}
	node, err := collect.Discover(ctx, collect.DiscoverOptions{
		Host:   collect.Host{Root: "/"},
		Web:    collect.WebOptions{MasterURL: f.masterURL, TServerURL: f.tsURL, Timeout: 5 * time.Second},
		Runner: collect.ExecRunner{Timeout: 5 * time.Minute},
	})
	if err != nil {
		return nil, err
	}
	e, err := harden.Prepare(ctx, node, f.opts, os.Stdout)
	if err != nil {
		return nil, err
	}
	// Credentials the operator already set (re-runs, or a cluster secured by hand).
	for env, key := range map[string]string{"YB_YSQL_PASSWORD": harden.KeyYSQLPassword,
		"YB_YCQL_USER": harden.KeyYCQLUser, "YB_YCQL_PASSWORD": harden.KeyYCQLPassword} {
		if v := os.Getenv(env); v != "" && e.Creds[key] == "" {
			e.Creds[key] = v
		}
	}
	return e, nil
}

// writeArtifacts writes the flagfiles for review. They hold no secrets, so
// they stay readable by the operator who runs plan with sudo.
func writeArtifacts(e *harden.Env, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // G301, see above
		return err
	}
	for server, fl := range map[string]map[string]string{"master": e.Settings.MasterFlags(), "tserver": e.Settings.TServerFlags()} {
		p := filepath.Join(dir, server+".hardening.flags")
		if err := os.WriteFile(p, []byte(harden.Flagfile(server, fl)), 0o644); err != nil { //nolint:gosec // G306, see above
			return err
		}
		fmt.Printf("wrote %s\n", p)
	}
	return nil
}
