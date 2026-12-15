// Package cli implements the yuga-bench command line.
package cli

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yugabyte/yuga-bench/cfg"
	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/checks"
	"github.com/yugabyte/yuga-bench/internal/collect"
	"github.com/yugabyte/yuga-bench/internal/report"
)

// Build information, set with -ldflags at release time.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// ExitError carries a process exit code.
type ExitError struct{ Code int }

func (e ExitError) Error() string { return fmt.Sprintf("exit code %d", e.Code) }

type options struct {
	benchmark  string
	configDir  string
	policyFile string
	level      int
	include    []string
	exclude    []string
	skipManual bool

	format  string
	output  string
	verbose bool
	noColor bool
	noRem   bool
	noTot   bool

	exitCode         int
	noExtras         bool
	failOnWarn       bool
	baseline         string
	failOnRegression bool

	hostRoot    string
	masterURL   string
	tserverURL  string
	webCA       string
	webInsecure bool
	timeout     time.Duration
	noProbes    bool

	skipYSQL      bool
	ysqlHost      string
	ysqlPort      string
	ysqlSocketDir string
	ysqlUser      string
	ysqlDB        string
	ysqlSSLMode   string
	ysqlRootCert  string
	ysqlPassFile  string

	skipYCQL     bool
	ycqlHost     string
	ycqlPort     string
	ycqlUser     string
	ycqlPassFile string
	ycqlCA       string
	ycqlInsecure bool
}

// NewRoot builds the root command.
func NewRoot() *cobra.Command {
	o := &options{}
	root := &cobra.Command{
		Use:   "yuga-bench",
		Short: "Check a YugabyteDB node against the CIS YugabyteDB Benchmark",
		Long: `yuga-bench runs the CIS YugabyteDB Benchmark checks on the DB node it runs on.
It inspects the local yb-tserver (and yb-master, if co-located), their gflags,
the YSQL and YCQL endpoints and OS settings, and writes a report.

Run it on one DB node (a node running yb-tserver). The universe is expected to
have a consistent configuration across nodes, so one node's report represents
the cluster.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runScan(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), o)
		},
	}
	addRunFlags(root, o)
	run := &cobra.Command{
		Use:   "run",
		Short: "Run the benchmark checks (default command)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runScan(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), o)
		},
	}
	addRunFlags(run, o)
	root.AddCommand(run, listCmd(), policyCmd(), versionCmd())
	return root
}

func addRunFlags(c *cobra.Command, o *options) {
	f := c.Flags()
	f.StringVar(&o.benchmark, "benchmark", "", "benchmark to run (default: chosen from the YugabyteDB version)")
	f.StringVar(&o.configDir, "config-dir", "", "directory with benchmark definitions overriding the built-in ones")
	f.StringVar(&o.policyFile, "policy", "", "YAML file overriding organisation policy values (see 'yuga-bench policy')")
	f.IntVar(&o.level, "level", 2, "CIS profile level: 1 runs Level 1 only, 2 runs Level 1 and 2")
	f.StringSliceVar(&o.include, "check", nil, "only run these checks or sections, e.g. --check 3.1,5.6")
	f.StringSliceVar(&o.exclude, "skip", nil, "skip these checks or sections")
	f.BoolVar(&o.skipManual, "skip-manual", false, "do not run manual (unscored) checks")

	f.StringVarP(&o.format, "format", "f", "text", "output format: "+strings.Join(report.Formats, ", "))
	f.StringVarP(&o.output, "output", "o", "", "write the report to this file instead of stdout")
	f.BoolVarP(&o.verbose, "verbose", "v", false, "show evidence for every check (text format)")
	f.BoolVar(&o.noColor, "no-color", false, "disable colored output")
	f.BoolVar(&o.noRem, "noremediations", false, "omit remediations from text output")
	f.BoolVar(&o.noTot, "nototals", false, "omit totals from text output")
	f.IntVar(&o.exitCode, "exit-code", 0, "exit with this code when any check FAILs")
	f.BoolVar(&o.failOnWarn, "fail-on-warn", false, "treat WARN as FAIL for --exit-code")
	f.StringVar(&o.baseline, "baseline", "", "JSON report of an earlier scan; the report shows what changed since")
	f.BoolVar(&o.failOnRegression, "fail-on-regression", false, "exit non-zero when a check is worse than in --baseline (--exit-code, or 1)")

	f.StringVar(&o.hostRoot, "host-root", "/", "host filesystem root (use /host when running in a container)")
	f.StringVar(&o.masterURL, "master-url", "", "master web UI base URL (default: derived from flags)")
	f.StringVar(&o.tserverURL, "tserver-url", "", "local tserver web UI base URL (default: derived from flags)")
	f.StringVar(&o.webCA, "web-ca", "", "CA bundle for HTTPS web UIs")
	f.BoolVar(&o.webInsecure, "web-insecure-skip-verify", false, "do not verify web UI TLS certificates")
	f.DurationVar(&o.timeout, "timeout", 10*time.Second, "timeout for each network operation")
	f.BoolVar(&o.noExtras, "no-extras", false, "do not run the checks beyond the CIS benchmark (group X)")
	f.BoolVar(&o.noProbes, "no-probes", false, "do not attempt logins with default credentials (5.2, 5.7)")

	f.BoolVar(&o.skipYSQL, "skip-ysql", false, "do not connect to YSQL")
	f.StringVar(&o.ysqlHost, "ysql-host", "", "YSQL host (default: from --pgsql_proxy_bind_address)")
	f.StringVar(&o.ysqlPort, "ysql-port", "", "YSQL port (default: from flags, 5433)")
	f.StringVar(&o.ysqlSocketDir, "ysql-socket-dir", "", "YSQL Unix socket directory (default: auto-detect /tmp/.yb.*)")
	f.StringVar(&o.ysqlUser, "ysql-user", "yugabyte", "YSQL user (a superuser gives the most complete results)")
	f.StringVar(&o.ysqlDB, "ysql-database", "yugabyte", "YSQL database for cluster-wide queries")
	f.StringVar(&o.ysqlSSLMode, "ysql-sslmode", "", "YSQL sslmode for TCP connections (default prefer)")
	f.StringVar(&o.ysqlRootCert, "ysql-sslrootcert", "", "CA file to verify YSQL TLS")
	f.StringVar(&o.ysqlPassFile, "ysql-password-file", "", "file containing the YSQL password (default: $YB_YSQL_PASSWORD or $PGPASSWORD)")

	f.BoolVar(&o.skipYCQL, "skip-ycql", false, "do not connect to YCQL")
	f.StringVar(&o.ycqlHost, "ycql-host", "", "YCQL host (default: from --cql_proxy_bind_address)")
	f.StringVar(&o.ycqlPort, "ycql-port", "", "YCQL port (default: from flags, 9042)")
	f.StringVar(&o.ycqlUser, "ycql-user", "", "YCQL user for role checks (5.3, 5.4)")
	f.StringVar(&o.ycqlPassFile, "ycql-password-file", "", "file containing the YCQL password (default: $YB_YCQL_PASSWORD)")
	f.StringVar(&o.ycqlCA, "ycql-ca", "", "CA file for YCQL TLS (default: ca.crt in the tserver certs dir)")
	f.BoolVar(&o.ycqlInsecure, "ycql-insecure-skip-verify", false, "do not verify YCQL TLS certificates")
}

func loadConfig(dir string) (fs.FS, *bench.Config, error) {
	src := bench.Source(cfg.FS, dir)
	c, err := bench.LoadConfig(src)
	return src, c, err
}

func runScan(ctx context.Context, stdout, stderr io.Writer, o *options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	if o.level != 1 && o.level != 2 {
		return fmt.Errorf("--level must be 1 or 2")
	}
	if o.failOnRegression && o.baseline == "" {
		return errors.New("--fail-on-regression needs --baseline")
	}
	// Read the baseline before scanning: a bad file should fail at once.
	var base *bench.Report
	if o.baseline != "" {
		var err error
		if base, err = bench.LoadBaseline(o.baseline); err != nil {
			return fmt.Errorf("--baseline: %w", err)
		}
	}
	src, conf, err := loadConfig(o.configDir)
	if err != nil {
		return err
	}
	host := collect.Host{Root: o.hostRoot}
	node, err := collect.Discover(ctx, collect.DiscoverOptions{
		Host: host,
		Web: collect.WebOptions{MasterURL: o.masterURL, TServerURL: o.tserverURL, CAFile: o.webCA,
			InsecureSkipVerify: o.webInsecure, Timeout: o.timeout},
		Runner: collect.ExecRunner{Timeout: 3 * o.timeout},
	})
	if err != nil {
		return err
	}
	if node.TServer == nil {
		if node.Master != nil {
			return errors.New("this node runs only yb-master; run yuga-bench on a DB node (one running yb-tserver)")
		}
		return errors.New("no yb-tserver process found on this node; run yuga-bench on a YugabyteDB DB node (or pass --host-root)")
	}

	var warnings []string
	id := o.benchmark
	if id == "" {
		var w string
		id, w = conf.BenchmarkFor(node.Version)
		if w != "" {
			warnings = append(warnings, w)
		}
	}
	b, err := bench.Load(src, conf, id)
	if err != nil {
		return err
	}
	if err := checks.Validate(b.Controls); err != nil {
		return err
	}
	if o.noExtras {
		b.Extras = nil
	}
	if b.Extras != nil {
		if err := checks.Validate(b.Extras); err != nil {
			return err
		}
	}
	policy := &bench.PolicyInfo{Source: bench.DefaultPolicySource, Definitions: o.configDir}
	if o.policyFile != "" {
		data, err := os.ReadFile(o.policyFile)
		if err != nil {
			return err
		}
		p, err := bench.ParsePolicy(data)
		if err != nil {
			return fmt.Errorf("%s: %w", o.policyFile, err)
		}
		policy.Source = o.policyFile
		policy.SHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
		policy.Overrides = b.Policy.Overrides(p)
		if err := b.Policy.Merge(p); err != nil {
			return fmt.Errorf("%s: %w", o.policyFile, err)
		}
	}
	if w := node.DuplicateWarning(); w != "" {
		warnings = append(warnings, w)
	}
	for _, s := range []*collect.Server{node.Master, node.TServer} {
		if s == nil {
			continue
		}
		if s.VarzErr != nil {
			warnings = append(warnings, fmt.Sprintf("yb-%s web UI unreachable (%v); flags are read from the command line/flagfile instead", s.Kind, s.VarzErr))
		}
		if s.CmdFlagErr != nil {
			warnings = append(warnings, fmt.Sprintf("yb-%s: %v", s.Kind, s.CmdFlagErr))
		}
	}

	env := &checks.Env{Node: node, Policy: b.Policy, Releases: b.Releases, Now: time.Now(),
		Probes: !o.noProbes, MasterURL: o.masterURL}
	var conns []string
	if node.TServer != nil && !o.skipYSQL {
		env.YSQL, env.YSQLErr = connectYSQL(ctx, node, o)
		if env.YSQL != nil {
			conns = append(conns, env.YSQL.Describe())
		} else {
			warnings = append(warnings, "YSQL checks limited: "+env.YSQLErr.Error())
		}
	} else if o.skipYSQL {
		env.YSQLErr = errors.New("disabled with --skip-ysql")
	} else {
		env.YSQLErr = errors.New("no yb-tserver on this node")
	}
	switch {
	case o.skipYCQL:
		env.YCQLErr = errors.New("disabled with --skip-ycql")
	case node.TServer == nil:
		env.YCQLErr = errors.New("no yb-tserver on this node")
	default:
		env.YCQL, env.YCQLHasCreds, env.YCQLErr = ycqlClient(node, o)
		if env.YCQL != nil {
			conns = append(conns, env.YCQL.Describe())
		}
	}

	filter := checks.Filter{Level: o.level, Include: o.include, Exclude: o.exclude, SkipManual: o.skipManual}
	results := checks.Run(ctx, env, b.Controls, filter)
	extras := checks.RunExtras(ctx, env, b.Extras, filter)
	if c, ok := env.YSQL.(interface{ Close() }); ok {
		c.Close()
	}

	rep := &bench.Report{
		Metadata: bench.Metadata{
			Tool: "yuga-bench", ToolVersion: Version, SchemaVersion: bench.SchemaVersion,
			Benchmark: b.ID, BenchmarkVersion: b.Controls.Version, BenchmarkTitle: b.Controls.Title,
			Hostname: node.Hostname, Roles: node.Roles(), YBVersion: node.Version, Level: o.level,
			StartedAt: start, Duration: time.Since(start).Round(time.Millisecond).String(),
			Connections: conns, Warnings: warnings, Policy: policy,
		},
		Results: results,
		Extras:  extras,
	}
	rep.Tally()
	if base != nil {
		rep.Compare(base, o.baseline)
	}

	w := stdout
	color := !o.noColor && o.output == "" && isTerminal(stdout)
	if o.output != "" {
		if err := os.MkdirAll(filepath.Dir(o.output), 0o750); err != nil {
			return err
		}
		f, err := os.OpenFile(o.output, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	if err := report.Write(w, o.format, rep, report.TextOptions{Color: color, NoRemediations: o.noRem,
		NoTotals: o.noTot, Verbose: o.verbose}); err != nil {
		return err
	}
	if o.output != "" {
		fmt.Fprintf(stderr, "Report written to %s (PASS %d, FAIL %d, WARN %d, INFO %d, SKIP %d)\n",
			o.output, rep.Totals.Pass, rep.Totals.Fail, rep.Totals.Warn, rep.Totals.Info, rep.Totals.Skip)
		if c := rep.Comparison; c != nil {
			fmt.Fprintf(stderr, "Since the baseline: %d regressed, %d improved\n", c.Regressed, c.Improved)
		}
	}
	if o.failOnRegression && rep.Comparison.Regressed > 0 {
		code := o.exitCode
		if code == 0 {
			code = 1
		}
		return ExitError{Code: code}
	}
	if o.exitCode != 0 && (rep.Totals.Fail > 0 || (o.failOnWarn && rep.Totals.Warn > 0)) {
		return ExitError{Code: o.exitCode}
	}
	return nil
}

func readSecret(file string, envs ...string) (string, error) {
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	for _, e := range envs {
		if v := os.Getenv(e); v != "" {
			return v, nil
		}
	}
	return "", nil
}

func connectYSQL(ctx context.Context, node *collect.Node, o *options) (collect.YSQL, error) {
	s := node.TServer
	if v, _, ok := s.Flag("enable_ysql"); ok && !strings.EqualFold(v, "true") {
		return nil, errors.New("YSQL is disabled on this tserver (--enable_ysql=false)")
	}
	pass, err := readSecret(o.ysqlPassFile, "YB_YSQL_PASSWORD", "PGPASSWORD")
	if err != nil {
		return nil, err
	}
	var host, port string
	if bind, _, _ := s.Flag("pgsql_proxy_bind_address"); bind != "" {
		host, port = collect.SplitHostPortDefault(bind, "5433")
	} else {
		// Unset: the tserver binds YSQL to the rpc host on the default port.
		rpc, _, _ := s.Flag("rpc_bind_addresses")
		host, _ = collect.SplitHostPortDefault(rpc, "")
		port = "5433"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	opts := collect.YSQLOptions{Host: host, Port: port, User: o.ysqlUser, Password: pass,
		Database: o.ysqlDB, SSLMode: o.ysqlSSLMode, SSLRootCert: o.ysqlRootCert, Timeout: o.timeout}
	if o.ysqlPort != "" {
		opts.Port = o.ysqlPort
	}
	if o.ysqlHost != "" {
		opts.Host = o.ysqlHost
	} else if o.ysqlSocketDir != "" {
		opts.SocketDir = o.ysqlSocketDir
	} else {
		flags := map[string]string{}
		for _, k := range []string{"pgsql_proxy_bind_address", "rpc_bind_addresses", "tmp_dir"} {
			if v, _, ok := s.Flag(k); ok {
				flags[k] = v
			}
		}
		opts.SocketDir, _ = collect.YSQLSocketDir(node.Host, flags)
	}
	return collect.ConnectYSQL(ctx, opts)
}

func ycqlClient(node *collect.Node, o *options) (collect.YCQL, bool, error) {
	s := node.TServer
	pass, err := readSecret(o.ycqlPassFile, "YB_YCQL_PASSWORD")
	if err != nil {
		return nil, false, err
	}
	bind, _, _ := s.Flag("cql_proxy_bind_address")
	if bind == "" {
		rpc, _, _ := s.Flag("rpc_bind_addresses")
		h, _ := collect.SplitHostPortDefault(rpc, "")
		bind = h + ":9042"
	}
	host, port := collect.SplitHostPortDefault(bind, "9042")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	if o.ycqlHost != "" {
		host = o.ycqlHost
	}
	if o.ycqlPort != "" {
		port = o.ycqlPort
	}
	tlsOn := false
	if v, _, _ := s.Flag("use_client_to_server_encryption"); strings.EqualFold(v, "true") {
		tlsOn = true
	}
	ca := o.ycqlCA
	if ca == "" && tlsOn {
		for _, k := range []string{"certs_for_client_dir", "certs_dir"} {
			if d, _, ok := s.Flag(k); ok && d != "" {
				p := node.Host.Path(filepath.Join(d, "ca.crt"))
				if _, err := os.Stat(p); err == nil {
					ca = p
					break
				}
			}
		}
	}
	c := collect.NewYCQL(collect.YCQLOptions{Host: host, Port: port, User: o.ycqlUser, Password: pass,
		TLS: tlsOn, CAFile: ca, InsecureSkipVerify: o.ycqlInsecure, Timeout: o.timeout})
	return c, o.ycqlUser != "", nil
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func listCmd() *cobra.Command {
	var configDir, benchmark string
	c := &cobra.Command{
		Use:   "list",
		Short: "List the checks in a benchmark",
		RunE: func(cmd *cobra.Command, _ []string) error {
			src, conf, err := loadConfig(configDir)
			if err != nil {
				return err
			}
			if benchmark == "" {
				benchmark = conf.DefaultBenchmark
			}
			b, err := bench.Load(src, conf, benchmark)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "%s v%s (%s)\n\n", b.Controls.Title, b.Controls.Version, b.ID)
			for _, g := range b.Controls.Groups {
				fmt.Fprintf(w, "%s %s\n", g.ID, g.Text)
				for _, ch := range g.Checks {
					src := ch.Audit.Builtin
					if ch.Audit.Setting != "" {
						src = "ysql:" + ch.Audit.Setting
					} else if ch.Audit.GFlag != nil {
						src = fmt.Sprintf("gflag:%s:%s", ch.Audit.GFlag.Server, ch.Audit.GFlag.Name)
					}
					fmt.Fprintf(w, "  %-7s L%d %-9s %-40s %s\n", ch.ID, ch.Level, ch.Type, src, ch.Text)
				}
			}
			return nil
		},
	}
	c.Flags().StringVar(&configDir, "config-dir", "", "directory with benchmark definitions")
	c.Flags().StringVar(&benchmark, "benchmark", "", "benchmark id (default: newest)")
	return c
}

func policyCmd() *cobra.Command {
	var configDir, benchmark string
	c := &cobra.Command{
		Use:   "policy",
		Short: "Print the default organisation policy (copy it to create a --policy file)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			src, conf, err := loadConfig(configDir)
			if err != nil {
				return err
			}
			if benchmark == "" {
				benchmark = conf.DefaultBenchmark
			}
			e, ok := conf.Benchmarks[benchmark]
			if !ok {
				return fmt.Errorf("unknown benchmark %q", benchmark)
			}
			data, err := fs.ReadFile(src, e.Policy)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(data)
			return err
		},
	}
	c.Flags().StringVar(&configDir, "config-dir", "", "directory with benchmark definitions")
	c.Flags().StringVar(&benchmark, "benchmark", "", "benchmark id (default: newest)")
	return c
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the yuga-bench version",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "yuga-bench %s (commit %s, built %s)\n", Version, Commit, Date)
		},
	}
}
