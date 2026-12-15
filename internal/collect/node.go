package collect

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Runner executes host commands (timedatectl, yb-admin, ...).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real commands with a timeout.
type ExecRunner struct{ Timeout time.Duration }

// Run executes a command and returns combined output.
func (r ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	t := r.Timeout
	if t == 0 {
		t = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	return cmd.CombinedOutput()
}

// Node is everything known about the local node.
type Node struct {
	Hostname  string
	Host      Host
	Processes []Process
	Master    *Server
	TServer   *Server
	// Duplicates are the further yb-master / yb-tserver processes that
	// were visible and not audited. See DuplicateWarning.
	Duplicates []Process
	Web        *http.Client
	Runner     Runner
	// HostCommands is true when host commands (timedatectl, chronyc,
	// yb-admin) run in the same namespace as the database, i.e. yuga-bench
	// is not reading a relocated --host-root.
	HostCommands bool
	// Version is the YugabyteDB version reported by a local server.
	Version       string
	VersionSource string
}

// DuplicateWarning describes the server processes that were visible but not
// audited, or returns "". With more than one node's processes in view the
// master and the tserver that were picked need not belong together, so the
// result can mix two nodes.
func (n *Node) DuplicateWarning() string {
	if len(n.Duplicates) == 0 {
		return ""
	}
	var extra, used []string
	for _, p := range n.Duplicates {
		extra = append(extra, fmt.Sprintf("%s pid %d", p.Kind, p.PID))
	}
	for _, s := range []*Server{n.Master, n.TServer} {
		if s != nil {
			used = append(used, fmt.Sprintf("yb-%s pid %d", s.Kind, s.Process.PID))
		}
	}
	return fmt.Sprintf("more than one YugabyteDB node is visible in the process list: using %s, ignoring %s. "+
		"The master and tserver in use may belong to different nodes; run where only one node's processes are visible "+
		"(for a container, without sharing the host's process namespace)",
		strings.Join(used, " and "), strings.Join(extra, ", "))
}

// Roles lists the server roles found on this node.
func (n *Node) Roles() []string {
	var r []string
	if n.Master != nil {
		r = append(r, "master")
	}
	if n.TServer != nil {
		r = append(r, "tserver")
	}
	return r
}

// Server returns the master or tserver by kind.
func (n *Node) Server(kind string) *Server {
	if kind == "master" {
		return n.Master
	}
	return n.TServer
}

// DiscoverOptions configures discovery.
type DiscoverOptions struct {
	Host   Host
	Web    WebOptions
	Runner Runner
}

// Discover finds the local YugabyteDB servers and reads their flags.
func Discover(ctx context.Context, o DiscoverOptions) (*Node, error) {
	hn, _ := os.Hostname()
	n := &Node{Hostname: hn, Host: o.Host, Runner: o.Runner,
		HostCommands: o.Host.Root == "" || o.Host.Root == "/"}
	if n.Runner == nil {
		n.Runner = ExecRunner{}
	}
	client, err := o.Web.client()
	if err != nil {
		return nil, err
	}
	n.Web = client
	procs, err := FindProcesses(o.Host)
	if err != nil {
		return nil, err
	}
	n.Processes = procs
	for _, p := range procs {
		var kind, override string
		switch p.Kind {
		case "yb-master":
			kind, override = "master", o.Web.MasterURL
		case "yb-tserver":
			kind, override = "tserver", o.Web.TServerURL
		default:
			continue
		}
		if n.Server(kind) != nil {
			// More than one instance of the same server on one node is
			// unusual (test clusters, or other containers sharing the
			// process list); audit the first one and say so.
			n.Duplicates = append(n.Duplicates, p)
			continue
		}
		s := &Server{Kind: kind, Process: p}
		s.CmdFlags, s.FlagFiles, s.CmdFlagErr = ParseFlags(o.Host, p.Args)
		candidates := webCandidates(kind, s.CmdFlags)
		if override != "" {
			candidates = []string{strings.TrimRight(override, "/")}
		}
		for _, base := range candidates {
			f, err := fetchVarz(ctx, client, base)
			if err == nil {
				s.Effective, s.WebURL, s.VarzErr = f, base, nil
				break
			}
			s.VarzErr = fmt.Errorf("%s: %w", base, err)
		}
		if kind == "master" {
			n.Master = s
		} else {
			n.TServer = s
		}
	}
	n.detectVersion(ctx)
	return n, nil
}

func (n *Node) detectVersion(ctx context.Context) {
	for _, s := range []*Server{n.TServer, n.Master} {
		if s == nil || s.WebURL == "" {
			continue
		}
		var v struct {
			VersionNumber string `json:"version_number"`
			BuildNumber   string `json:"build_number"`
		}
		if err := GetJSON(ctx, n.Web, s.WebURL+"/api/v1/version-info", &v); err == nil && v.VersionNumber != "" {
			n.Version = v.VersionNumber
			if v.BuildNumber != "" {
				n.Version += "-b" + v.BuildNumber
			}
			n.VersionSource = s.WebURL + "/api/v1/version-info"
			return
		}
	}
	// Fall back to version_metadata.json next to the installation.
	for _, s := range []*Server{n.TServer, n.Master} {
		if s == nil || s.Process.BinDir() == "" {
			continue
		}
		path := strings.TrimSuffix(s.Process.BinDir(), "/bin") + "/version_metadata.json"
		var meta struct {
			VersionNumber string `json:"version_number"`
			BuildNumber   string `json:"build_number"`
		}
		if data, err := os.ReadFile(path); err == nil {
			if jsonUnmarshal(data, &meta) == nil && meta.VersionNumber != "" {
				n.Version = meta.VersionNumber + "-b" + meta.BuildNumber
				n.VersionSource = path
				return
			}
		}
	}
}

// MasterAddresses returns the master RPC addresses known on this node.
func (n *Node) MasterAddresses() string {
	for _, pair := range []struct {
		s    *Server
		flag string
	}{{n.TServer, "tserver_master_addrs"}, {n.Master, "master_addresses"}} {
		if pair.s == nil {
			continue
		}
		if v, _, ok := pair.s.Flag(pair.flag); ok && v != "" {
			return v
		}
	}
	return ""
}

// MasterWebURLs derives candidate master web UI URLs from master addresses.
func (n *Node) MasterWebURLs(override string) []string {
	if override != "" {
		return []string{strings.TrimRight(override, "/")}
	}
	var out []string
	if n.Master != nil && n.Master.WebURL != "" {
		out = append(out, n.Master.WebURL)
	}
	scheme, port := "http", "7000"
	if n.Master != nil {
		if v := n.Master.CmdFlags["webserver_port"]; v != "" {
			port = v
		}
		if n.Master.CmdFlags["webserver_certificate_file"] != "" {
			scheme = "https"
		}
	}
	for _, a := range strings.Split(n.MasterAddresses(), ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		h, _ := SplitHostPortDefault(a, "7100")
		u := fmt.Sprintf("%s://%s", scheme, joinHostPort(h, port))
		dup := false
		for _, e := range out {
			if e == u {
				dup = true
			}
		}
		if !dup {
			out = append(out, u)
		}
	}
	return out
}
