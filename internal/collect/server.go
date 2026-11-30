package collect

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Server is a yb-master or yb-tserver running on this node.
type Server struct {
	Kind    string // "master" or "tserver"
	Process Process
	// CmdFlags are flags from the command line and --flagfile.
	CmdFlags   map[string]string
	FlagFiles  []string
	CmdFlagErr error
	// Effective flags from the server's /api/v1/varz (nil if unreachable).
	Effective map[string]string
	WebURL    string
	VarzErr   error
}

// Flag returns a flag value and where it came from. Effective values from the
// running server are preferred; otherwise the command line/flagfile value is
// used, and finally the compiled-in default when known.
func (s *Server) Flag(name string) (val string, source string, ok bool) {
	if s.Effective != nil {
		if v, ok := s.Effective[name]; ok {
			return v, "varz", true
		}
	}
	if v, ok := s.CmdFlags[name]; ok {
		return v, "cmdline", true
	}
	if v, ok := knownDefaults[s.Kind][name]; ok {
		return v, "default", true
	}
	if v, ok := knownDefaults["common"][name]; ok {
		return v, "default", true
	}
	return "", "", false
}

// knownDefaults are compiled-in defaults for the flags yuga-bench audits, used
// only when the running server's /varz cannot be read.
var knownDefaults = map[string]map[string]string{
	"common": {
		"use_node_to_node_encryption":     "false",
		"use_client_to_server_encryption": "false",
		"allow_insecure_connections":      "true",
	},
	"tserver": {
		"use_cassandra_authentication": "false",
		"ysql_enable_auth":             "false",
		"ycql_enable_audit_log":        "false",
		"start_cql_proxy":              "true",
		"enable_ysql":                  "true",
	},
	"master": {},
}

// WebOptions controls how yuga-bench talks to the servers' web UI.
type WebOptions struct {
	MasterURL          string
	TServerURL         string
	CAFile             string
	InsecureSkipVerify bool
	Timeout            time.Duration
}

func (o WebOptions) client() (*http.Client, error) {
	tlsCfg := &tls.Config{InsecureSkipVerify: o.InsecureSkipVerify} //nolint:gosec // opt-in flag
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read web CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", o.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	timeout := o.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: nil},
	}, nil
}

// webCandidates lists base URLs to try for a server's webserver.
func webCandidates(kind string, flags map[string]string) []string {
	port := flags["webserver_port"]
	if port == "" {
		if kind == "master" {
			port = "7000"
		} else {
			port = "9000"
		}
	}
	scheme := "http"
	if flags["webserver_certificate_file"] != "" {
		scheme = "https"
	}
	var hosts []string
	if iface := flags["webserver_interface"]; iface != "" {
		hosts = append(hosts, firstHost(iface))
	}
	if rpc := flags["rpc_bind_addresses"]; rpc != "" {
		hosts = append(hosts, firstHost(rpc))
	}
	hosts = append(hosts, "127.0.0.1")
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		if h == "" || h == "0.0.0.0" || h == "::" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(h, port)))
	}
	return out
}

// firstHost returns the host part of the first entry in a comma separated
// host[:port] list.
func firstHost(list string) string {
	first := strings.TrimSpace(strings.Split(list, ",")[0])
	if h, _, err := net.SplitHostPort(first); err == nil {
		return h
	}
	return strings.Trim(first, "[]")
}

// SplitHostPortDefault splits host:port, applying a default port.
func SplitHostPortDefault(addr, defPort string) (string, string) {
	addr = strings.TrimSpace(strings.Split(addr, ",")[0])
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return h, p
	}
	return strings.Trim(addr, "[]"), defPort
}

// fetchVarz reads effective flags from /api/v1/varz, falling back to
// /varz?raw for older releases.
func fetchVarz(ctx context.Context, c *http.Client, base string) (map[string]string, error) {
	body, err := httpGet(ctx, c, base+"/api/v1/varz")
	if err == nil {
		var doc struct {
			Flags []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"flags"`
		}
		if jerr := json.Unmarshal(body, &doc); jerr == nil && len(doc.Flags) > 0 {
			out := make(map[string]string, len(doc.Flags))
			for _, f := range doc.Flags {
				out[f.Name] = f.Value
			}
			return out, nil
		}
	}
	body, err2 := httpGet(ctx, c, base+"/varz?raw")
	if err2 != nil {
		if err != nil {
			return nil, err
		}
		return nil, err2
	}
	return parseRawVarz(body), nil
}

func parseRawVarz(body []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(body)))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "--") {
			continue
		}
		line = strings.TrimPrefix(line, "--")
		if eq := strings.IndexByte(line, '='); eq > 0 {
			out[line[:eq]] = line[eq+1:]
		}
	}
	return out
}

func httpGet(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return body, nil
}

// GetJSON fetches a JSON document from a server's web UI.
func GetJSON(ctx context.Context, c *http.Client, url string, out any) error {
	body, err := httpGet(ctx, c, url)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}
