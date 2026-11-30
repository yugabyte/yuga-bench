package collect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yugabyte/gocql"
)

// YCQL is the subset of YCQL access the checks need.
type YCQL interface {
	// Query runs a CQL statement with the configured credentials.
	Query(ctx context.Context, cql string) ([]Row, error)
	// ProbeLogin attempts a login and reports whether it was accepted.
	// Authentication failures return (false, nil).
	ProbeLogin(ctx context.Context, user, password string) (bool, error)
	Describe() string
}

// YCQLOptions configures the YCQL connection.
type YCQLOptions struct {
	Host               string
	Port               string
	User               string
	Password           string
	TLS                bool
	CAFile             string
	InsecureSkipVerify bool
	Timeout            time.Duration
}

type cqlClient struct {
	opts YCQLOptions
	sess *gocql.Session
}

// NewYCQL returns a YCQL client. The session is opened lazily so that a node
// without credentials can still run the probes.
func NewYCQL(opts YCQLOptions) YCQL {
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	return &cqlClient{opts: opts}
}

func (c *cqlClient) Describe() string {
	return fmt.Sprintf("ycql user=%s host=%s port=%s tls=%t", c.opts.User, c.opts.Host, c.opts.Port, c.opts.TLS)
}

func (c *cqlClient) cluster(user, password string) (*gocql.ClusterConfig, error) {
	port, err := strconv.Atoi(c.opts.Port)
	if err != nil {
		return nil, fmt.Errorf("bad YCQL port %q", c.opts.Port)
	}
	cl := gocql.NewCluster(c.opts.Host)
	cl.Port = port
	cl.Timeout = c.opts.Timeout
	cl.ConnectTimeout = c.opts.Timeout
	cl.ProtoVersion = 4
	cl.NumConns = 1
	cl.DisableInitialHostLookup = true
	cl.Consistency = gocql.One
	if user != "" {
		cl.Authenticator = gocql.PasswordAuthenticator{Username: user, Password: password}
	}
	if c.opts.TLS {
		tc := &tls.Config{InsecureSkipVerify: c.opts.InsecureSkipVerify} //nolint:gosec // opt-in flag
		if c.opts.CAFile != "" {
			pem, err := os.ReadFile(c.opts.CAFile)
			if err != nil {
				return nil, err
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			tc.RootCAs = pool
		}
		cl.SslOpts = &gocql.SslOptions{Config: tc, EnableHostVerification: !c.opts.InsecureSkipVerify}
	}
	return cl, nil
}

func (c *cqlClient) Query(ctx context.Context, cql string) ([]Row, error) {
	if c.sess == nil {
		cl, err := c.cluster(c.opts.User, c.opts.Password)
		if err != nil {
			return nil, err
		}
		s, err := cl.CreateSession()
		if err != nil {
			return nil, err
		}
		c.sess = s
	}
	iter := c.sess.Query(cql).WithContext(ctx).Iter()
	var out []Row
	for {
		m := map[string]any{}
		if !iter.MapScan(m) {
			break
		}
		r := Row{}
		for k, v := range m {
			r[k] = cqlString(v)
		}
		out = append(out, r)
	}
	return out, iter.Close()
}

func cqlString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case []string:
		s := append([]string(nil), x...)
		sort.Strings(s)
		return strings.Join(s, ",")
	case map[string]string:
		var parts []string
		for k, v := range x {
			parts = append(parts, k+"="+v)
		}
		sort.Strings(parts)
		return strings.Join(parts, ",")
	default:
		return fmt.Sprint(x)
	}
}

func (c *cqlClient) ProbeLogin(ctx context.Context, user, password string) (bool, error) {
	cl, err := c.cluster(user, password)
	if err != nil {
		return false, err
	}
	s, err := cl.CreateSession()
	if err == nil {
		s.Close()
		return true, nil
	}
	msg := strings.ToLower(err.Error())
	// Wrong password, or a role with LOGIN = false: the server refused the
	// credentials, which is the answer the probe is after.
	for _, marker := range []string{"authentication", "unauthorized", "password", "bad credentials",
		"not permitted to log in", "not allowed to log in", "is not permitted", "login"} {
		if strings.Contains(msg, marker) {
			return false, nil
		}
	}
	return false, err
}
