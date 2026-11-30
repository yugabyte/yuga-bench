package collect

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Row is one result row with every column rendered as text. NULL becomes "".
type Row map[string]string

// YSQL is the subset of YSQL access the checks need. It is an interface so
// checks can be tested without a database.
type YSQL interface {
	// Query runs sql in database db ("" means the default database).
	Query(ctx context.Context, db, sql string, args ...any) ([]Row, error)
	// Databases lists databases that accept connections.
	Databases(ctx context.Context) ([]string, error)
	// ProbeLogin attempts a password login over TCP and reports whether it
	// was accepted. Authentication failures return (false, nil).
	ProbeLogin(ctx context.Context, user, password string) (bool, error)
	// Describe says how yuga-bench is connected, for reports.
	Describe() string
}

// YSQLOptions configures the YSQL connection.
type YSQLOptions struct {
	Host        string // TCP host; empty means derive from the tserver flags
	Port        string
	SocketDir   string // Unix socket directory; empty means auto-detect
	User        string
	Password    string
	Database    string
	SSLMode     string
	SSLRootCert string
	Timeout     time.Duration
}

type pgYSQL struct {
	opts   YSQLOptions
	socket bool
	mu     sync.Mutex
	conns  map[string]*pgx.Conn
}

// ConnectYSQL opens a connection to the local YSQL endpoint. It prefers the
// Unix socket (which works with the default "local all yugabyte trust" HBA
// rule when running as the yugabyte OS user) and falls back to TCP.
func ConnectYSQL(ctx context.Context, opts YSQLOptions) (YSQL, error) {
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Database == "" {
		opts.Database = "yugabyte"
	}
	if opts.User == "" {
		opts.User = "yugabyte"
	}
	y := &pgYSQL{opts: opts, conns: map[string]*pgx.Conn{}}
	var errs []string
	if opts.SocketDir != "" {
		y.socket = true
		if _, err := y.conn(ctx, opts.Database); err == nil {
			return y, nil
		} else {
			errs = append(errs, fmt.Sprintf("socket %s: %s", opts.SocketDir, CompactError(err)))
		}
		y.socket = false
	}
	if opts.Host != "" {
		if _, err := y.conn(ctx, opts.Database); err == nil {
			return y, nil
		} else {
			errs = append(errs, fmt.Sprintf("tcp %s:%s: %s", opts.Host, opts.Port, CompactError(err)))
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("no YSQL endpoint found (use --ysql-host/--ysql-port)")
	}
	return nil, errors.New(strings.Join(errs, "; "))
}

func (y *pgYSQL) Describe() string {
	if y.socket {
		return fmt.Sprintf("ysql user=%s socket=%s port=%s", y.opts.User, y.opts.SocketDir, y.opts.Port)
	}
	return fmt.Sprintf("ysql user=%s host=%s port=%s sslmode=%s", y.opts.User, y.opts.Host, y.opts.Port, y.sslMode())
}

func (y *pgYSQL) sslMode() string {
	if y.opts.SSLMode != "" {
		return y.opts.SSLMode
	}
	return "prefer"
}

func (y *pgYSQL) config(db, user, password string, tcp bool) (*pgx.ConnConfig, error) {
	if !tcp && y.socket {
		cfg, err := pgx.ParseConfig("sslmode=disable")
		if err != nil {
			return nil, err
		}
		cfg.Host = y.opts.SocketDir
		port, err := strconv.ParseUint(y.opts.Port, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("YSQL port %q: %w", y.opts.Port, err)
		}
		cfg.Port = uint16(port)
		cfg.User, cfg.Password, cfg.Database = user, password, db
		cfg.ConnectTimeout = y.opts.Timeout
		return cfg, nil
	}
	kv := map[string]string{
		"host": y.opts.Host, "port": y.opts.Port, "user": user, "dbname": db,
		"sslmode": y.sslMode(), "connect_timeout": strconv.Itoa(int(y.opts.Timeout.Seconds())),
		"application_name": "yuga-bench",
	}
	if y.opts.SSLRootCert != "" {
		kv["sslrootcert"] = y.opts.SSLRootCert
	}
	var b strings.Builder
	for k, v := range kv {
		fmt.Fprintf(&b, "%s='%s' ", k, strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v))
	}
	cfg, err := pgx.ParseConfig(b.String())
	if err != nil {
		return nil, err
	}
	// Set separately so it never appears in a DSN string or error message.
	cfg.Password = password
	return cfg, nil
}

func (y *pgYSQL) conn(ctx context.Context, db string) (*pgx.Conn, error) {
	if db == "" {
		db = y.opts.Database
	}
	y.mu.Lock()
	defer y.mu.Unlock()
	if c, ok := y.conns[db]; ok && !c.IsClosed() {
		return c, nil
	}
	cfg, err := y.config(db, y.opts.User, y.opts.Password, false)
	if err != nil {
		return nil, err
	}
	cfg.RuntimeParams["application_name"] = "yuga-bench"
	cctx, cancel := context.WithTimeout(ctx, y.opts.Timeout)
	defer cancel()
	c, err := pgx.ConnectConfig(cctx, cfg)
	if err != nil {
		return nil, err
	}
	y.conns[db] = c
	return c, nil
}

func (y *pgYSQL) Query(ctx context.Context, db, sql string, args ...any) ([]Row, error) {
	c, err := y.conn(ctx, db)
	if err != nil {
		return nil, err
	}
	qctx, cancel := context.WithTimeout(ctx, y.opts.Timeout*3)
	defer cancel()
	rows, err := c.Query(qctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fields := rows.FieldDescriptions()
	var out []Row
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return nil, err
		}
		r := Row{}
		for i, f := range fields {
			if vals[i] == nil {
				r[f.Name] = ""
				continue
			}
			r[f.Name] = fmt.Sprint(vals[i])
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (y *pgYSQL) Databases(ctx context.Context) ([]string, error) {
	rows, err := y.Query(ctx, "", `SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate ORDER BY datname`)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		out = append(out, r["datname"])
	}
	return out, nil
}

func (y *pgYSQL) ProbeLogin(ctx context.Context, user, password string) (bool, error) {
	if y.opts.Host == "" {
		return false, errors.New("no YSQL TCP endpoint known for the probe")
	}
	cfg, err := y.config(y.opts.Database, user, password, true)
	if err != nil {
		return false, err
	}
	cctx, cancel := context.WithTimeout(ctx, y.opts.Timeout)
	defer cancel()
	c, err := pgx.ConnectConfig(cctx, cfg)
	if err == nil {
		_ = c.Close(ctx)
		return true, nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "28P01" || pgErr.Code == "28000") {
		return false, nil
	}
	return false, err
}

// CompactError flattens multi-line driver errors (pgx repeats one line per
// connection attempt) into a single de-duplicated line for reports.
func CompactError(err error) string {
	if err == nil {
		return ""
	}
	seen := map[string]bool{}
	var parts []string
	for _, l := range strings.Split(err.Error(), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || seen[l] {
			continue
		}
		seen[l] = true
		parts = append(parts, l)
	}
	return strings.Join(parts, " ")
}

// Close closes all connections.
func (y *pgYSQL) Close() {
	y.mu.Lock()
	defer y.mu.Unlock()
	for _, c := range y.conns {
		_ = c.Close(context.Background())
	}
}

// YSQLSocketDir derives the directory of the YSQL Unix socket from tserver
// flags: <tmp_dir>/.yb.<host>:<port> (see src/yb/util/pg_util.cc).
func YSQLSocketDir(h Host, flags map[string]string) (string, string) {
	bind := flags["pgsql_proxy_bind_address"]
	if bind == "" {
		bind = firstHost(flags["rpc_bind_addresses"])
	}
	host, port := SplitHostPortDefault(bind, "5433")
	if host == "" {
		host = "127.0.0.1"
	}
	tmp := flags["tmp_dir"]
	if tmp == "" {
		tmp = "/tmp"
	}
	dir := filepath.Join(tmp, fmt.Sprintf(".yb.%s:%s", host, port))
	if ok, _ := pathExists(h.Path(filepath.Join(dir, ".s.PGSQL."+port))); ok {
		return h.Path(dir), port
	}
	// Long host names are truncated and hashed; search for any matching dir.
	matches, _ := filepath.Glob(h.Path(filepath.Join(tmp, ".yb.*:"+port, ".s.PGSQL."+port)))
	if len(matches) > 0 {
		return filepath.Dir(matches[0]), port
	}
	return "", port
}
