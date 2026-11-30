package harden

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/yugabyte/yuga-bench/internal/collect"
	"github.com/yugabyte/yuga-bench/internal/pgauth"
)

// ysql connects as the yugabyte superuser over the local Unix socket, which
// YugabyteDB always trusts for that user ("local all yugabyte trust").
func (e *Env) ysql(ctx context.Context) (collect.YSQL, error) {
	s := e.Node.TServer
	flags := map[string]string{}
	for _, k := range []string{"pgsql_proxy_bind_address", "rpc_bind_addresses", "tmp_dir"} {
		if v, _, ok := s.Flag(k); ok {
			flags[k] = v
		}
	}
	dir, port := collect.YSQLSocketDir(e.Node.Host, flags)
	opts := collect.YSQLOptions{SocketDir: dir, Port: port, User: "yugabyte",
		Password: e.Creds[KeyYSQLPassword], Database: "yugabyte", Timeout: 15 * time.Second}
	if dir == "" {
		bind := flags["pgsql_proxy_bind_address"]
		opts.Host, opts.Port = collect.SplitHostPortDefault(bind, "5433")
		if opts.Host == "" || opts.Host == "0.0.0.0" {
			opts.Host = e.Host
		}
	}
	var lastErr error
	for i := 0; i < 12; i++ {
		y, err := collect.ConnectYSQL(ctx, opts)
		if err == nil {
			return y, nil
		}
		lastErr = err
		time.Sleep(5 * time.Second)
	}
	return nil, lastErr
}

// ---- 5.7, 3.2, 7.4 ----------------------------------------------------------------

func stepYSQLAccounts(ctx context.Context, e *Env) error {
	y, err := e.ysql(ctx)
	if err != nil {
		return err
	}
	rows, err := y.Query(ctx, "", `SELECT COALESCE(rolpassword, '') AS pw FROM pg_authid WHERE rolname = 'yugabyte'`)
	if err != nil {
		return err
	}
	current := ""
	if len(rows) == 1 {
		current = rows[0]["pw"]
	}
	// The default password is stored as md5 or SCRAM depending on the
	// release; both carry what is needed to test it offline.
	isDefault := current == "" || pgauth.Matches(current, "yugabyte", "yugabyte")
	known := e.Creds[KeyYSQLPassword] != "" && pgauth.Matches(current, "yugabyte", e.Creds[KeyYSQLPassword])
	switch {
	case isDefault:
		// replace below
	case known:
	case e.Creds[KeyYSQLPassword] == "":
		return fmt.Errorf("the yugabyte role already has a non-default password that yuga-hardening does not know; " +
			"export YB_YSQL_PASSWORD so the restart can log in")
	default:
		// Never overwrite a password someone set: applications may use it.
		return fmt.Errorf("the YSQL password provided (YB_YSQL_PASSWORD or %s) does not match the yugabyte role's stored hash", e.CredsPath())
	}
	if isDefault {
		pw, err := NewPassword(24)
		if err != nil {
			return err
		}
		verifier, err := pgauth.ScramSHA256(pw, nil, 4096)
		if err != nil {
			return err
		}
		// Keep the statement out of the server and audit logs.
		_, _ = y.Query(ctx, "", "SET log_statement = 'none'")
		_, _ = y.Query(ctx, "", "SET pgaudit.log = 'none'")
		if _, err := y.Query(ctx, "", "ALTER ROLE yugabyte WITH PASSWORD '"+verifier+"'"); err != nil {
			return err
		}
		e.Creds[KeyYSQLUser], e.Creds[KeyYSQLPassword] = "yugabyte", pw
		if err := e.Creds.Save(e.CredsPath()); err != nil {
			return err
		}
		e.logf("ysql-accounts", "set a new password for yugabyte (saved to %s)", e.CredsPath())
	} else {
		e.logf("ysql-accounts", "yugabyte already has the password in %s", e.CredsPath())
	}
	for _, ext := range []string{"pgaudit", "pgcrypto"} {
		if _, err := y.Query(ctx, "", "CREATE EXTENSION IF NOT EXISTS "+ext); err != nil {
			e.logf("ysql-accounts", "CREATE EXTENSION %s: %v", ext, err)
			continue
		}
		e.logf("ysql-accounts", "extension %s present in database yugabyte", ext)
	}
	return nil
}

// ---- 5.2, 5.3 ---------------------------------------------------------------------

func stepYCQLAccounts(ctx context.Context, e *Env) error {
	s := e.Node.TServer
	if v, _, _ := s.Flag("start_cql_proxy"); strings.EqualFold(v, "false") {
		e.logf("ycql-accounts", "YCQL is disabled on this tserver; nothing to do")
		return nil
	}
	bind, _, _ := s.Flag("cql_proxy_bind_address")
	host, port := collect.SplitHostPortDefault(bind, "9042")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = e.Host
	}
	authOn := flagTrue(s, "use_cassandra_authentication")
	tlsOn := flagTrue(s, "use_client_to_server_encryption")
	opts := collect.YCQLOptions{Host: host, Port: port, TLS: tlsOn, Timeout: 15 * time.Second}
	if tlsOn {
		opts.CAFile = filepath.Join(e.Settings.CertsDir, "ca.crt")
	}
	if authOn {
		opts.User, opts.Password = e.Creds[KeyYCQLUser], e.Creds[KeyYCQLPassword]
		if opts.User == "" || opts.Password == "" {
			return fmt.Errorf("YCQL authentication is already on; export YB_YCQL_USER and YB_YCQL_PASSWORD of a superuser")
		}
	}
	c := collect.NewYCQL(opts)
	roles, err := c.Query(ctx, "SELECT role, is_superuser, can_login FROM system_auth.roles")
	if err != nil {
		return err
	}
	exists := map[string]collect.Row{}
	for _, r := range roles {
		exists[r["role"]] = r
	}
	admin := e.Opts.YCQLAdminRole
	adminPw := ""
	if e.Creds[KeyYCQLUser] == admin {
		adminPw = e.Creds[KeyYCQLPassword]
	}
	if _, ok := exists[admin]; !ok || adminPw == "" {
		if adminPw, err = NewPassword(24); err != nil {
			return err
		}
		stmt := "CREATE ROLE " + admin
		if ok {
			stmt = "ALTER ROLE " + admin
		}
		if _, err := c.Query(ctx, fmt.Sprintf("%s WITH PASSWORD = '%s' AND LOGIN = true AND SUPERUSER = true", stmt, adminPw)); err != nil {
			return err
		}
		e.Creds[KeyYCQLUser], e.Creds[KeyYCQLPassword] = admin, adminPw
		if err := e.Creds.Save(e.CredsPath()); err != nil {
			return err
		}
		e.logf("ycql-accounts", "YCQL superuser %s ready (password saved to %s)", admin, e.CredsPath())
	}
	if r, ok := exists["cassandra"]; ok && (truthy(r["is_superuser"]) || truthy(r["can_login"])) {
		pw, err := NewPassword(32)
		if err != nil {
			return err
		}
		if _, err := c.Query(ctx, fmt.Sprintf("ALTER ROLE cassandra WITH PASSWORD = '%s' AND SUPERUSER = false AND LOGIN = false", pw)); err != nil {
			return err
		}
		e.logf("ycql-accounts", "cassandra: random password, SUPERUSER=false, LOGIN=false")
	} else {
		e.logf("ycql-accounts", "cassandra is already locked down")
	}
	return nil
}

func flagTrue(s *collect.Server, name string) bool {
	v, _, _ := s.Flag(name)
	return truthy(v)
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}
