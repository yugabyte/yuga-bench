// Package harden applies the CIS YugabyteDB Benchmark recommendations to a
// DB node so that yuga-bench passes. See yuga-hardening/README.md.
package harden

import (
	"fmt"
	"sort"
	"strings"
)

// Settings is the hardened configuration to apply.
type Settings struct {
	// CertsDir holds ca.crt and node.<host>.crt/key for TLS (7.2, 7.3).
	CertsDir string
	// Yugabyted adds the flags yugabyted would otherwise append and
	// override (yb_enable_cbo inside ysql_pg_conf_csv).
	Yugabyted bool
	// LogLinePrefix, LogStatement, ... are the YSQL logging settings (3.1.x).
	LogLinePrefix string
	LogStatement  string
	LogTimezone   string
	SyslogIdent   string
	PgauditLog    string
}

// DefaultSettings returns the values that satisfy CIS YugabyteDB v2.0.0
// with yuga-bench's default policy.
func DefaultSettings() Settings {
	return Settings{
		LogLinePrefix: "%m [%p]: [%l-1] db=%d,user=%u,app=%a,client=%h ",
		LogStatement:  "ddl",
		LogTimezone:   "UTC",
		SyslogIdent:   "yugabyte",
		PgauditLog:    "write,ddl,role,misc",
	}
}

// PgConf returns the ysql_pg_conf_csv entries, in order.
func (s Settings) PgConf() []string {
	var out []string
	if s.Yugabyted {
		// yugabyted appends its own ysql_pg_conf_csv={yb_enable_cbo=on}
		// (overriding ours) unless the key is already present.
		out = append(out, "yb_enable_cbo=on")
	}
	return append(out,
		"log_truncate_on_rotation=on",                        // 3.1.4
		fmt.Sprintf("syslog_ident='%s'", s.SyslogIdent),      // 3.1.10
		"log_connections=on",                                 // 3.1.17, 7.1
		"log_disconnections=on",                              // 3.1.18, 7.1
		"log_error_verbosity=verbose",                        // 3.1.19
		"log_hostname=off",                                   // 3.1.20
		fmt.Sprintf("log_line_prefix='%s'", s.LogLinePrefix), // 3.1.21, 7.1
		fmt.Sprintf("log_statement='%s'", s.LogStatement),    // 3.1.22, 7.1
		fmt.Sprintf("log_timezone='%s'", s.LogTimezone),      // 3.1.23
		fmt.Sprintf("pgaudit.log='%s'", s.PgauditLog),        // 3.2
		"pgaudit.log_level=notice",                           // 3.2
		"pgaudit.log_client=on",                              // 3.2
		"password_encryption='scram-sha-256'",                // 5.9, 7.1
		"debug_print_parse=off", "debug_print_rewritten=off", // 3.1.13, 3.1.14
		"debug_print_plan=off", "debug_pretty_print=on", // 3.1.15, 3.1.16
		"log_min_messages=warning", "log_min_error_statement=error", // 3.1.11, 3.1.12
	)
}

// HBA returns the ysql_hba_conf_csv entries. YugabyteDB appends
// "hostssl all all all <ysql_auth_method>" and "local all yugabyte trust"
// itself; the latter is the exception 5.8 allows.
func (s Settings) HBA() []string {
	return []string{
		"hostssl all all all scram-sha-256", // 5.8, 6.2
		"hostnossl all all all reject",      // 6.2: no unencrypted TCP logins
	}
}

// CSV renders values as YugabyteDB's *_csv flags expect: fields containing a
// comma or double quote are wrapped in double quotes, with "" for ".
func CSV(values []string) string {
	parts := make([]string, len(values))
	for i, v := range values {
		if strings.ContainsAny(v, `,"`) || strings.TrimSpace(v) != v {
			v = `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
		}
		parts[i] = v
	}
	return strings.Join(parts, ",")
}

// TLSFlags are shared by master and tserver (7.2, 7.3).
func (s Settings) TLSFlags() map[string]string {
	return map[string]string{
		"use_node_to_node_encryption":     "true",
		"use_client_to_server_encryption": "true",
		"allow_insecure_connections":      "false",
		// Encryption alone proves the server to the client. This makes the
		// server ask for the client's certificate too, so the RPC ports stop
		// answering yb-admin from anyone who holds only ca.crt (X.4).
		"node_to_node_encryption_use_client_certificates": "true",
		"certs_dir":            s.CertsDir,
		"certs_for_client_dir": s.CertsDir,
	}
}

// MasterFlags returns the master flagfile entries.
func (s Settings) MasterFlags() map[string]string {
	return s.TLSFlags()
}

// TServerFlags returns the tserver flagfile entries.
func (s Settings) TServerFlags() map[string]string {
	f := s.TLSFlags()
	for k, v := range map[string]string{
		"ysql_enable_auth":             "true",          // 5.6
		"use_cassandra_authentication": "true",          // 5.1
		"ycql_enable_audit_log":        "true",          // 3.3
		"ysql_auth_method":             "scram-sha-256", // 5.8: the auto-added hostssl line
		"ysql_pg_conf_csv":             CSV(s.PgConf()),
		"ysql_hba_conf_csv":            CSV(s.HBA()),
	} {
		f[k] = v
	}
	if s.Yugabyted {
		// Keep yugabyted's default so it does not append the flag itself.
		f["yb_enable_read_committed_isolation"] = "true"
	}
	return f
}

// Flagfile renders a gflags flagfile with a header.
func Flagfile(server string, flags map[string]string) string {
	keys := make([]string, 0, len(flags))
	for k := range flags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "# yb-%s hardening flags written by yuga-hardening (CIS YugabyteDB v2.0.0).\n", server)
	b.WriteString("# Do not edit by hand; re-run yuga-hardening apply.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "--%s=%s\n", k, flags[k])
	}
	return b.String()
}
