package checks

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/yugabyte/yuga-bench/internal/bench"
	"github.com/yugabyte/yuga-bench/internal/collect"
	"github.com/yugabyte/yuga-bench/internal/pgauth"
)

func init() {
	register("log_line_prefix", checkLogLinePrefix)
	register("pgaudit", checkPgaudit)
	register("admin_privileges", checkAdminPrivileges)
	register("security_definer", checkSecurityDefiner)
	register("dml_privileges", checkDMLPrivileges)
	register("rls", checkRLS)
	register("ysql_default_password", checkYSQLDefaultPassword)
	register("hba_weak_methods", checkHBAWeak)
	register("hba_local", checkHBALocal)
	register("hba_host", checkHBAHost)
	register("runtime_parameters", checkRuntimeParameters)
	register("tls_client_to_server", checkTLSClient)
	register("pgcrypto", checkPgcrypto)
	register("password_encryption", checkPasswordEncryption)
	register("log_file_mode", checkLogFileMode)
}

// missingEscapes returns the required log_line_prefix escapes not present in
// prefix. Escapes may carry padding, e.g. %-10u.
func missingEscapes(prefix string, required []string) []string {
	var missing []string
	for _, esc := range required {
		letter := strings.TrimPrefix(esc, "%")
		re := regexp.MustCompile(`%-?[0-9]*` + regexp.QuoteMeta(letter))
		if !re.MatchString(prefix) {
			missing = append(missing, esc)
		}
	}
	return missing
}

// 3.1.21
func checkLogLinePrefix(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	v, err := env.Setting(ctx, "log_line_prefix")
	if err != nil {
		return unavailable("YSQL", err)
	}
	req := env.Policy.Strings("log_line_prefix_escapes")
	o := Outcome{Actual: v.Text, Expected: "contains " + strings.Join(req, " "), Source: "ysql:log_line_prefix"}
	if m := missingEscapes(v.Text, req); len(m) > 0 {
		o.State, o.Reason = bench.Fail, fmt.Sprintf("log_line_prefix %q is missing %s", v.Text, strings.Join(m, " "))
		return o
	}
	o.State, o.Reason = bench.Pass, fmt.Sprintf("log_line_prefix %q contains all required escapes", v.Text)
	return o
}

// 3.1.3
func checkLogFileMode(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	v, err := env.Setting(ctx, "log_file_mode")
	if err != nil {
		return unavailable("YSQL", err)
	}
	allowed := env.Policy.Strings("log_file_modes")
	o := Outcome{Actual: v.Text, Expected: "one of " + strings.Join(allowed, ", ") + ", and no existing log file more open than that",
		Source: "ysql:log_file_mode", Evidence: []string{"log_file_mode = " + v.Text}}
	var problems []string
	if !contains(allowed, v.Text) {
		problems = append(problems, fmt.Sprintf("log_file_mode = %s, expected one of %s", v.Text, strings.Join(allowed, ", ")))
	}
	// The setting applies to files created from now on. Look at the files
	// the logging collector already wrote.
	var ceiling os.FileMode
	for _, m := range allowed {
		if n, err := strconv.ParseUint(m, 8, 32); err == nil {
			ceiling |= os.FileMode(n)
		}
	}
	dir, _ := env.Setting(ctx, "log_directory")
	name, _ := env.Setting(ctx, "log_filename")
	prefix, _, _ := strings.Cut(name.Text, "%")
	if dir.Text != "" && prefix != "" && ceiling != 0 {
		d := dir.Text
		if !filepath.IsAbs(d) {
			if dd, _ := env.Setting(ctx, "data_directory"); dd.Text != "" {
				d = filepath.Join(dd.Text, d)
			}
		}
		entries, err := os.ReadDir(env.Node.Host.Path(d))
		if err != nil {
			o.Evidence = append(o.Evidence, fmt.Sprintf("existing log files not checked: %v", err))
		} else {
			var loose []string
			checked := 0
			for _, e := range entries {
				info, err := e.Info()
				if err != nil || !info.Mode().IsRegular() || !strings.HasPrefix(e.Name(), prefix) {
					continue
				}
				checked++
				if mode := info.Mode().Perm(); mode&^ceiling != 0 {
					loose = append(loose, fmt.Sprintf("%s (%04o)", e.Name(), mode))
				}
			}
			o.Evidence = append(o.Evidence, fmt.Sprintf("%d existing log file(s) named %s* in %s checked", checked, prefix, d))
			if len(loose) > 0 {
				problems = append(problems, fmt.Sprintf("%d existing log file(s) in %s are more open than %04o: %s", len(loose), d, ceiling, strings.Join(capList(loose, 10), ", ")))
			}
		}
	}
	if len(problems) > 0 {
		o.State, o.Reason = bench.Fail, strings.Join(problems, "; ")
		return o
	}
	o.State, o.Reason = bench.Pass, "log_file_mode = "+v.Text+" and no existing log file is more open."
	return o
}

// pgauditClasses resolves a pgaudit.log value ("all, -misc") to a class set.
func pgauditClasses(v string) map[string]bool {
	all := []string{"read", "write", "function", "role", "ddl", "misc", "misc_set"}
	set := map[string]bool{}
	for _, part := range strings.Split(strings.ToLower(v), ",") {
		part = strings.Trim(strings.TrimSpace(part), `'"`)
		neg := strings.HasPrefix(part, "-")
		part = strings.TrimPrefix(part, "-")
		var cls []string
		if part == "all" {
			cls = all
		} else if part != "" && part != "none" {
			cls = []string{part}
		}
		for _, c := range cls {
			set[c] = !neg
		}
	}
	return set
}

// 3.2
func checkPgaudit(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	spl, err := env.Setting(ctx, "shared_preload_libraries")
	if err != nil {
		return unavailable("YSQL", err)
	}
	logv, _ := env.Setting(ctx, "pgaudit.log")
	ev := []string{"shared_preload_libraries = " + spl.Text, "pgaudit.log = " + orNotSet(logv)}
	if rows, err := env.YSQL.Query(ctx, "", `SELECT extversion FROM pg_extension WHERE extname = 'pgaudit'`); err == nil {
		if len(rows) == 0 {
			ev = append(ev, "pgaudit extension not created in the default database (CREATE EXTENSION pgaudit)")
		} else {
			ev = append(ev, "pgaudit extension version "+rows[0]["extversion"])
		}
	}
	var problems []string
	loaded := false
	for _, lib := range strings.Split(spl.Text, ",") {
		if strings.EqualFold(strings.Trim(strings.TrimSpace(lib), `'"`), "pgaudit") {
			loaded = true
		}
	}
	if !loaded {
		problems = append(problems, "pgaudit is not in shared_preload_libraries")
	}
	classes := pgauditClasses(logv.Text)
	var missing []string
	for _, c := range env.Policy.Strings("pgaudit_required_classes") {
		if !classes[strings.ToLower(c)] {
			missing = append(missing, strings.ToUpper(c))
		}
	}
	if len(missing) > 0 {
		problems = append(problems, "pgaudit.log does not include "+strings.Join(missing, ", "))
	}
	o := Outcome{Evidence: ev, Actual: orNotSet(logv), Expected: "pgaudit preloaded; pgaudit.log ⊇ " + strings.ToUpper(strings.Join(env.Policy.Strings("pgaudit_required_classes"), ", "))}
	if len(problems) > 0 {
		o.State, o.Reason = bench.Fail, strings.Join(problems, "; ")
		return o
	}
	o.State, o.Reason = bench.Pass, "pgAudit is loaded and logs the required statement classes"
	return o
}

func orNotSet(v bench.Value) string {
	if !v.Set {
		return "<not set>"
	}
	return v.Text
}

// 4.2
func checkAdminPrivileges(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	rows, err := env.YSQL.Query(ctx, "", `
		SELECT rolname,
		       concat_ws(',',
		         CASE WHEN rolsuper THEN 'SUPERUSER' END,
		         CASE WHEN rolcreaterole THEN 'CREATEROLE' END,
		         CASE WHEN rolcreatedb THEN 'CREATEDB' END,
		         CASE WHEN rolreplication THEN 'REPLICATION' END,
		         CASE WHEN rolbypassrls THEN 'BYPASSRLS' END) AS attrs,
		       rolcanlogin::text AS canlogin
		FROM pg_roles
		WHERE rolname !~ '^pg_'
		  AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
		ORDER BY rolname`)
	if err != nil {
		return unavailable("pg_roles", err)
	}
	allowed := env.Policy.Strings("ysql_admin_roles")
	var ev, extra []string
	for _, r := range rows {
		line := fmt.Sprintf("%s: %s (login=%s)", r["rolname"], r["attrs"], r["canlogin"])
		ev = append(ev, line)
		if !contains(allowed, r["rolname"]) {
			extra = append(extra, line)
		}
	}
	// Membership gives the same power as the attribute: a member of a
	// superuser role can SET ROLE to it, and the server-file and
	// server-program roles reach the operating system. Membership through
	// another role counts the same, so the chain is followed.
	members, merr := env.YSQL.Query(ctx, "", `
		WITH RECURSIVE held AS (
			SELECT a.member, a.roleid FROM pg_auth_members a
			UNION
			SELECT h.member, a.roleid FROM held h JOIN pg_auth_members a ON a.member = h.roleid
		)
		SELECT m.rolname AS member, r.rolname AS granted
		FROM held h
		JOIN pg_roles r ON r.oid = h.roleid
		JOIN pg_roles m ON m.oid = h.member
		WHERE (r.rolsuper OR r.rolname IN ('pg_execute_server_program', 'pg_read_server_files', 'pg_write_server_files'))
		  AND m.rolname !~ '^pg_'
		ORDER BY 1, 2`)
	if merr != nil {
		ev = append(ev, "role memberships not checked: "+merr.Error())
	}
	for _, r := range members {
		line := fmt.Sprintf("%s: member of %s, directly or through another role", r["member"], r["granted"])
		ev = append(ev, line)
		if !contains(allowed, r["member"]) {
			extra = append(extra, line)
		}
	}
	if len(extra) > 0 {
		return warn(fmt.Sprintf("%d role(s) outside ysql_admin_roles hold administrative attributes or belong to a privileged role; confirm each is required.", len(extra)), capList(extra, 50)...)
	}
	return pass("Only approved roles hold administrative attributes or belong to privileged roles.", capList(ev, 50)...)
}

// forEachDB runs fn for every connectable database.
func forEachDB(ctx context.Context, env *Env, fn func(db string) error) ([]string, error) {
	dbs, err := env.Databases(ctx)
	if err != nil {
		return nil, err
	}
	var errs []string
	for _, db := range dbs {
		if err := fn(db); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", db, err))
		}
	}
	return errs, nil
}

// 4.3
func checkSecurityDefiner(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	allow := env.Policy.Strings("security_definer_allowlist")
	var bad, ok []string
	errs, err := forEachDB(ctx, env, func(db string) error {
		rows, err := env.YSQL.Query(ctx, db, `
			SELECT n.nspname || '.' || p.proname AS fn,
			       pg_get_function_identity_arguments(p.oid) AS args,
			       pg_get_userbyid(p.proowner) AS owner,
			       COALESCE(array_to_string(p.proacl, ' '), '<default: PUBLIC EXECUTE>') AS acl
			FROM pg_proc p
			JOIN pg_namespace n ON n.oid = p.pronamespace
			WHERE p.prosecdef
			  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
			  AND NOT EXISTS (SELECT 1 FROM pg_depend d
			                  WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
			ORDER BY 1`)
		if err != nil {
			return err
		}
		for _, r := range rows {
			line := fmt.Sprintf("%s: %s(%s) owner=%s acl=%s", db, r["fn"], r["args"], r["owner"], r["acl"])
			if contains(allow, r["fn"]) {
				ok = append(ok, line+" [allowlisted]")
			} else {
				bad = append(bad, line)
			}
		}
		return nil
	})
	if err != nil {
		return unavailable("database list", err)
	}
	ev := append(capList(bad, 50), ok...)
	for _, e := range errs {
		ev = append(ev, "error: "+e)
	}
	if len(bad) > 0 {
		return fail(fmt.Sprintf("%d SECURITY DEFINER function(s) not in security_definer_allowlist", len(bad)), ev...)
	}
	if len(errs) > 0 {
		return warn("could not inspect every database", ev...)
	}
	return pass("No unapproved SECURITY DEFINER functions.", ev...)
}

// 4.4
func checkDMLPrivileges(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	var grants, public []string
	errs, err := forEachDB(ctx, env, func(db string) error {
		rows, err := env.YSQL.Query(ctx, db, `
			SELECT n.nspname || '.' || c.relname AS tbl,
			       CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END AS grantee,
			       string_agg(DISTINCT a.privilege_type, ',') AS privs
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			CROSS JOIN LATERAL aclexplode(c.relacl) a
			WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
			  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
			  AND n.nspname NOT LIKE 'pg_toast%'
			  AND a.grantee <> c.relowner
			  AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')
			  AND NOT COALESCE((SELECT rolsuper FROM pg_roles r WHERE r.oid = a.grantee), false)
			GROUP BY 1, 2
			ORDER BY 1, 2`)
		if err != nil {
			return err
		}
		add := func(what string, r collect.Row) {
			line := fmt.Sprintf("%s: %s -> %s [%s]", db, what, r["grantee"], r["privs"])
			if r["grantee"] == "PUBLIC" {
				public = append(public, line)
			} else {
				grants = append(grants, line)
			}
		}
		for _, r := range rows {
			add(r["tbl"], r)
		}
		// Default privileges decide what tables created later will grant,
		// so a table list that is clean today says nothing about them.
		defaults, err := env.YSQL.Query(ctx, db, `
			SELECT pg_get_userbyid(d.defaclrole) AS owner,
			       COALESCE(n.nspname, 'every schema') AS schema,
			       CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END AS grantee,
			       string_agg(DISTINCT a.privilege_type, ',') AS privs
			FROM pg_default_acl d
			LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
			CROSS JOIN LATERAL aclexplode(d.defaclacl) a
			WHERE d.defaclobjtype = 'r'
			  AND a.grantee <> d.defaclrole
			  AND a.privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE')
			GROUP BY 1, 2, 3
			ORDER BY 1, 2, 3`)
		if err != nil {
			return fmt.Errorf("default privileges: %w", err)
		}
		for _, r := range defaults {
			add(fmt.Sprintf("future tables of %s in %s (default privileges)", r["owner"], r["schema"]), r)
		}
		// A grant on single columns does not appear in the table ACL.
		columns, err := env.YSQL.Query(ctx, db, `
			SELECT n.nspname || '.' || c.relname || '.' || at.attname AS col,
			       CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END AS grantee,
			       string_agg(DISTINCT a.privilege_type, ',') AS privs
			FROM pg_attribute at
			JOIN pg_class c ON c.oid = at.attrelid
			JOIN pg_namespace n ON n.oid = c.relnamespace
			CROSS JOIN LATERAL aclexplode(at.attacl) a
			WHERE at.attacl IS NOT NULL AND NOT at.attisdropped
			  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
			  AND a.grantee <> c.relowner
			  AND a.privilege_type IN ('INSERT', 'UPDATE')
			  AND NOT COALESCE((SELECT rolsuper FROM pg_roles r WHERE r.oid = a.grantee), false)
			GROUP BY 1, 2
			ORDER BY 1, 2`)
		if err != nil {
			return fmt.Errorf("column privileges: %w", err)
		}
		for _, r := range columns {
			add("column "+r["col"], r)
		}
		return nil
	})
	if err != nil {
		return unavailable("database list", err)
	}
	ev := append(capList(public, 30), capList(grants, 50)...)
	for _, e := range errs {
		ev = append(ev, "error: "+e)
	}
	switch {
	case len(public) > 0:
		return fail(fmt.Sprintf("%d grant(s) give DML to PUBLIC", len(public)), ev...)
	case len(grants) > 0:
		return warn(fmt.Sprintf("%d non-owner DML grant(s); review each with the application owner", len(grants)), ev...)
	case len(errs) > 0:
		return warn("could not inspect every database", ev...)
	}
	return pass("No DML privileges granted to non-owner, non-superuser roles.", ev...)
}

// 4.5
func checkRLS(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	required := env.Policy.Strings("rls_required_tables")
	enabled := map[string]bool{}
	var ev, empty []string
	errs, err := forEachDB(ctx, env, func(db string) error {
		rows, err := env.YSQL.Query(ctx, db, `
			SELECT n.nspname || '.' || c.relname AS tbl,
			       c.relforcerowsecurity::text AS forced,
			       (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)::text AS policies
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relrowsecurity
			ORDER BY 1`)
		if err != nil {
			return err
		}
		for _, r := range rows {
			enabled[r["tbl"]] = true
			if r["policies"] == "0" {
				empty = append(empty, db+": "+r["tbl"])
			}
			ev = append(ev, fmt.Sprintf("%s: %s RLS enabled (forced=%s, policies=%s)", db, r["tbl"], r["forced"], r["policies"]))
		}
		return nil
	})
	if err != nil {
		return unavailable("database list", err)
	}
	var problems []string
	for _, t := range required {
		if !enabled[t] {
			problems = append(problems, fmt.Sprintf("required table %s does not have RLS enabled", t))
		}
	}
	rows, qerr := env.YSQL.Query(ctx, "", `SELECT rolname FROM pg_roles WHERE rolbypassrls AND NOT rolsuper AND rolname !~ '^pg_' ORDER BY 1`)
	var bypass []string
	if qerr == nil {
		allowed := env.Policy.Strings("ysql_admin_roles")
		for _, r := range rows {
			if !contains(allowed, r["rolname"]) {
				bypass = append(bypass, r["rolname"])
			}
		}
	}
	if len(bypass) > 0 {
		ev = append(ev, "non-superuser roles with BYPASSRLS: "+strings.Join(bypass, ", "))
	}
	for _, e := range errs {
		ev = append(ev, "error: "+e)
	}
	ev = capList(ev, 60)
	switch {
	case len(problems) > 0:
		return fail(strings.Join(problems, "; "), ev...)
	case len(bypass) > 0:
		return warn("Non-superuser roles can bypass RLS; confirm they are authorized.", ev...)
	case len(empty) > 0:
		return warn(fmt.Sprintf("%d table(s) have RLS enabled but no policy, so every role except the owner sees no rows; this usually means the policies were never created: %s", len(empty), strings.Join(capList(empty, 20), ", ")), ev...)
	case len(enabled) == 0:
		return info("No tables use RLS. Confirm with the data owner that none require it (list them in rls_required_tables).", ev...)
	}
	return info(fmt.Sprintf("%d table(s) use RLS; review policies against business requirements.", len(enabled)), ev...)
}

// maxHashChecks bounds the roles whose hash is tested against guesses; a
// SCRAM verifier costs 4096 hash rounds per guess.
const maxHashChecks = 500

// authRoles returns every non-system role with its stored password hash.
// It needs a superuser connection.
func authRoles(ctx context.Context, env *Env) ([]collect.Row, error) {
	if env.YSQL == nil {
		return nil, errYSQL{env.YSQLErr}.error()
	}
	return env.YSQL.Query(ctx, "", `
		SELECT rolname, COALESCE(rolpassword, '') AS pw,
		       rolcanlogin::text AS canlogin, rolsuper::text AS super
		FROM pg_authid
		WHERE rolname !~ '^pg_'
		ORDER BY rolname = 'yugabyte' DESC, rolcanlogin DESC, rolname`)
}

// 5.9
func checkPasswordEncryption(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	v, err := env.Setting(ctx, "password_encryption")
	if err != nil {
		return unavailable("YSQL", err)
	}
	o := Outcome{Actual: v.Text, Expected: "scram-sha-256, and no password stored as MD5", Source: "ysql:password_encryption",
		Evidence: []string{"password_encryption = " + v.Text}}
	var problems []string
	if !strings.EqualFold(strings.TrimSpace(v.Text), "scram-sha-256") {
		problems = append(problems, fmt.Sprintf("password_encryption = %s, expected scram-sha-256", v.Text))
	}
	// The setting only governs passwords set from now on. Hashes stored
	// before it was changed stay MD5 until each password is reset.
	rows, err := authRoles(ctx, env)
	if err != nil {
		o.Evidence = append(o.Evidence, "stored password hashes not checked (pg_authid needs a superuser): "+err.Error())
	} else {
		var md5 []string
		for _, r := range rows {
			if strings.HasPrefix(r["pw"], "md5") {
				md5 = append(md5, r["rolname"])
			}
		}
		if len(md5) > 0 {
			problems = append(problems, fmt.Sprintf("%d role(s) still have an MD5 password hash: %s", len(md5), strings.Join(capList(md5, 20), ", ")))
		} else {
			o.Evidence = append(o.Evidence, fmt.Sprintf("no MD5 password hash among %d role(s)", len(rows)))
		}
	}
	if len(problems) > 0 {
		o.State, o.Reason = bench.Fail, strings.Join(problems, "; ")
		return o
	}
	o.State, o.Reason = bench.Pass, "password_encryption is scram-sha-256 and no stored password uses MD5."
	return o
}

// 5.7
func checkYSQLDefaultPassword(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	var ev, problems []string
	authOn := ""
	if s := env.Node.TServer; s != nil {
		if v, _, ok := s.Flag("ysql_enable_auth"); ok {
			authOn = v
		}
	}
	if authOn != "" && !isTrue(authOn) {
		problems = append(problems, "ysql_enable_auth=false: YSQL accepts connections without any password (see 5.6)")
	}
	checkedSomething := false
	if env.YSQL != nil {
		rows, err := authRoles(ctx, env)
		if err != nil {
			ev = append(ev, "pg_authid not readable (connect as a superuser to inspect the stored hash): "+err.Error())
		}
		guesses := map[string][]string{}
		for _, cred := range env.Policy.Strings("ysql_default_credentials") {
			if user, pass, ok := strings.Cut(cred, ":"); ok {
				guesses[user] = append(guesses[user], pass)
			}
		}
		for i, r := range rows {
			name, pw := r["rolname"], r["pw"]
			if name == "yugabyte" {
				checkedSomething = true
				switch {
				case pw == "":
					problems = append(problems, "the yugabyte role has no password set")
				case pgauth.Matches(pw, "yugabyte", "yugabyte"):
					problems = append(problems, "the yugabyte role's stored password hash matches the default password")
				default:
					ev = append(ev, "yugabyte role password hash does not match the default")
				}
				continue
			}
			if !isTrue(r["canlogin"]) {
				continue
			}
			if pw == "" {
				if isTrue(r["super"]) {
					ev = append(ev, fmt.Sprintf("login superuser %s has no password: password logins are refused, but a trust or peer HBA rule would admit it", name))
				}
				continue
			}
			if i >= maxHashChecks {
				continue
			}
			// The other roles: a password equal to the role name is as
			// guessable as the shipped default.
			for _, guess := range append([]string{name}, guesses[name]...) {
				if pgauth.Matches(pw, name, guess) {
					what := "is the role name"
					if guess != name {
						what = "is a known default"
					}
					problems = append(problems, fmt.Sprintf("the password of login role %s %s", name, what))
					break
				}
			}
		}
		if len(rows) > maxHashChecks {
			ev = append(ev, fmt.Sprintf("only the first %d roles were tested for guessable passwords", maxHashChecks))
		}
	}
	if env.Probes {
		for _, cred := range env.Policy.Strings("ysql_default_credentials") {
			user, pass, _ := strings.Cut(cred, ":")
			okLogin, err := env.YSQL0().ProbeLogin(ctx, user, pass)
			switch {
			case err != nil:
				ev = append(ev, fmt.Sprintf("login probe as %s failed to run: %v", user, err))
			case okLogin:
				checkedSomething = true
				problems = append(problems, fmt.Sprintf("login as %s with the default password succeeded over TCP", user))
			default:
				checkedSomething = true
				ev = append(ev, fmt.Sprintf("login as %s with the default password was rejected", user))
			}
		}
	} else {
		ev = append(ev, "login probes disabled (--no-probes)")
	}
	if len(problems) > 0 {
		return fail(strings.Join(problems, "; "), ev...)
	}
	if !checkedSomething {
		return warn("could not verify the yugabyte password (no superuser YSQL access and probes unavailable)", ev...)
	}
	return pass("The yugabyte superuser does not use the default password.", ev...)
}

// YSQL0 returns the YSQL client or a stub that reports the connection error.
func (e *Env) YSQL0() collect.YSQL {
	if e.YSQL != nil {
		return e.YSQL
	}
	return errYSQL{e.YSQLErr}
}

type errYSQL struct{ err error }

func (e errYSQL) Query(context.Context, string, string, ...any) ([]collect.Row, error) {
	return nil, e.error()
}
func (e errYSQL) Databases(context.Context) ([]string, error) { return nil, e.error() }
func (e errYSQL) ProbeLogin(context.Context, string, string) (bool, error) {
	return false, e.error()
}
func (e errYSQL) Describe() string { return "unavailable" }
func (e errYSQL) error() error {
	if e.err == nil {
		return fmt.Errorf("YSQL not connected")
	}
	return e.err
}

// HBARule is one pg_hba entry.
type HBARule struct {
	Line     string
	Type     string
	Database string
	User     string
	Address  string
	Method   string
	Error    string
}

func (r HBARule) String() string {
	addr := r.Address
	if addr == "" {
		addr = "-"
	}
	s := fmt.Sprintf("line %s: %s %s %s %s %s", r.Line, r.Type, r.Database, r.User, addr, r.Method)
	if r.Error != "" {
		s += " (error: " + r.Error + ")"
	}
	return s
}

func hbaRules(ctx context.Context, env *Env) ([]HBARule, string, error) {
	if env.YSQL != nil {
		rows, err := env.YSQL.Query(ctx, "", `
			SELECT line_number::text AS line, type,
			       COALESCE(array_to_string(database, ','), '') AS database,
			       COALESCE(array_to_string(user_name, ','), '') AS user_name,
			       COALESCE(address, '') AS address,
			       COALESCE(auth_method, '') AS auth_method,
			       COALESCE(error, '') AS error
			FROM pg_hba_file_rules ORDER BY line_number`)
		if err == nil {
			var out []HBARule
			for _, r := range rows {
				out = append(out, HBARule{Line: r["line"], Type: r["type"], Database: r["database"],
					User: r["user_name"], Address: r["address"], Method: r["auth_method"], Error: r["error"]})
			}
			return out, "pg_hba_file_rules", nil
		}
	}
	// Fall back to the ysql_hba.conf file written by the tserver.
	if s := env.Node.TServer; s != nil {
		dirs, _, _ := s.Flag("fs_data_dirs")
		for _, d := range strings.Split(dirs, ",") {
			d = strings.TrimSpace(d)
			if d == "" {
				continue
			}
			p := d + "/pg_data/ysql_hba.conf"
			if data, err := env.Node.Host.ReadFile(p); err == nil {
				return ParseHBA(string(data)), p, nil
			}
		}
	}
	if env.YSQLErr != nil {
		return nil, "", env.YSQLErr
	}
	return nil, "", fmt.Errorf("pg_hba_file_rules not readable (requires superuser) and ysql_hba.conf not found")
}

// ParseHBA parses pg_hba.conf text.
func ParseHBA(text string) []HBARule {
	var out []HBARule
	for i, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		r := HBARule{Line: fmt.Sprint(i + 1), Type: f[0], Database: f[1], User: f[2]}
		rest := f[3:]
		if r.Type != "local" {
			if len(rest) < 2 {
				continue
			}
			r.Address, rest = rest[0], rest[1:]
			// address + netmask form
			if len(rest) >= 2 && regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`).MatchString(rest[0]) {
				r.Address += "/" + rest[0]
				rest = rest[1:]
			}
		}
		r.Method = rest[0]
		out = append(out, r)
	}
	return out
}

func isYugabyteOnly(user string) bool {
	u := strings.Trim(strings.TrimSpace(user), "{}")
	return u == "yugabyte"
}

// 5.8
func checkHBAWeak(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	rules, src, err := hbaRules(ctx, env)
	if err != nil {
		return unavailable("HBA rules", err)
	}
	var bad, invalid, ev []string
	for _, r := range rules {
		ev = append(ev, r.String())
		m := strings.ToLower(r.Method)
		switch {
		case r.Error != "":
			invalid = append(invalid, r.String())
		case m == "md5" || m == "password":
			bad = append(bad, r.String())
		case m == "ident" && r.Type != "local":
			// ident over TCP trusts whatever the client's machine says.
			bad = append(bad, r.String())
		case m == "trust" && !(r.Type == "local" && isYugabyteOnly(r.User)):
			bad = append(bad, r.String())
		}
	}
	o := Outcome{Source: src, Evidence: ev}
	if len(bad) > 0 {
		o.State, o.Reason = bench.Fail, fmt.Sprintf("%d HBA rule(s) use trust/md5/password/ident: %s", len(bad), strings.Join(bad, "; "))
		return o
	}
	if len(invalid) > 0 {
		o.State, o.Reason = bench.Warn, fmt.Sprintf("%d HBA line(s) are invalid, so the server is not applying the file as written: %s", len(invalid), strings.Join(invalid, "; "))
		return o
	}
	o.State, o.Reason = bench.Pass, "No HBA rule uses a weak authentication method."
	return o
}

// 6.1
func checkHBALocal(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	rules, src, err := hbaRules(ctx, env)
	if err != nil {
		return unavailable("HBA rules", err)
	}
	var ev, bad []string
	for _, r := range rules {
		if r.Type != "local" {
			continue
		}
		ev = append(ev, r.String())
		m := strings.ToLower(r.Method)
		if (m == "trust" && !isYugabyteOnly(r.User)) || m == "password" || m == "md5" {
			bad = append(bad, r.String())
		}
	}
	o := Outcome{Source: src, Evidence: ev}
	switch {
	case len(bad) > 0:
		o.State, o.Reason = bench.Fail, "local (Unix socket) rules allow weak authentication: "+strings.Join(bad, "; ")
	case len(ev) == 0:
		o.State, o.Reason = bench.Info, "No 'local' HBA rules: Unix socket logins are rejected."
	default:
		o.State, o.Reason = bench.Info, "Review the 'local' HBA rules; peer/scram-sha-256/cert are expected."
	}
	return o
}

// 6.2
func checkHBAHost(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	rules, src, err := hbaRules(ctx, env)
	if err != nil {
		return unavailable("HBA rules", err)
	}
	var ev, bad, weak, plain []string
	// Rules are matched top down. A plain "host" rule also matches
	// connections without TLS, so it lets a client skip TLS unless an
	// earlier rule already rejects every non-TLS connection.
	noTLSRejected := false
	for _, r := range rules {
		if !strings.HasPrefix(r.Type, "host") {
			continue
		}
		ev = append(ev, r.String())
		m := strings.ToLower(r.Method)
		if r.Type == "hostnossl" && m == "reject" && hbaAll(r.Database) && hbaAll(r.User) && hbaAnyAddress(r.Address) {
			noTLSRejected = true
		}
		if (r.Type == "host" || r.Type == "hostnossl") && m != "reject" && !noTLSRejected {
			plain = append(plain, r.String())
		}
		switch m {
		case "trust", "password", "ident":
			bad = append(bad, r.String())
		case "md5":
			weak = append(weak, r.String())
		}
	}
	o := Outcome{Source: src, Evidence: ev}
	switch {
	case len(bad) > 0:
		o.State, o.Reason = bench.Fail, "TCP rules use trust/password/ident: "+strings.Join(bad, "; ")
	case len(weak) > 0:
		o.State, o.Reason = bench.Warn, "TCP rules use md5 (replace with scram-sha-256): "+strings.Join(weak, "; ")
	case len(plain) > 0:
		o.State, o.Reason = bench.Warn, fmt.Sprintf("%d TCP rule(s) accept logins without TLS (use hostssl, or put a 'hostnossl all all all reject' rule first): %s", len(plain), strings.Join(plain, "; "))
	default:
		o.State, o.Reason = bench.Info, "TCP HBA rules use strong methods; review addresses and roles against policy."
	}
	return o
}

func hbaAll(s string) bool { return strings.Trim(strings.TrimSpace(s), "{}") == "all" }

func hbaAnyAddress(a string) bool {
	switch strings.TrimSpace(a) {
	case "all", "0.0.0.0", "0.0.0.0/0", "::", "::/0":
		return true
	}
	return false
}

type paramRule struct {
	name string
	desc string
	ok   func(v string, p bench.Policy) bool
	// coveredBy names the control that already judges this setting. 7.1
	// shows such a setting and leaves the verdict to that control, so one
	// wrong setting is one failure and not two.
	coveredBy string
}

func covered(by string, r paramRule) paramRule {
	r.coveredBy = by
	return r
}

func eqRule(name, want string) paramRule {
	return paramRule{name: name, desc: want, ok: func(v string, _ bench.Policy) bool { return strings.EqualFold(strings.TrimSpace(v), want) }}
}

var runtimeRules = []paramRule{
	eqRule("ignore_system_indexes", "off"),
	eqRule("jit_debugging_support", "off"),
	eqRule("jit_profiling_support", "off"),
	covered("3.1.17", eqRule("log_connections", "on")),
	covered("3.1.18", eqRule("log_disconnections", "on")),
	eqRule("allow_system_table_mods", "off"),
	eqRule("logging_collector", "on"),
	covered("3.2", paramRule{name: "shared_preload_libraries", desc: "includes pgaudit", ok: func(v string, _ bench.Policy) bool {
		return contains(splitCSV(v), "pgaudit")
	}}),
	covered("5.9", eqRule("password_encryption", "scram-sha-256")),
	covered("7.3", eqRule("ssl", "on")),
	covered("3.1.20", eqRule("log_hostname", "off")),
	covered("3.1.21", paramRule{name: "log_line_prefix", desc: "includes required escapes", ok: func(v string, p bench.Policy) bool {
		return len(missingEscapes(v, p.Strings("log_line_prefix_escapes"))) == 0
	}}),
	covered("3.1.22", paramRule{name: "log_statement", desc: "ddl, mod or all", ok: func(v string, _ bench.Policy) bool {
		return contains([]string{"ddl", "mod", "all"}, strings.ToLower(v))
	}}),
	covered("3.1.19", paramRule{name: "log_error_verbosity", desc: "default or verbose", ok: func(v string, _ bench.Policy) bool {
		return contains([]string{"default", "verbose"}, strings.ToLower(v))
	}}),
	{name: "session_preload_libraries", desc: "empty", ok: func(v string, _ bench.Policy) bool { return strings.Trim(strings.TrimSpace(v), `'"`) == "" }},
	{name: "local_preload_libraries", desc: "empty", ok: func(v string, _ bench.Policy) bool { return strings.Trim(strings.TrimSpace(v), `'"`) == "" }},
}

// 7.1
func checkRuntimeParameters(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	names := []string{"ssl_ciphers", "log_min_duration_statement"}
	for _, r := range runtimeRules {
		names = append(names, r.name)
	}
	rows, err := env.YSQL.Query(ctx, "", `SELECT name, setting, context FROM pg_settings WHERE name = ANY($1) ORDER BY name`, names)
	if err != nil {
		return unavailable("pg_settings", err)
	}
	got := map[string]collect.Row{}
	for _, r := range rows {
		got[r["name"]] = r
	}
	var ev, bad []string
	elsewhere := 0
	for _, rule := range runtimeRules {
		r, ok := got[rule.name]
		if !ok {
			ev = append(ev, fmt.Sprintf("%s: not present in this release", rule.name))
			continue
		}
		status := "ok"
		switch match := rule.ok(r["setting"], env.Policy); {
		case match && rule.coveredBy != "":
			status = "ok (judged by " + rule.coveredBy + ")"
		case match:
		case rule.coveredBy != "":
			status = "MISMATCH, counted under " + rule.coveredBy
			elsewhere++
		default:
			status = "MISMATCH"
			bad = append(bad, fmt.Sprintf("%s=%q (required: %s)", rule.name, r["setting"], rule.desc))
		}
		ev = append(ev, fmt.Sprintf("%s [%s] = %q, required %s: %s", rule.name, r["context"], r["setting"], rule.desc, status))
	}
	for _, n := range []string{"ssl_ciphers", "log_min_duration_statement"} {
		if r, ok := got[n]; ok {
			ev = append(ev, fmt.Sprintf("%s [%s] = %q (review against policy)", n, r["context"], r["setting"]))
		}
	}
	if len(bad) > 0 {
		return fail(fmt.Sprintf("%d parameter(s) do not match: %s", len(bad), strings.Join(bad, "; ")), ev...)
	}
	if elsewhere > 0 {
		return pass(fmt.Sprintf("The parameters only this control judges match. %d other mismatch(es) are counted under their own controls; see the evidence.", elsewhere), ev...)
	}
	return pass("All security-relevant runtime parameters match the required values.", ev...)
}

// 7.3
func checkTLSClient(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	s := env.Node.TServer
	var ev, problems []string
	for _, f := range []struct{ name, want string }{
		{"use_client_to_server_encryption", "true"},
		{"allow_insecure_connections", "false"},
	} {
		v, src, _ := s.Flag(f.name)
		ev = append(ev, fmt.Sprintf("yb-tserver --%s=%s (%s)", f.name, v, src))
		if !strings.EqualFold(v, f.want) {
			problems = append(problems, fmt.Sprintf("--%s=%s (want %s)", f.name, v, f.want))
		}
	}
	if sslv, err := env.Setting(ctx, "ssl"); err == nil {
		ev = append(ev, "ysql ssl = "+sslv.Text)
		if !strings.EqualFold(sslv.Text, "on") {
			problems = append(problems, "YSQL ssl is off")
		}
	} else {
		ev = append(ev, "YSQL 'SHOW ssl' not checked: "+err.Error())
	}
	if minv, err := env.Setting(ctx, "ssl_min_protocol_version"); err == nil && minv.Text != "" {
		ev = append(ev, "ysql ssl_min_protocol_version = "+minv.Text)
		if v := strings.ToLower(minv.Text); v == "tlsv1" || v == "tlsv1.1" {
			problems = append(problems, "YSQL accepts "+minv.Text+" (ssl_min_protocol_version); require TLSv1.2 or later")
		}
	}
	if c, err := env.Setting(ctx, "ssl_ciphers"); err == nil && c.Text != "" {
		note := ""
		if weak := weakCipherTokens(c.Text); len(weak) > 0 {
			note = " (allows " + strings.Join(weak, ", ") + " suites; review against policy)"
		}
		ev = append(ev, "ysql ssl_ciphers = "+c.Text+note)
	}
	if p := oldProtocols(s); p != "" {
		problems = append(problems, "yb-tserver "+p)
	}
	tlsOn := len(problems) == 0
	dir, _, _ := s.Flag("certs_for_client_dir")
	if dir == "" {
		dir, _, _ = s.Flag("certs_dir")
	}
	var warns []string
	if tlsOn {
		cev, cproblems, cwarns := certFindings(env, []string{dir})
		ev, problems, warns = append(ev, cev...), append(problems, cproblems...), cwarns
	}
	switch {
	case !tlsOn:
		return fail("Client-to-server TLS is not enforced: "+strings.Join(problems, "; "), ev...)
	case len(problems) > 0:
		return fail("Client-to-server TLS is on, but: "+strings.Join(problems, "; "), ev...)
	case len(warns) > 0:
		return warn("Client-to-server TLS is on, but: "+strings.Join(warns, "; "), ev...)
	}
	return pass("Client-to-server TLS is enabled, insecure connections are refused and the certificates are valid.", ev...)
}

// 7.4
func checkPgcrypto(ctx context.Context, env *Env, _ *bench.Check) Outcome {
	if env.YSQL == nil {
		return unavailable("YSQL", env.YSQLErr)
	}
	var installed, missing, ev []string
	available := false
	errs, err := forEachDB(ctx, env, func(db string) error {
		rows, err := env.YSQL.Query(ctx, db, `SELECT default_version, COALESCE(installed_version, '') AS installed FROM pg_available_extensions WHERE name = 'pgcrypto'`)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		available = true
		if rows[0]["installed"] != "" {
			installed = append(installed, fmt.Sprintf("%s (%s)", db, rows[0]["installed"]))
		} else {
			missing = append(missing, db)
		}
		return nil
	})
	if err != nil {
		return unavailable("database list", err)
	}
	if len(installed) > 0 {
		ev = append(ev, "installed in: "+strings.Join(installed, ", "))
	}
	if len(missing) > 0 {
		ev = append(ev, "not installed in: "+strings.Join(missing, ", "))
	}
	for _, e := range errs {
		ev = append(ev, "error: "+e)
	}
	if !available {
		return warn("pgcrypto is not available in this installation; confirm data-at-rest encryption is provided another way.", ev...)
	}
	return info("pgcrypto is available. Confirm with the data owner which data requires encryption and that it (or encryption at rest) is in use.", ev...)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(strings.TrimSpace(x), strings.TrimSpace(s)) {
			return true
		}
	}
	return false
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.Trim(strings.TrimSpace(p), `'"`); p != "" {
			out = append(out, p)
		}
	}
	return out
}
