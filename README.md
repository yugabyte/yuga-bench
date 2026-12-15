# yuga-bench

**yuga-bench** checks a YugabyteDB DB node against the
[CIS YugabyteDB Benchmark](https://www.cisecurity.org/benchmark/yugabytedb) and writes a
report. It works like [kube-bench](https://github.com/aquasecurity/kube-bench) does for
Kubernetes: a single static binary you copy to the DB node and run there.

- Implements **all 54 recommendations of CIS YugabyteDB Benchmark v2.0.0** (30 automated, 24 manual).
- Reads the *running* configuration: server processes, effective gflags (`/api/v1/varz`),
  YSQL (`pg_settings`, catalogs, `pg_hba_file_rules`), YCQL (`system_auth`), the master API,
  `yb-admin`, and OS state (`/proc`, `/etc/passwd`, systemd units, sudoers, time sync).
- Reports as **text, JSON, JUnit XML, CSV or a self-contained HTML** file;
  `--exit-code` makes it a CI/CD or compliance gate.
- No runtime dependencies on the host: no Python, no `psql`, no libpq.
  Linux `amd64` and `arm64`; releases add `.deb` and `.rpm`, and `make image` builds a
  container image.

> v1 of this tool (Python, CIS YugabyteDB 2.x Benchmark v1.0.0) is in the git history
> before this rewrite. See [docs/DESIGN.md](docs/DESIGN.md) for why it was rewritten in Go.

A sample report generated from test data is in [docs/sample-report.html](docs/sample-report.html).

The HTML report is one file with no external assets. It has a search box, state filters and
expand/collapse buttons, and it prints: **Print** (or the browser's print to PDF) puts every
visible finding on the page expanded, with its evidence and remediation, and leaves the
on-screen controls off. Filter or search first to print only part of it, e.g. the failures.

To bring a node into compliance, see [yuga-hardening](yuga-hardening/README.md): it configures a
DB node so that yuga-bench passes, and CI proves it on every change.

## Quick start

Run it **on a DB node**: one node of the universe that runs `yb-tserver` (with or without a
co-located `yb-master`). It must run on the node itself, because about a third of the controls
read local state (`/proc`, flagfiles, `/etc`, systemd, the YSQL Unix socket, `yb-admin`).
See [Scope](#scope) for why one node is enough.

```bash
# 1. Install the binary on the DB node: see "Install" below.

# 2. Run as root (needed for sudoers and other users' /proc entries)
export YB_YSQL_PASSWORD='...'          # YSQL superuser password (or rely on local trust)
sudo -E yuga-bench

# 3. Produce an audit artefact
sudo -E yuga-bench --format html --output /var/tmp/yuga-bench-$(hostname).html
```

### Install

**Build from source.** No release has been published yet, so this is the way to get a binary
today. Build on any machine with Go 1.25 or newer (Linux or macOS); the DB node needs nothing
installed.

```bash
git clone https://github.com/yugabyte/yuga-bench.git && cd yuga-bench
make cross        # static binaries in dist/: yuga-bench_linux_amd64, yuga-bench_linux_arm64
scp dist/yuga-bench_linux_amd64 <db-node>:/tmp/yuga-bench
ssh <db-node> sudo install /tmp/yuga-bench /usr/local/bin/yuga-bench
```

Use `yuga-bench_linux_arm64` for an ARM node (`uname -m` prints `aarch64`). `make cross` also
builds [yuga-hardening](yuga-hardening/README.md) for both architectures.

**From a release.** Once the first `v*` tag is published, each release has the binaries as
`.tar.gz`, `.deb` and `.rpm` with a `checksums.txt`:

```bash
curl -fLO https://github.com/yugabyte/yuga-bench/releases/latest/download/yuga-bench_linux_amd64.tar.gz
tar xzf yuga-bench_linux_amd64.tar.gz && sudo install yuga-bench /usr/local/bin/
```

`-f` makes curl fail when there is no such release, instead of saving the error page as the
archive.

### Try it without a cluster

To see a report before touching a real node, run a single-node YugabyteDB container and audit
it. This works on Linux and macOS with Docker or Podman (replace `docker` with `podman`). On
an Apple Silicon Mac the container is ARM, so copy the `arm64` binary.

```bash
make cross
docker run -d --name yb yugabytedb/yugabyte:latest bin/yugabyted start --background=false
# wait about a minute for YSQL and YCQL to come up, then:
docker cp dist/yuga-bench_linux_arm64 yb:/tmp/yuga-bench      # or _amd64
docker exec yb /tmp/yuga-bench -v
docker exec yb /tmp/yuga-bench --format html --output /tmp/report.html
docker cp yb:/tmp/report.html report.html
```

A default install is not hardened, so expect roughly as many `FAIL` as `PASS`. The profiles in
`test/e2e/profiles/default/` record the result CI expects for each release family.

yuga-bench finds `yb-master` / `yb-tserver` processes itself, parses their command line and
`--flagfile`, and derives every endpoint from the flags (web UI, YSQL bind address and Unix
socket, YCQL bind address, master addresses, TLS certs). No configuration is needed for
YugabyteDB Anywhere, `yugabyted` or manual deployments.

### Credentials

| What | How | Needed for |
|---|---|---|
| YSQL | `--ysql-user` (default `yugabyte`) and `$YB_YSQL_PASSWORD`, `$PGPASSWORD` or `--ysql-password-file`. Without a password yuga-bench uses the local Unix socket, which works with the default `local all yugabyte trust` rule. | Sections 3, 4, 5.7–5.9, 6, 7. A superuser gives complete results (`pg_authid`, `pg_hba_file_rules`). |
| YCQL | `--ycql-user` and `$YB_YCQL_PASSWORD` or `--ycql-password-file` | 5.3, 5.4 when YCQL auth is on |
| Web UI | Derived from flags; `--web-ca` or `--web-insecure-skip-verify` for HTTPS UIs | gflags, version, 1.3 |

Passwords are never accepted on the command line and never written to reports.

**Default-credential probes.** 5.2 and 5.7 follow the benchmark audit literally: they try to
log in as `cassandra/cassandra` (YCQL) and `yugabyte/yugabyte` (YSQL). Use `--no-probes` if
failed logins would trigger alerts or lockouts.

### Results

| State | Meaning |
|---|---|
| `PASS` | The control is satisfied. |
| `FAIL` | The control is not satisfied (automated controls, or manual ones with an explicit pass/fail criterion such as a default password that works). |
| `WARN` | Needs review: a manual control with findings, or evidence that could not be collected (the reason says why). |
| `INFO` | Evidence collected for a manual control; a person must confirm it against policy. |
| `SKIP` | Not applicable to this deployment (e.g. YCQL checks when YCQL is disabled with `--start_cql_proxy=false`). |

The *automated compliance* score is the share of CIS "Automated" controls that `PASS`.
Manual controls are not in the score, even when they `FAIL` (a default password that still
works is a manual control). The summary therefore shows them next to it, and the HTML report
lists the manual controls that fail:

```text
Automated (scored) compliance: 62.1%
  Automated controls: 18 of 29 PASS (11 FAIL, 0 WARN)
  Manual controls, not in the score: 3 PASS, 9 FAIL, 9 to review
Every control with a verdict, automated and manual: 21 of 41 PASS (51.2%)
```

The last line is a second number, not a CIS one: of every control that ended in `PASS` or
`FAIL`, automated or manual, the share that passed. A default password that still works lowers
it, and does not lower the CIS score.

JSON has the same counts as `totals.automated`, `totals.manual` and `totals.decided`.

A Level 2 run (the default) also reports the Level 1 profile on its own, so one report answers
both. Profiles are cumulative, as in the benchmark: Level 2 includes every Level 1 control.

```text
== By CIS profile ==
Level 1              44 checks: 19 PASS, 15 FAIL, 0 WARN, 6 INFO, 4 SKIP; automated compliance 61.5%
Level 2 (L1-L2)      54 checks: 21 PASS, 20 FAIL, 1 WARN, 8 INFO, 4 SKIP; automated compliance 62.1%
```

The text and HTML reports show this breakdown; JSON has it as `totals.profiles`.

### Useful flags

```text
--level 1|2               CIS profile (default 2 = Level 1 + Level 2)
--check 3.1,5.6           only these sections/checks      --skip 8.1
--skip-manual             only scored (automated) controls
--format text|json|junit|csv|html   --output FILE         -v (show evidence)
--exit-code 2             exit 2 if any check FAILs       --fail-on-warn
--baseline FILE           show what changed since an earlier JSON report
--fail-on-regression      exit non-zero if a check is worse than in --baseline
--policy FILE             organisation policy overrides (see below)
--config-dir DIR          use edited benchmark definitions without rebuilding
--host-root /host         read a host filesystem mounted into a container
--no-probes               no default-credential login attempts
--no-extras               leave out the checks beyond the CIS benchmark (group X)
--skip-ysql / --skip-ycql
```

Subcommands: `yuga-bench list` (all checks and how each is audited),
`yuga-bench policy` (default policy), `yuga-bench version`.

## Comparing with an earlier run

Keep the JSON report of a scan and pass it to the next one as `--baseline`. The report then
shows which controls got worse and which got better:

```bash
sudo -E yuga-bench --format json --output /var/lib/yuga-bench/last.json   # first scan
sudo -E yuga-bench --baseline /var/lib/yuga-bench/last.json               # later scans
```

```text
== Changes since 2026-12-03 13:26 UTC ==
Baseline: /var/lib/yuga-bench/last.json (PASS 23, FAIL 23, WARN 1, INFO 7, SKIP 0; automated compliance 60.0%)
1 regressed, 2 improved, 51 unchanged
  regressed 5.6     PASS -> FAIL Ensure ysql_enable_auth is set to true
  improved  3.1.17  FAIL -> PASS Ensure 'log_connections' is enabled
  improved  3.1.18  FAIL -> PASS Ensure 'log_disconnections' is enabled
```

- States are ordered `PASS`, `INFO`, `WARN`, `FAIL`. A control that moves towards `FAIL` has
  *regressed*, one that moves towards `PASS` has *improved*. A change to or from `SKIP` is
  listed as *changed*; controls only one of the two scans ran are *new* or *removed*.
- The HTML report marks each changed control ("was FAIL") and can show only those. JSON has
  the comparison as `comparison`, and `previous` on each changed result.
- `--fail-on-regression` exits non-zero when any control regressed (with the `--exit-code`
  value, or 1). Use it without `--exit-code` to gate on "no worse than last time" on a node
  that does not pass everything yet.
- A change only says something about the node when both scans judged the same node by the
  same rules. The report warns when the baseline is from another node, benchmark, profile
  level or [policy](#organisation-policy).

## Organisation policy

Many recommendations say "per your organization's policy". Those values live in a policy
file instead of being hard-coded. `yuga-bench policy` prints the defaults (which follow the
benchmark's recommended values). Override only what differs:

```yaml
# /etc/yuga-bench/policy.yaml
log_destinations: [stderr, syslog]
ysql_admin_roles: [postgres, yugabyte, yb_superuser, dba_admin]
security_definer_allowlist: [audit.write_event]
ycql_allowed_bind_addresses: [10.20.0.11]
```

See [examples/policy.example.yaml](examples/policy.example.yaml). Unknown keys are rejected so
a typo cannot silently fall back to a default.

Every report records the policy it was judged against, so two reports can be compared knowing
whether they applied the same rules: the file, its SHA-256, and each key whose value differs
from the default (JSON: `metadata.policy`). A `--config-dir` is recorded too.

```text
Policy: /etc/yuga-bench/policy.yaml (sha256 f8655a380c19), 2 overrides
  log_destinations: [stderr, syslog] (default: [stderr])
  ysql_admin_roles: [postgres, yugabyte, yb_superuser, dba_admin] (default: [postgres, yugabyte, yb_superuser])
```

The values of `ycql_default_credentials` and `ysql_default_credentials` are passwords, so a
report only says that they were changed.

## Scope

yuga-bench audits **one DB node**: a node running `yb-tserver`. It refuses to run on a node
without one (a dedicated-master node, or a host with no YugabyteDB processes).

It takes the yb-master and yb-tserver it finds in the process list. If it finds more than one
of either (several nodes on one host, or a container that shares the host's process namespace
while other YugabyteDB containers run), it audits the first of each and prints a warning,
because that master and tserver need not belong to the same node. `yuga-hardening` refuses to
run in that situation.

A YugabyteDB universe is expected to have a **consistent configuration on every node**:
the same gflags, YSQL settings, HBA rules, TLS setup and OS hardening, as YugabyteDB Anywhere
or any templated deployment produces. One DB node's report therefore stands for the cluster:

- **Cluster-wide by nature** (same answer from any node): 1.3 cluster health, 1.5 version,
  4.x YSQL privileges and RLS, 5.2–5.4 YCQL roles, 5.7–5.9, 6.x HBA, 7.4, 8.1 snapshot schedules.
- **Read from this node, assumed identical on the others**: gflags and YSQL settings
  (3.x, 5.1, 5.5, 5.6, 7.1–7.3), OS state (1.2, 1.4, 1.6, 1.7, 2.1, 4.1). For 7.2, a co-located
  `yb-master` is checked too; remote masters are assumed to use the same TLS flags.

If nodes might have drifted apart, that is a configuration-management problem to fix first;
yuga-bench does not compare nodes.

## Running in a container

The image is not published to a registry; build it with `make image`, which tags it
`yugabyte/yuga-bench:<version>` (set `IMAGE` or `VERSION` to change that). Then, with the host
filesystem mounted read-only, on the DB node:

```bash
docker run --rm --net=host --pid=host -u 0 -v /:/host:ro \
  -e YB_YSQL_PASSWORD yugabyte/yuga-bench:<version> --host-root /host
```

Commands such as `timedatectl` and `yb-admin` only run when yuga-bench runs in the host
namespace; with `--host-root` those checks fall back to file/process evidence.

## Coverage (CIS YugabyteDB Benchmark v2.0.0)

| ID | Level | CIS status | Audit source | Recommendation |
|---|---|---|---|---|
| 1.1 | L1 | manual | `package_source` | Ensure packages are obtained from authorized repositories |
| 1.2 | L1 | manual | `systemd_enabled` | Ensure systemd Service Files Are Enabled |
| 1.3 | L1 | automated | `cluster_health` | Ensure Data Cluster Initialized Successfully |
| 1.4 | L2 | manual | `yb_user_group` | Ensure a separate user and group exist for YugabyteDB |
| 1.5 | L2 | automated | `supported_version` | Ensure latest version of YugabyteDB is installed |
| 1.6 | L2 | automated | `non_root_process` | Ensure the YugabyteDB service is run as a non-root user |
| 1.7 | L2 | manual | `time_sync` | Ensure clocks are synchronized on all nodes |
| 2.1 | L1 | manual | `process_umask` | Ensure the file permissions mask is correct |
| 3.1.1 | L1 | automated | `ysql:log_destination` | Ensure the log destinations are set correctly |
| 3.1.2 | L1 | automated | `ysql:log_filename` | Ensure the filename pattern for log files is set correctly |
| 3.1.3 | L1 | automated | `log_file_mode` | Ensure the log file permissions are set correctly |
| 3.1.4 | L1 | automated | `ysql:log_truncate_on_rotation` | Ensure 'log_truncate_on_rotation' is enabled |
| 3.1.5 | L1 | automated | `ysql:log_rotation_age` | Ensure the maximum log file lifetime is set correctly |
| 3.1.6 | L1 | automated | `ysql:log_rotation_size` | Ensure the maximum log file size is set correctly |
| 3.1.7 | L1 | manual | `ysql:syslog_facility` | Ensure the correct syslog facility is selected |
| 3.1.8 | L1 | manual | `ysql:syslog_sequence_numbers` | Ensure syslog messages are not suppressed |
| 3.1.9 | L1 | manual | `ysql:syslog_split_messages` | Ensure syslog messages are not lost due to size |
| 3.1.10 | L1 | automated | `ysql:syslog_ident` | Ensure the program name for YugabyteDB syslog messages is correct |
| 3.1.11 | L1 | automated | `ysql:log_min_messages` | Ensure the correct messages are written to the server log |
| 3.1.12 | L1 | automated | `ysql:log_min_error_statement` | Ensure the correct YSQL statements generating errors are recorded |
| 3.1.13 | L1 | automated | `ysql:debug_print_parse` | Ensure 'debug_print_parse' is disabled |
| 3.1.14 | L1 | automated | `ysql:debug_print_rewritten` | Ensure 'debug_print_rewritten' is disabled |
| 3.1.15 | L1 | automated | `ysql:debug_print_plan` | Ensure 'debug_print_plan' is disabled |
| 3.1.16 | L1 | automated | `ysql:debug_pretty_print` | Ensure 'debug_pretty_print' is enabled |
| 3.1.17 | L1 | automated | `ysql:log_connections` | Ensure 'log_connections' is enabled |
| 3.1.18 | L1 | automated | `ysql:log_disconnections` | Ensure 'log_disconnections' is enabled |
| 3.1.19 | L1 | automated | `ysql:log_error_verbosity` | Ensure 'log_error_verbosity' is set correctly |
| 3.1.20 | L1 | automated | `ysql:log_hostname` | Ensure 'log_hostname' is set correctly |
| 3.1.21 | L1 | automated | `log_line_prefix` | Ensure 'log_line_prefix' is set correctly |
| 3.1.22 | L1 | automated | `ysql:log_statement` | Ensure 'log_statement' is set correctly |
| 3.1.23 | L1 | automated | `ysql:log_timezone` | Ensure 'log_timezone' is set correctly |
| 3.2 | L1 | automated | `pgaudit` | Ensure the YugabyteDB Audit Extension (pgAudit) is enabled |
| 3.3 | L2 | manual | `ycql_audit` | Ensure that auditing is enabled for YCQL |
| 4.1 | L1 | manual | `sudo_config` | Ensure sudo is configured correctly |
| 4.2 | L1 | manual | `admin_privileges` | Ensure excessive administrative privileges are revoked |
| 4.3 | L1 | automated | `security_definer` | Ensure excessive function privileges are revoked |
| 4.4 | L1 | manual | `dml_privileges` | Ensure excessive DML privileges are revoked |
| 4.5 | L1 | manual | `rls` | Ensure Row Level Security (RLS) is configured correctly |
| 5.1 | L2 | automated | `gflag:tserver:use_cassandra_authentication` | Ensure that authentication is enabled for YCQL interface of the YugabyteDB |
| 5.2 | L2 | manual | `ycql_default_password` | Ensure that the default password changed for the cassandra role |
| 5.3 | L2 | manual | `ycql_superusers` | Ensure the cassandra and superuser roles are separate |
| 5.4 | L2 | manual | `ycql_roles` | Ensure there are no unnecessary roles or excessive privileges |
| 5.5 | L2 | manual | `ycql_bind_address` | Ensure that YCQL only listens for network connections on authorized interfaces |
| 5.6 | L1 | automated | `gflag:tserver:ysql_enable_auth` | Ensure ysql_enable_auth is set to true |
| 5.7 | L1 | manual | `ysql_default_password` | Ensure the default password is changed for the yugabyte superuser |
| 5.8 | L1 | manual | `hba_weak_methods` | Ensure HBA configuration prohibits weak authentication methods |
| 5.9 | L1 | automated | `password_encryption` | Ensure password_encryption is set to scram-sha-256 |
| 6.1 | L1 | manual | `hba_local` | Ensure login via "local" UNIX Domain Socket is configured correctly |
| 6.2 | L1 | manual | `hba_host` | Ensure login via "host" TCP/IP Socket is configured correctly |
| 7.1 | L1 | manual | `runtime_parameters` | Ensure security-relevant runtime GFlags are configured correctly |
| 7.2 | L1 | automated | `tls_node_to_node` | Ensure TLS is enabled and configured correctly: server to server |
| 7.3 | L1 | automated | `tls_client_to_server` | Ensure TLS is enabled and configured correctly: client to server |
| 7.4 | L1 | manual | `pgcrypto` | Ensure the pgcrypto extension is installed and configured correctly |
| 8.1 | L1 | manual | `backups` | Ensure base backups are configured and functional |

`ysql:<name>` = YSQL run-time parameter, `gflag:<server>:<name>` = effective server flag,
anything else = a Go check in [internal/checks](internal/checks).

### Interpretation notes

Where the benchmark text is ambiguous or inconsistent, yuga-bench makes the choice below and
records it in the report's *Note* field.

- **3.1.19 vs 7.1** — 3.1.19 requires `log_error_verbosity = verbose`; 7.1 accepts `default`
  or `verbose`. 3.1.19 is applied by default (policy key `log_error_verbosity`).
- **3.1.21 vs 7.1** — the required `log_line_prefix` is shown with `: ` in 3.1.21 and `; `
  in 7.1. yuga-bench checks the required escapes (`%m %p %l %d %u %a %h`) and ignores separators.
- **7.2** — the audit step shows `SHOW ssl`, which reflects client-to-server TLS (7.3).
  yuga-bench checks the server-to-server flags from the remediation
  (`use_node_to_node_encryption=true`, `allow_insecure_connections=false`) on masters and tservers.
- **1.5** — "latest version" is evaluated as "a supported stable series" using
  [cfg/releases.yaml](cfg/releases.yaml) (from the YugabyteDB release page). Where that file
  records the latest patch of the series, a node behind it gets a WARN. The file is only as
  current as its `updated` date; keep it current.
- **1.2 / 1.7** — a container has no systemd and uses its host's clock. When the node is a
  container and no unit or time daemon is visible, 1.2 is INFO (the runtime or orchestrator
  restarts the servers) and 1.7 is a WARN to check the host, not a FAIL the node cannot fix.
  A daemon that is visible, as with a shared process namespace, is judged as usual.
- **1.3** — under-replicated tablets give a WARN, not a FAIL: they are normal for a short time
  after a node restarts.
- **3.1.3** — the setting only applies to new files, so log files the logging collector already
  wrote (the `log_filename` prefix, in `log_directory`) are checked too; one that is more open
  than the allowed modes fails. Other files in that directory, such as yb-tserver's own logs,
  are not part of this control; X.3 covers access to the directory.
- **3.3** — auditing that is on but narrowed by a `ycql_audit_included_*` or
  `ycql_audit_excluded_*` flag gives a WARN. The default exclusion of the system keyspaces
  does not.
- **3.1.7 – 3.1.10** — the four syslog settings have no effect unless `log_destination`
  includes `syslog`. When it does not, they are SKIP, so the default `syslog_ident` no longer
  lowers the score of a node that never writes to syslog. This departs from a literal reading
  of the benchmark; the `when:` line on each check in `controls.yaml` is what does it.
- **3.1.10** — the benchmark gives no single correct `syslog_ident`; the generic default
  `postgres` fails (policy keys `syslog_ident_disallowed`, `syslog_ident_regex`).
- **4.3** — functions owned by extensions are excluded; approved functions go in
  `security_definer_allowlist`.
- **4.2** — a role that is a member of a superuser role, or of `pg_execute_server_program`,
  `pg_read_server_files` or `pg_write_server_files`, is treated like a role with an
  administrative attribute, whether the membership is direct or through another role.
- **4.4** — column-level grants and default privileges for future tables are read as well as
  table grants; any of them given to `PUBLIC` fails.
- **4.5** — a table with RLS enabled and no policy gives a WARN: every role except the owner
  sees no rows, which usually means the policies were never created.
- **5.8** — `ident` on a TCP rule fails, like `md5` and `password`. A line the server could not
  parse gives a WARN.
- **5.7** — besides the `yugabyte` default, any login role whose password is its own name fails.
  A login superuser with no password is listed as evidence only: password logins are refused
  for it, so it is safe as long as no `trust` or `peer` rule matches.
- **5.9** — the setting alone is not enough: a role that still has an MD5 hash in `pg_authid`
  fails the control until its password is reset.
- **6.2** — a plain `host` rule also matches connections without TLS, so it gives a WARN unless
  an earlier `hostnossl all all all reject` rule comes first.
- **7.1** — nine of the sixteen settings the benchmark lists here are also controls of their
  own (3.1.17 – 3.1.22, 3.2, 5.9, 7.3). 7.1 shows all sixteen and judges the seven that no
  other control covers, so one wrong setting is one failure and not two.
- **7.2 / 7.3** — besides the flags: an expired certificate or a private key readable by group
  or others fails; a certificate within `tls_cert_expiry_warn_days` (30) of expiry, or a
  certificate directory yuga-bench cannot read, gives a WARN; TLS older than 1.2 fails.
  `ssl_ciphers` is shown for review and never changes the result, because the benchmark sets
  no value for it and the server default includes `MEDIUM` and `3DES`.
- **8.1** — only snapshot schedules visible through `yb-admin` are evaluated. Backups taken by
  YugabyteDB Anywhere to external storage need a documented exception. Every database and YCQL
  keyspace must have its own schedule; one schedule does not cover the rest of the cluster.
  `postgres`, `system_platform` and the templates are exempt by default (policy key
  `backup_exempt_namespaces`). A schedule whose newest snapshot is older than twice its
  interval fails: the schedule exists but snapshots have stopped. Snapshot times are read in
  the node's time zone.

## Beyond the CIS benchmark (group X)

The benchmark has no recommendation for some risks that matter on a real node. yuga-bench
checks eleven of them in a group of their own, `X`, defined in
[cfg/cis-2.0/extras.yaml](cfg/cis-2.0/extras.yaml):

| ID | Type | What it checks |
|---|---|---|
| X.1 | manual | The yb-master and yb-tserver web UIs, the YSQL and YCQL metrics endpoints (13000, 12000) and the yugabyted UI (15433) are not open to the network. They serve plain HTTP with no login unless configured otherwise, even when TLS is on for the database. The metrics and yugabyted ports are reported at the addresses they really listen on. A firewall is invisible to yuga-bench, so an open binding is a `WARN` to confirm. |
| X.2 | manual | Cluster-wide encryption at rest (`yb-admin is_encryption_enabled`). Volume encryption by the platform is invisible to yuga-bench, so "off" is a `WARN` to confirm. |
| X.3 | automated | Data and WAL directories give no access to other OS users. CIS 2.1 checks the umask, which does not change files written before it was tightened. |
| X.4 | automated | Server-to-server connections require a client certificate (`node_to_node_encryption_use_client_certificates`). With encryption alone the server accepts any client, so anyone who can reach ports 7100 and 9100 with the public CA certificate can run `yb-admin`. |
| X.5 | automated | No CA private key in the certificate directories. A node needs its own key and the CA certificate, not the key that can sign certificates for every node. `WARN` when the key is where `yuga-hardening` keeps it: closed to the database user, still on the node. |
| X.6 | manual | Password logins are protected against guessing: login profiles lock an account after failed attempts, and `passwordcheck` refuses weak passwords. With LDAP or certificate logins that system does this, so a gap is a `WARN` to confirm. |
| X.7 | automated | `PUBLIC` cannot create objects in the `public` schema. Releases based on PostgreSQL 11 allow it by default. |
| X.8 | manual | Core dumps of the server processes are off (core file size limit 0). A core file holds table data, passwords and keys in clear. Keeping core files on a restricted path is a valid choice, so a non-zero limit is a `WARN` to confirm. |
| X.9 | manual | `PUBLIC` cannot connect to every database. PostgreSQL grants `CONNECT` on each new database, so a role made for one application can log in to the others. `postgres` and `system_platform` are not judged. |
| X.10 | manual | Login roles have a connection limit, and their passwords expire. Superusers and the server's own `yb_`/`pg_` roles are not judged for the limit. A `WARN` to accept where another system rotates passwords or a pooler caps connections. |
| X.11 | manual | YSQL sessions cannot read or write files on the node (`ysql_disable_server_file_access`). With the default, a stolen superuser password also exposes the node's files. |

These checks are kept apart from the benchmark on purpose:

- They are not in the CIS totals, the compliance score, the profiles, or the second number
  above, and they never trigger `--exit-code`.
- JSON lists them under `extras`, with counts in `totals.extras`; `results` stays the 54 CIS
  recommendations. The text and HTML reports show them as a last group.
- CSV and JUnit output leave them out, and `--baseline` does not compare them.
- `--check X`, `--skip X.2` and `--skip-manual` apply to them; the profile level does not.
  `--no-extras` turns them off.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to set up, what a pull request needs, and how to
report a security issue ([SECURITY.md](SECURITY.md)).

```bash
make test        # unit + scenario tests with -race (fake /proc, fake web UI, fake YSQL/YCQL)
make lint        # golangci-lint (.golangci.yml) for linux and darwin
make vuln        # govulncheck
make osv         # OSV-Scanner on go.mod
make secrets     # gitleaks over the git history
make tidy        # go.mod/go.sum are tidy
make build       # bin/yuga-bench, bin/yuga-hardening
make cross       # static linux/amd64 + linux/arm64 binaries in dist/
```

Releases (`v*` tags) are built with goreleaser after a govulncheck pass. CI and releases use the
newest patched Go (`go-version: stable`); `go.mod`'s `go` line is only the minimum version.

### Checks on every PR

[ci.yml](.github/workflows/ci.yml) runs these:

| Check | What fails it |
|---|---|
| `test` | `go mod tidy -diff`, unit tests with `-race`, the linux/amd64 and arm64 builds |
| `lint (linux, darwin)` | golangci-lint: the standard linters plus gosec, bodyclose, nilerr, misspell, unconvert |
| `vuln` | govulncheck: a known vulnerability the code reaches, in a dependency or the standard library |
| `osv` | OSV-Scanner: a known vulnerability in any module in `go.mod`, reachable or not |
| `secrets` | gitleaks: a secret anywhere in the git history; reviewed false positives are in [.gitleaksignore](.gitleaksignore) |
| `actionlint` | workflow errors, and shellcheck on every `run:` block |
| `package` | `goreleaser check` and a snapshot release (archives, deb, rpm), the container image build |
| `e2e`, `consistency`, `hardened` | see below |
| `ci-ok` | any job above that did not succeed; required to merge |
| `agentk-review` ([agentk.yml](.github/workflows/agentk.yml)) | no automated code review of the PR's latest commit yet. Not required to merge. To ask for a review, comment `/agentk review` |

Every tool here is open source: golangci-lint (GPL-3.0) with gosec (Apache-2.0) as the static
analyser, govulncheck (BSD-3-Clause), OSV-Scanner (Apache-2.0), gitleaks (MIT), actionlint (MIT)
with shellcheck (GPL-3.0), and goreleaser OSS (MIT). Keep it that way. Actions are pinned to
commit SHAs. Dependabot ([dependabot.yml](.github/dependabot.yml)) proposes weekly updates for
Go modules, the actions and the Dockerfile base images.

### End-to-end CI against real releases

[.github/workflows/ci.yml](.github/workflows/ci.yml) runs on every PR, on `master`, nightly and
on demand. Its end-to-end jobs:

1. **resolve** finds the newest Docker Hub image of each series in `YB_SERIES`
   (`2025.2 2026.1 2026.2`). A series with no published image yet is skipped with a notice and
   is picked up automatically once it ships.
2. **e2e (series)** starts a stock `yugabyted` container and runs yuga-bench inside it. The
   job fails if yuga-bench exits non-zero, a result is missing, YSQL/YCQL were not reached, the
   version is not detected, or any check could not collect its evidence (`test/e2e verify`).
   It then compares the run with the default profile of its release family (`test/e2e check`).
3. **consistency** fails if a control FAILs on one release series but not another. The only
   accepted differences are between release families whose default profiles disagree.
4. **hardened (series)** starts a stock container, runs
   [`yuga-hardening apply --yes`](yuga-hardening/README.md), then runs yuga-bench. The job fails
   unless **no control FAILs and every automated control PASSes** (`test/e2e assert`), and the
   results must match the hardened profile in `test/e2e/profiles/hardened/`.

**Default profiles** (`test/e2e/profiles/default/`) record the expected result of every control on a default single-node
`yugabyted` install, one per release family, computed from repeated CI runs (all runs agreed):

| Profile | Applies to | PASS | FAIL | Notes |
|---|---|---|---|---|
| [yugabyted-default-2025.yaml](test/e2e/profiles/default/yugabyted-default-2025.yaml) | 2025.x | 22 | 24 | servers run as root in the 2025.2 image (1.6 FAIL) |
| [yugabyted-default-2026.yaml](test/e2e/profiles/default/yugabyted-default-2026.yaml) | 2026.x | 23 | 23 | servers run as non-root `yugabyte` (1.6 PASS) |

A new series in a family (e.g. 2026.2) must match that family's profile, so a regression in
the default posture fails CI. When a check or a YugabyteDB default changes on purpose,
regenerate the profile from a run's artifacts and review the diff:

```bash
gh run download <run-id> -p 'e2e-*' -D reports
go run ./test/e2e profile -applies-to 2026 -o test/e2e/profiles/default/yugabyted-default-2026.yaml reports/*/report.json
```

A new release family (2027) needs a new profile before CI passes for it.

**Hardened profiles** (`test/e2e/profiles/hardened/`) record the result after `yuga-hardening apply`.
Three CI runs gave identical results on 2025.2 and 2026.1: **45 PASS, 0 FAIL, 100% automated
compliance**. The 2 WARN and 7 INFO left are manual review items:

- 1.2: no systemd in the container.
- 1.7: sync status can't be confirmed from inside a container.
- 1.1, 4.1, 4.5, 5.4, 6.1, 6.2 and 7.4: decisions for the operator.

### Layout

```text
cmd/yuga-bench/        main
cfg/                   embedded benchmark definitions (kube-bench style)
  config.yaml          YugabyteDB version -> benchmark mapping
  releases.yaml        release support timeline (check 1.5)
  cis-2.0/controls.yaml  checks: id, title, level, type, audit source, tests, remediation
  cis-2.0/policy.yaml    default organisation policy
  cis-2.0/extras.yaml    checks beyond the benchmark (group X), never scored
internal/bench         model, YAML loader, test operators, policy, report types
internal/collect       process/gflag discovery, YSQL (pgx), YCQL (yugabyte/gocql), OS facts
internal/checks        runner + builtin checks
internal/report        text, JSON, JUnit, CSV, HTML
internal/e2e, test/e2e CI harness: image resolution, run verification, consistency, profiles
```

### Adding or changing a check

A check that compares one setting or flag needs only YAML:

```yaml
- id: "3.1.17"
  text: Ensure 'log_connections' is enabled
  type: automated
  level: 1
  targets: [tserver]
  audit: {setting: log_connections}     # or: gflag: {server: tserver, name: ysql_enable_auth}
  tests:
    test_items:
      - compare: {op: eq, value: "on"}  # eq noteq in notin has nothave regex gt gte lt lte
  remediation: Set --ysql_pg_conf_csv="log_connections='on'".
```

Anything else is a Go function registered with `register("name", fn)` in
`internal/checks` and referenced as `audit: {builtin: name}`. A new CIS benchmark version is a
new `cfg/cis-X.Y/` directory plus an entry in `cfg/config.yaml`.

## A note on CIS content

CIS terms of use do not allow redistributing benchmark documents. This repository contains
recommendation numbers and titles (as kube-bench does) and short paraphrased audit and
remediation text, not the benchmark prose. Get the authoritative PDF from CIS WorkBench.

## Support

Report issues at https://github.com/yugabyte/yuga-bench/issues. Questions:
[YugabyteDB community Slack](https://communityinviter.com/apps/yugabyte-db/register) or the
[forum](https://forum.yugabyte.com).

## License

Apache License 2.0, see [LICENSE](LICENSE).
