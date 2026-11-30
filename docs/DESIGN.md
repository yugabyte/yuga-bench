# yuga-bench design notes

## Goals

1. Check a YugabyteDB node against the current CIS YugabyteDB Benchmark (v2.0.0, June 2026).
2. Be as easy to deploy as kube-bench / linux-bench: one file, no runtime dependencies,
   runs on a hardened DB node, scriptable in CI.
3. Audit a single DB node. A universe is expected to be configured consistently, so one
   node's report represents the cluster; comparing nodes is out of scope.
4. Produce evidence an auditor can use, not just pass/fail.
5. Make the next benchmark revision a data change, not a rewrite.

## Why the v1 tool was replaced

The 2025 Python tool targeted CIS YugabyteDB 2.x Benchmark v1.0.0 and only talked to YSQL.
It never read gflags, server processes or OS state, so most controls that matter on a
YugabyteDB node (YCQL auth, `ysql_enable_auth`, node-to-node and client TLS, process owner,
umask, time sync, snapshot schedules) were reported as "manual verification required".
v2.0.0 of the benchmark also renumbered and rewrote most sections (for example 5.6–5.9 are new,
and 7.1 merges the old 7.2–7.6). Both content and implementation needed replacing.

## Language: Go

| | Go | Python |
|---|---|---|
| Deploy on a hardened DB VM | single static binary (`CGO_ENABLED=0`), ~15 MB | needs an interpreter, pip packages and usually libpq/psycopg2; often blocked |
| Cross-platform builds | `GOOS=linux GOARCH=arm64` from any machine | per-platform wheels |
| YugabyteDB drivers | `jackc/pgx` (YSQL), `yugabyte/gocql` (YCQL), both pure Go | psycopg2 (links libpq), cassandra-driver (optional C extensions) |
| Precedent | kube-bench, linux-bench, bench-common (Aqua), docker scanners | pgdsat is Perl, InSpec/MITRE SAF are Ruby |
| Contributor reach | Platform/SRE teams | DBAs |

The deciding factor is the deployment target: a binary that can be copied to a locked-down
database host and run without installing anything. Every tool we would be compared with in this
space (kube-bench, linux-bench) made the same choice. The DBA-friendliness argument for Python is
addressed differently: most checks are YAML, so adding or tuning one does not require Go.

## What other vendors do

| Tool | Language | Check definitions | Packaging | Outputs |
|---|---|---|---|---|
| [kube-bench](https://github.com/aquasecurity/kube-bench) (Aqua) | Go | YAML controls → groups → checks; `audit` + `tests{bin_op,test_items[{flag,compare{op,value}}]}` | static binary, deb/rpm, container, Kubernetes Job | text, JSON, JUnit, ASFF, PostgreSQL |
| [linux-bench](https://github.com/aquasecurity/linux-bench) (Aqua) | Go ([bench-common](https://github.com/aquasecurity/bench-common)) | YAML `definitions.yaml` with platform constraints | binary, deb/rpm | text, JSON |
| [docker-bench-security](https://github.com/docker/docker-bench-security) | POSIX shell | shell functions per check | clone and run | text, JSON log |
| [pgdsat](https://github.com/HexaCluster/pgdsat) (PostgreSQL, CIS 17) | Perl | hard-coded | `make install`, needs `psql` | HTML, text |
| [dev-sec/postgres-baseline](https://github.com/dev-sec/postgres-baseline), MITRE SAF PostgreSQL STIG profiles | Ruby (InSpec) | InSpec controls | InSpec profile | InSpec reporters, Heimdall |
| Oracle DBSAT | vendor tool | collector + report | zip | HTML, XLSX, JSON |
| CIS-CAT Pro Assessor | Java | XCCDF/OVAL | CIS SecureSuite members | HTML, CSV, XML, JSON |
| MongoDB, MySQL/MariaDB, Cassandra/DataStax | — | no vendor CIS checker found | — | — |

Takeaways applied here:

- **Schema**: copy kube-bench's (`id/text/type/audit/tests/remediation`, `bin_op`,
  `compare{op,value}`) so it is familiar. bench-common is lightly maintained, so we reuse the
  shape rather than depend on the library.
- **Version mapping**: kube-bench's `cfg/config.yaml` maps platform versions to benchmark
  directories; `cfg/config.yaml` here maps YugabyteDB series to `cis-X.Y`.
- **Typed collectors over shell audits**: kube-bench runs shell commands and greps output. A
  database checker gets more reliable answers from the database itself (catalog queries, the
  varz JSON API), so audits are typed (`setting`, `gflag`, `builtin`) instead of shell strings.
- **Outputs**: JSON (versioned schema), JUnit (CI), self-contained HTML (auditors, air-gapped
  hosts), CSV (spreadsheets). Not done yet, in order of value: Heimdall/OASIS JSON (MITRE SAF CLI
  converts it to XCCDF, CKL, ASFF, Splunk), ASFF for AWS Security Hub. SARIF is a poor fit
  (it expects file/line locations).
- **Few database vendors ship a checker at all.** Shipping one is a differentiator, and it
  is also what customers in regulated industries ask for during security reviews.

Unverified at the time of writing: whether CIS-CAT Pro has automated content for YugabyteDB,
and the language of Oracle DBSAT. CIS lists a "YugabyteDB 2.0.1" benchmark on its website; this
implementation follows the v2.0.0 PDF (2026-06-30) and should be diffed against 2.0.1 when
available.

## Architecture

```text
             +---------------------- collect ----------------------+
  /proc ---> | processes (yb-master, yb-tserver, yugabyted)         |
  flagfile ->| command-line + --flagfile flags                      |
  :7000/9000>| effective flags (/api/v1/varz), version, master API   |
  YSQL ----> | pgx (Unix socket first, then TCP)                    |
  YCQL ----> | yugabyte/gocql                                       |
  /etc ----> | passwd, group, sudoers, systemd units                |
             +-----------------------------------------------------+
                                   |
  cfg/cis-2.0/controls.yaml ---> checks.Run ---> []Result ---> report (text/json/junit/csv/html)
  cfg/cis-2.0/policy.yaml  ---/     (setting | gflag | builtin)
```

Design rules:

- **Effective values beat configured values.** Flags come from `/api/v1/varz` of the running
  server; command line/flagfile and compiled-in defaults are fallbacks, and the report says
  which source was used.
- **Never guess silently.** If evidence cannot be collected the check is `WARN` with the reason,
  never `PASS`.
- **Single DB node, read-only.** yuga-bench requires a local `yb-tserver` and no configuration is changed. The only writes are the report file.
  The only "active" actions are the default-credential login probes (5.2, 5.7), which follow the
  benchmark audit and can be disabled with `--no-probes`.
- **Testable without a cluster.** Host access goes through a relocatable root (`--host-root`)
  and a command runner; YSQL/YCQL are interfaces. Scenario tests run the full benchmark against
  a "hardened" and a "default install" fixture.

## Future work

- Heimdall JSON / XCCDF results output; ASFF.
- Encryption-at-rest evidence for 7.4 (`yb-admin is_encryption_enabled`).
- Diff the definitions against CIS YugabyteDB 2.0.1 when published.
