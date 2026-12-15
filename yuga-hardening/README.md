# yuga-hardening

`yuga-hardening` configures a YugabyteDB DB node so that it meets the CIS YugabyteDB Benchmark
v2.0.0. After `yuga-hardening apply`, [yuga-bench](../README.md) reports no FAIL and every
automated control PASSes. CI checks this on every change against the newest 2025.2 and 2026.x
images (job `hardened`).

> It changes passwords, turns on TLS and authentication, and restarts the database.
> Run `plan` first, have a backup, and apply it to one node at a time.

## Usage

```bash
# On the DB node (the one running yb-tserver), as root:
sudo yuga-hardening plan                    # what will change, per CIS control
sudo yuga-hardening plan --out /tmp/flags   # also write the hardening flagfiles for review
sudo yuga-hardening apply --yes             # apply and restart

# Then verify with the policy file and YCQL admin it wrote:
sudo bash -c 'set -a; . /home/yugabyte/var/hardening/credentials.env; set +a
  YB_YCQL_PASSWORD=$YCQL_PASSWORD yuga-bench --ycql-user $YCQL_USER \
  --policy /home/yugabyte/var/hardening/yuga-bench-policy.yaml'
```

## What it does

| Step | CIS controls | Action |
|---|---|---|
| `os-user` | 1.4, 1.6 | Ensure a dedicated `yugabyte` group and user (non-root, user in group). |
| `time-sync` | 1.7 | If no time daemon runs, install chrony and start it. |
| `tls` | 7.2, 7.3 | Use the certificates in `--certs-dir`, or create a private CA and a node certificate (RSA, YugabyteDB file names). |
| `ysql-accounts` | 5.7, 3.2, 7.4 | Random password for the `yugabyte` role, sent as a SCRAM-SHA-256 hash with statement and audit logging off for the session. Creates the `pgaudit` and `pgcrypto` extensions. |
| `ycql-accounts` | 5.2, 5.3 | Create a YCQL superuser (`ycql_admin`). Give `cassandra` a random password and set `SUPERUSER = false`, `LOGIN = false`. |
| `flags` | 3.1.x, 3.2, 3.3, 5.1, 5.6, 5.8, 5.9, 6.2, 7.1–7.3 | Write `master.hardening.flags` and `tserver.hardening.flags`: auth, YCQL audit, node-to-node and client TLS, `allow_insecure_connections=false`, `ysql_auth_method=scram-sha-256`, HBA `hostssl … scram-sha-256` and `hostnossl … reject`, and every 3.1.x logging setting plus pgAudit in `ysql_pg_conf_csv`. |
| `ownership` | 1.6, X.3 | Remove access for other OS users from the data and WAL directories (files written before the umask was tightened stay world-readable otherwise). Give the OS user ownership of the data and state directories, and of `<install>/openssl-config`, which yugabyted's `post_install.sh` writes on every start (yugabyted). |
| `restart` | 1.2, 1.6, 2.1 | yugabyted: `yugabyted start --secure --background false`, passing the flagfiles. With systemd, it installs and enables `/etc/systemd/system/yugabyted.service` (`User=yugabyte`, `UMask=0077`, passwords in a 0600 `EnvironmentFile`); without systemd it starts a detached session with umask 077. It then waits until YSQL and YCQL answer. Other deployments: you restart. |
| `snapshots` | 8.1 | A snapshot schedule per YSQL database except `postgres`, `system_platform` and the templates, which yuga-bench exempts by default (daily, kept 7 days) and a wait for the first COMPLETE snapshot. |
| `bench-policy` | 5.3, 5.5 | Write `yuga-bench-policy.yaml`, which lists the approved YCQL superuser and bind address. |

The `tls` and `flags` steps also cover two risks that yuga-bench reports beyond the benchmark:

- **X.4**: the servers start with `node_to_node_encryption_use_client_certificates=true`, so the
  RPC ports (7100, 9100) answer only clients that present a certificate signed by the cluster CA.
  `yb-admin` then needs `--certs_dir_name <certs dir> --client_node_name <host>` and read access
  to the node's key. On a multi-node cluster every node must have a node certificate from the
  same CA before this is turned on.
- **X.5**: the private key of a CA that yuga-hardening generated is kept in `--ca-key-dir`
  (default `/var/lib/yuga-hardening/ca`, mode 0700, owned by the user running yuga-hardening),
  not in the certificate directory. A key left there by an earlier run is moved. It is still on
  the node, so yuga-bench reports a `WARN` until you move it off; with `--certs-dir` your files
  are not touched, and a `ca.key` among them is reported.

Skip any step with `--skip step1,step2`. Re-running `apply` is safe: existing users, certificates,
roles and schedules are kept, and passwords are only changed when they are still the defaults.

Generated files go to `<yugabyted base_dir>/hardening` (or `--state-dir`), mode 0700:

- `credentials.env`: the new YSQL and YCQL passwords (mode 0600). Move them to your secrets
  manager and delete the file.
- `certs/`: `ca.crt`, `node.<host>.crt` and `node.<host>.key`, when generated. The CA's private key is in `--ca-key-dir`.
- `master.hardening.flags`, `tserver.hardening.flags` and `yuga-bench-policy.yaml`.

> **Why the foreground mode?** In its default background mode, yugabyted daemonizes with
> `os.umask(0)`, so yb-master and yb-tserver always run with umask 0000. That fails CIS 2.1
> whatever umask the operator sets. yuga-hardening runs yugabyted in the foreground under a
> supervisor that sets `UMask=0077` instead.

## Deployments

- **yugabyted** (detected from `<base_dir>/conf/yugabyted.conf`): fully automated. The flags go
  through yugabyted's own `--master_flags/--tserver_flags flagfile=…`, and restarts use
  `--secure`, so yugabyted's status checks keep working. The base dir must be reachable by the OS
  user; the 2025.2 Docker image's default `/root/var` is not, so use `--base_dir /home/yugabyte/var`.
- **flagfile deployments** (servers started with `--flagfile`): the hardening flagfile is included
  from the server's flagfile, and the restart is yours. Restart one node at a time, with
  `User=yugabyte` and `UMask=0077` in the systemd unit.
- **YugabyteDB Anywhere**: don't run `apply`, because YBA owns the gflags and would revert them.
  Use `plan --out DIR` and set the generated flags through YBA (universe → Edit Flags), and enable
  encryption in transit and authentication in the universe settings.

Multi-node universes need the same flags on every node. All nodes' certificates must come from
one CA: generate it on the first node and pass that CA to the others with `--certs-dir`, or use
your own CA.

## Not automated

These controls need decisions only you can make, so yuga-bench reports them as INFO/WARN rather
than FAIL:

- 1.1 package source
- 1.2 systemd unit; there's no systemd in containers
- 4.1 sudoers
- 4.2–4.5 application privileges and RLS
- 5.4 YCQL role review
- 6.1 local logins
- 7.4 which data needs pgcrypto
