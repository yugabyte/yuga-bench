# Contributing to yuga-bench

Contributions are welcome: bug reports, new or corrected checks, documentation fixes and code.
This page covers how to work on the code and what a pull request needs before it can merge.

## Talk to us

- **Bugs and feature requests:** open a [GitHub issue](https://github.com/yugabyte/yuga-bench/issues).
  For a wrong result, include the check ID (for example `3.1.17`), the YugabyteDB version and
  the relevant part of the JSON report (`--format json`), with hostnames and addresses removed.
- **Questions:** the [YugabyteDB community Slack](https://communityinviter.com/apps/yugabyte-db/register)
  or the [forum](https://forum.yugabyte.com).
- **Larger changes** (a new benchmark version, a new report format, changes to how checks are
  run): open an issue first so the approach can be agreed before you write the code.

## Reporting a security vulnerability

Do not open a public issue. Follow the
[Yugabyte vulnerability disclosure policy](https://docs.yugabyte.com/stable/secure/vulnerability-disclosure-policy/)
and email [security@yugabyte.com](mailto:security@yugabyte.com). See [SECURITY.md](SECURITY.md).

## Set up

You need:

- [Go](https://go.dev/dl/), the newest stable release. CI always builds with it; the `go` line
  in `go.mod` is only the minimum.
- [golangci-lint](https://golangci-lint.run/) v2.15.0, for `make lint`:

  ```bash
  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
  ```

- Docker, only to build the container image or to run the end-to-end tests locally.

Fork the repository, clone your fork, and work on a branch:

```bash
git clone https://github.com/<your-username>/yuga-bench.git
cd yuga-bench
git remote add upstream https://github.com/yugabyte/yuga-bench.git
git switch -c my-change
```

## Before you open a pull request

Run the same checks CI runs:

```bash
make test     # unit and scenario tests with -race
make lint     # golangci-lint, for linux and darwin
make vuln     # govulncheck
make osv      # OSV-Scanner on go.mod
make secrets  # gitleaks over the git history
make tidy     # go.mod and go.sum are tidy
```

Then:

- **Add or update tests.** Every check has scenario tests in `internal/checks` that run against
  a fake host (fake `/proc`, web UI, YSQL and YCQL). A new check needs a passing and a failing case.
- **Update the docs.** The coverage table in [README.md](README.md) lists every check. If the
  report output changes, regenerate the sample:
  `YUGA_BENCH_SAMPLE=1 go test ./internal/checks -run Sample`.
- **Don't copy CIS benchmark text.** CIS terms don't allow redistributing it. Use the
  recommendation number and title, and write the audit and remediation text in your own words.
- **Keep secrets and internal details out.** No credentials, keys or tokens, including in test
  data. No customer data, internal hostnames, IP addresses or links to internal systems. CI scans
  every commit in the history with gitleaks, so a real secret must be removed from the commit
  that added it (and rotated), not just deleted later. If gitleaks flags something that isn't a
  secret, put a `gitleaks:allow` comment saying why on that line; pull requests are
  squash-merged, so the marker must be in the line's final version. If an earlier commit you
  already pushed has the line without the marker, either rewrite your branch so the marker is
  there from the start (amend or rebase, then force-push), or also add that commit's
  fingerprint (`commit:file:rule:line`, printed by `make secrets`) to `.gitleaksignore`.
- **Use only open-source tools.** New CI steps, linters and dependencies must have an
  OSI-approved license.

[README.md](README.md#adding-or-changing-a-check) explains how to add or change a check.

## Pull requests

- Keep each pull request to one change, and explain what it changes and why.
- CI runs on every pull request. The `ci-ok` check passes only when every other job does,
  including the scans for secrets (gitleaks) and vulnerable dependencies (govulncheck,
  OSV-Scanner). The full list is in [README.md](README.md#checks-on-every-pr).
- Pull requests opened by Yugabyte organization members get an automated code review when
  they are opened. For any other pull request, and after new commits are pushed, an
  organization member can ask for one with an `/agentk review` comment. The `agentk-review`
  check shows whether the latest commit has been reviewed; it is not required to merge.
- Resolve every review thread, including the automated reviewer's, before merging. `ci-ok` is
  required, and nobody can push to `master` directly.
- Checks run each pull request's own copy of the workflows and of every file the jobs read, so
  a pull request can turn `ci-ok` green by changing what is checked rather than fixing the code.
  This covers any file a CI job reads, for example `.github/workflows/`, the `Makefile`,
  `.gitleaksignore`, `.golangci.yml`, `.goreleaser.yaml`, the `Dockerfile`, and the end-to-end
  test code and expected results in `test/e2e/`. Nothing enforces a second look: `master`
  requires no approval, so it is up to whoever merges to read such changes first. For a pull
  request from a fork, approving its workflow runs is an earlier chance to check.
- Pull requests are squash-merged, so the title becomes the commit message on `master`. Write it
  in the imperative, for example "Check that log_connections is enabled".

## License

yuga-bench is licensed under the [Apache License 2.0](LICENSE). By submitting a contribution
you agree that it is licensed under the same terms.
