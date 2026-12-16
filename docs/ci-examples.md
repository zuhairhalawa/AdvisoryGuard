# Using AdvisoryGuard in CI and before a commit

All examples run the same checks. Exit codes: 0 nothing needs review, 1 a change needs review, 2 invalid advisory
data, 3 a usage, git or read problem. Pin versions: an exact `advisoryguard@x.y.z`, and Actions at a full commit
hash.

## GitHub Actions: check a pull request

With the Action (see [github-action.md](github-action.md)):

```yaml
name: advisory review
on: pull_request
permissions:
  contents: read
jobs:
  advisoryguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full commit SHA>
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: zuhairhalawa/AdvisoryGuard@<full commit SHA of the release>
        with:
          command: git-diff
          base: ${{ github.event.pull_request.base.sha }}
          head: ${{ github.event.pull_request.head.sha }}
          paths: |
            advisories/
```

Without the Action, on any runner with Node.js 20 or later:

```sh
npx --yes advisoryguard@<version> git-diff "$BASE_SHA...$HEAD_SHA" -- advisories/
```

To keep the report, add `--json > advisoryguard.json` and upload the file as an artifact; it has one entry per
changed file and a summary.

## GitLab CI: check a merge request

```yaml
advisoryguard:
  image: node:22
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  variables:
    GIT_DEPTH: 0
  script:
    - npx --yes advisoryguard@<version> git-diff "$CI_MERGE_REQUEST_DIFF_BASE_SHA...$CI_COMMIT_SHA" -- advisories/
```

## Before a commit

With the [pre-commit](https://pre-commit.com) framework, in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/zuhairhalawa/AdvisoryGuard
    rev: <full commit SHA of a release>
    hooks:
      - id: advisoryguard
```

The hook runs `advisoryguard git-diff --staged`: it compares HEAD with what is staged, so a deleted or moved
advisory is seen as well as an edited one. It runs on every commit (`always_run: true`): pre-commit gives hooks
only staged files that still exist, so with a file filter a commit that only deletes an advisory would skip the
hook. When no advisory file is staged it reports "No advisory files differ" and passes. To limit it to a
directory, override the entry: `entry: advisoryguard git-diff --staged -- advisories/`.

Without the framework, as `.git/hooks/pre-commit` (executable):

```sh
#!/bin/sh
exec npx --no-install advisoryguard git-diff --staged -- advisories/
```

`--no-install` uses the copy installed in the project (`npm install --save-dev advisoryguard`) and never downloads
one during a commit. An intended change that needs review can be acknowledged for one commit with `--allow`, or
committed with `git commit --no-verify` after reading the report.

## A whole export or mirror

Compare two snapshots of a database, for example yesterday's export and today's:

```sh
advisoryguard batch exports/2026-12-15 exports/2026-12-16 --json > report.json
```

See [batch-mode.md](batch-mode.md).
