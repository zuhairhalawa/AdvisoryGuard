# AdvisoryGuard GitHub Action

A thin wrapper around the CLI for workflows. It runs `advisoryguard validate` on one advisory file,
`advisoryguard diff` on two versions of one advisory, or `advisoryguard git-diff` on every advisory file a pull
request changes, and fails the step the same way the CLI's exit code does.

The check itself is offline: AdvisoryGuard reads only the files you name and makes no network request. The
action does download the CLI from the npm registry once per run, as described under
[What it downloads](#what-it-downloads).

## Usage

```yaml
- uses: zuhairhalawa/AdvisoryGuard@v0.4.1   # better: the full commit SHA of the release
  with:
    command: diff
    before: ${{ runner.temp }}/before.json
    after: advisories/GHSA-xxxx-xxxx-xxxx.json
    allow: package-renamed
```

For a pull request, `git-diff` checks every changed advisory in one step (the checkout needs the base commit, so
use `fetch-depth: 0`):

```yaml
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

A complete workflow that diffs every advisory a pull request modifies against the base branch, and validates
every advisory it adds, using `diff` and `validate` one file at a time, is in
[`docs/examples/advisory-review.yml`](examples/advisory-review.yml).

The job only needs `contents: read`. The action writes nothing to the repository.

## Inputs

| Input | Required | Default | Meaning |
| --- | --- | --- | --- |
| `command` | yes | | `validate`, `diff` or `git-diff` |
| `file` | for `validate` | | The OSV JSON advisory to check |
| `before` | for `diff` | | The advisory before the edit |
| `after` | for `diff` | | The advisory after the edit |
| `base` | for `git-diff` | | The base revision. The step reports what `head` changes since its merge base with `base` (`base...head`). |
| `head` | no | `HEAD` | `git-diff`: the revision to check |
| `paths` | no | | `git-diff`: paths to compare, one per line (such as `advisories/`); default the whole repository |
| `yaml` | no | `false` | `git-diff`: also compare `.yaml` and `.yml` files |
| `allow` | no | | Comma-separated finding codes or rule ids (`package-renamed`, `AG222`) to acknowledge as intended, as `--allow`. They are still listed but no longer fail the step. Invalid data is never hidden. |
| `fail-on` | no | `review` | `diff` and `git-diff`. `review` fails on changes that need review; `invalid` fails only on invalid data. |
| `version` | no | this release's version | Exact `advisoryguard` version to run, such as `0.4.0` |
| `cli-tarball` | no | | Path to a local `advisoryguard` `.tgz` to run instead. For testing unreleased code; this repository's CI uses it. |

## Outputs

| Output | Meaning |
| --- | --- |
| `exit-code` | `0` clean, `1` changes need review, `2` invalid advisory data, `3` usage error or unreadable file |
| `status` | `clean`, `review`, `invalid` or `error` |
| `report` | Path to the JSON report (`outputSchemaVersion: 1`, as printed by `--json`), for later steps or an artifact. Each step writes to a new folder under the runner's temporary directory, so several AdvisoryGuard steps in one job keep separate reports. |

The step fails whenever `exit-code` is not 0. To keep going and decide later, set `continue-on-error: true` on
the step and read `steps.<id>.outputs.status`.

The text report is printed in the log and added to the job summary.

## What it downloads

Without `cli-tarball`, the action installs `advisoryguard@<version>` and its runtime dependencies (`ajv` and `yaml`) from
the npm registry into the runner's temporary directory, with install scripts disabled, and then runs
`npm audit signatures`. That checks the registry signature of every installed package, and the provenance
attestation of every package that has one. Releases from 0.4.0 on are published with npm provenance, so the
attestation ties the CLI to this repository's release workflow. The step fails if any check fails.

The version is exact, not a range. With `@v0.4.1` the action runs `advisoryguard@0.4.1` and nothing newer.

## Handling of advisory content

Advisory files are untrusted input. The CLI escapes control, line-break, bidirectional and zero-width characters
before printing anything. The action also pauses workflow-command processing while the report is printed, so a
crafted value cannot be read by the runner as a command, and HTML-escapes the report in the job summary.
Inputs reach the script only through environment variables.

## Requirements and limits

- Node.js 20 or later on the runner. GitHub-hosted runners have it; on other runners add `actions/setup-node`
  first.
- Bash, which GitHub-hosted Linux, macOS and Windows runners all provide.
- One file (`validate`) or one pair (`diff`) per step. For several files, use a matrix as in the example, or
  run the CLI in a loop.
- Network access to the npm registry, unless `cli-tarball` is used.
- Everything in the README's [Limitations](../README.md#limitations-please-read) applies.

## Testing

The `action` job in [`ci.yml`](../.github/workflows/ci.yml) runs this action on Ubuntu, macOS and Windows
against the tarball built from the same commit, and checks the outputs of a clean `validate`, a `diff` that
must fail because CVSS vectors were lost, and a `diff` with an acknowledged rename.
