# AdvisoryGuard v0.5.0

AdvisoryGuard can now check every advisory a pull request or a commit range changes (`git-diff`), compare two
snapshots of a database (`batch`), and read OSV records stored as YAML. Every finding has a permanent rule id.
Nothing was removed or renamed, every exit code keeps its meaning, and the JSON output keeps
`outputSchemaVersion` 1.

## Who should update

- Anyone who runs AdvisoryGuard on more than one file: `git-diff` checks every changed advisory between two
  revisions in one run, including deleted and moved files, and the GitHub Action can run it for a pull request.
- Databases that keep OSV records as YAML, such as the PyPA advisory database.
- Databases other than GitHub's: `invalid-github-severity` no longer warns about their own severity labels.
- Anyone who had to acknowledge `reference-removed` when an editor only corrected the spelling of a URL.

No known vulnerability in a released version is fixed here. Problems found while reviewing this release, all in
code that is new in it, were fixed before release; see "Fixed before release".

## Behaviour changes to check

| Change | Who it affects |
| --- | --- |
| `validate` and `diff` (and `validateFile` and `diffFiles` in the library) read files ending in `.yaml` or `.yml` as YAML. 0.4.1 read them as JSON and reported `invalid-json`, exit code 2. | Anyone who passes YAML files, or relied on exit code 2 for them |
| A reference whose URL was corrected to another spelling of the same address (scheme added, http changed to https, a misspelt scheme fixed, surrounding punctuation, a leading `www.` or a trailing slash removed) is reported once as `AG239 reference-url-corrected` (info), instead of `reference-removed` (review) plus `reference-added`. Such an edit now exits 0 instead of 1. A URL made worse, or pointing to another address, is reported as before. | Pipelines that expect exit code 1 for such edits |
| `AG154 invalid-github-severity` is checked only on records whose id starts with `GHSA-`. It is a warning, so no exit code changes. | Users of other databases, whose every record got this warning |
| JSON findings have a new field, `rule` (such as `AG210`). The text report shows the rule id before each code: `REVIEW  AG210 severity-removed`. | Scripts that parse the text report; use `--json` and match on `rule` or `code` |
| New codes on the existing commands: `AG007 invalid-yaml` and `AG008 yaml-implicit-type` (YAML files only) and `AG239 reference-url-corrected`. | Scripts with a closed list of codes |
| New runtime dependency [`yaml`](https://github.com/eemeli/yaml) (ISC, no dependencies of its own). The Action installs it and checks its registry signature like the others. | Environments that review every dependency |

`--allow` and the Action's `allow` input accept rule ids (`AG222`) as well as codes, so existing allow lists keep
working.

## What changed

### Git mode

`advisoryguard git-diff <base>...<head> -- <paths>` compares every advisory file that differs between two
revisions, as a pull request shows them. `A..B` and `A B` compare two commits, and `--staged` compares `HEAD`
with the index, for a pre-commit hook. Files are read from git objects with read-only plumbing commands: no
checkout, nothing written, no network. A deleted advisory needs review (`AG301`), an added one is validated
(`AG302`), and an advisory moved from `unreviewed/` to `github-reviewed/` is compared as one record (`AG303`).
See [docs/git-mode.md](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.5.0/docs/git-mode.md).

### Batch mode

`advisoryguard batch <before-dir> <after-dir>` compares two snapshots, and `batch --pairs <list>` a list of
before and after files. See
[docs/batch-mode.md](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.5.0/docs/batch-mode.md).

### YAML input

`.yaml` and `.yml` files are read as YAML 1.2 with the core schema, so `yes`, `no` and dates stay text. Anything
without a JSON equivalent is rejected (`AG007`), and an unquoted value that YAML turns into a differently spelled
number, such as the version `2.10` read as `2.1`, is reported (`AG008`). Mapping keys follow the same tag
rules, and a key such as `2.10:` is kept as written, `"2.10"`, and reported (`AG008`). `git-diff` and `batch`
include YAML files only with `--yaml`.

### Rule ids

Every finding has a permanent id: `AG0xx` reading the input, `AG1xx` validating a record, `AG2xx` comparing two
versions, `AG3xx` comparing sets of files. Ids and codes are never renumbered, reused or removed. Each rule has a
page under [docs/rules/](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.5.0/docs/rules/README.md), and
`advisoryguard rules <id>` prints it.
[docs/COMPATIBILITY.md](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.5.0/docs/COMPATIBILITY.md) says
what may change in which kind of release.

### Fixed before release

- **YAML resource limits.** The YAML parser builds an object for every value before anything is checked. An
  8 MB YAML file took 11.9 s and 3.8 GB of memory in a local measurement, so a file within the 25 MB limit could
  exhaust Node's memory, and 100 aliases to one large node could multiply it. YAML files may now be at most
  1 MiB, and aliases may repeat at most 10,000 values; both are reported as `AG007`. JSON files may still be
  25 MB, and so may a `.yaml` or `.yml` file whose text is JSON: over 1 MiB it is read as JSON, as 0.4.1 read
  it. The largest of the 7,952 PyPA records was 36 kB on 2026-12-16.
- **Windows: `git` from the current directory.** On Windows, Node looks for a program in the current directory
  before `PATH`, so a `git.exe` committed to the repository being checked would have run. Git mode now looks
  `git` up itself, in the absolute directories on `PATH` only.
- **Found in an independent review of the release candidate** (none of high severity): the pre-commit hook was
  skipped on a commit that only deletes an advisory, and now runs on every commit; `git-diff` failed on a change
  of more than 1 GiB in total, and now reads file contents in chunks of at most 64 MiB; `--staged` failed before
  a repository's first commit, and now compares with the empty tree; `advisoryguard -- validate f.json` exited 3,
  and works again as in 0.4.1; a JSON record over 1 MiB in a `.yml` file was refused, and is read as JSON again;
  and YAML mapping keys skipped the tag check and were respelled (`2.10:` became `"2.1"`), and now follow the
  value rules and are kept as written.

## GitHub Action

```yaml
- uses: actions/checkout@<full commit SHA>
  with:
    fetch-depth: 0
    persist-credentials: false
- uses: zuhairhalawa/AdvisoryGuard@v0.5.0   # better: this release's full commit SHA
  with:
    command: git-diff
    base: ${{ github.event.pull_request.base.sha }}
    head: ${{ github.event.pull_request.head.sha }}
    paths: |
      advisories/
```

`validate` and `diff` work as in 0.4.1. See
[docs/github-action.md](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.5.0/docs/github-action.md).

## Library

New exports: `formatOf`, `RULES`, `findRule`, and the types `InputFormat`, `Rule` and `RuleGroup`.
`validateText` and `parseAdvisoryText` take an optional format (`"json"` by default, or `"yaml"`). Calls written
for 0.4.1 behave as before for JSON files. The `git-diff` and `batch` functions are not exported yet.

## Verifying this release

The release workflow builds the tarball from the tag, signs a build attestation and publishes to npm with
provenance, and adds the build facts at the end of these notes. How to check them, and how to rebuild the
tarball from the tag, is in
[Verify a release](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.5.0/docs/RELEASING.md#verify-a-release).

## Limits

The limits in the README still apply. In particular:

- **CVSS v4.0 support is incomplete.** v4.0 vectors are validated and compared metric by metric, but no v4.0
  score is computed. Base-score changes are shown for CVSS v3.x only.
- **No accuracy figures.** How often each rule's findings are useful to a reviewer has not been measured: there
  are no human labels yet. The scripts to build a corpus of real edits and to score labels are in the
  repository (`scripts/corpus.mjs`, `scripts/evaluate.mjs`); there is no result.
- The tool does not compare versions, so it cannot tell whether a changed range affects a different set of
  releases.
- Git mode needs git 2.24 or later and never fetches: in a partial or shallow clone, a file whose contents are not
  present is reported as an error.
- The pre-commit hook (`.pre-commit-hooks.yaml`) is tested through `git-diff --staged`, but has not yet been run
  through the pre-commit tool itself.
- Rule ids and finding codes are permanent from this release. Commands, options, JSON output, Action inputs and
  library exports follow semantic versioning from 1.0.0; until then a minor release may change them, and the
  changelog says so.
- The animated demo in the README was recorded with 0.4 and does not show rule ids.
