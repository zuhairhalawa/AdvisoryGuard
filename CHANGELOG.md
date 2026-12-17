# Changelog

## 0.5.0

This release adds git and batch modes, YAML input and permanent rule ids. Nothing was removed or renamed, every
exit code keeps its meaning, and `outputSchemaVersion` stays 1. Three things are reported less strictly than in
0.4.1 (see "Changed" below). CVSS v4.0 vectors are still compared metric by metric only; no v4.0 score is
computed. See the
[release notes](https://github.com/zuhairhalawa/AdvisoryGuard/blob/main/docs/release-notes-v0.5.0.md).

New commands

- `git-diff`: compare every changed advisory file between two git revisions (`A..B`, `A B`), against a merge
  base (`A...B`, what a pull request changes) or against the index (`--staged`), reading files from git objects
  with no checkout and no network. See [docs/git-mode.md](docs/git-mode.md). On Windows, `git` is looked up only
  in the absolute directories on `PATH`, never in the current directory, so a `git.exe` inside the repository
  being checked is not run. File contents are read from git in calls of at most 64 MiB, so a change of any total
  size is compared file by file, and a git failure while reading one call is an error for those files only.
- `batch`: compare two directory snapshots, or a list of before/after pairs, with a summary and per-file
  results. See [docs/batch-mode.md](docs/batch-mode.md).
- `rules`: list the rules, or explain one.
- The GitHub Action runs `git-diff` (inputs `base`, `head`, `paths`, `yaml`), and the repository has a hook for
  the pre-commit framework (`.pre-commit-hooks.yaml`, `git-diff --staged`). The hook runs on every commit, so a
  commit that only deletes an advisory is checked too, and before a repository's first commit `--staged`
  compares the index with the empty tree, as `git diff --staged` does. Examples for GitHub Actions, GitLab CI and git hooks are
  in [docs/ci-examples.md](docs/ci-examples.md).

Input

- YAML: `.yaml` and `.yml` files are read as YAML 1.2 (core schema), for databases such as the PyPA advisory
  database that keep OSV records in YAML. `git-diff` and `batch` include them with `--yaml`. New runtime
  dependency: [`yaml`](https://github.com/eemeli/yaml) (ISC, no dependencies).
- YAML files may be at most 1 MiB (JSON files may still be 25 MB), and aliases may repeat at most 10,000 values in
  total, because the YAML parser needs far more memory per byte than `JSON.parse`. Both are reported as
  `AG007 invalid-yaml`. The largest of the 7,952 PyPA records was 36 kB on 2026-12-16. A `.yaml` or `.yml`
  file over 1 MiB whose text is JSON is read as JSON, with the JSON limit, as 0.4.1 read it.
- YAML mapping keys follow the same tag rules as values (`? !!binary ...` is `AG007`). A key YAML reads as a
  number, boolean or null is kept as written (`2.10:` is the key `"2.10"`, not `"2.1"`), and reported as
  `AG008` if YAML would spell it differently.

Changed

- `validate` and `diff` read files ending in `.yaml` or `.yml` as YAML. 0.4.1 read them as JSON and reported
  `invalid-json` (exit 2).
- `AG154 invalid-github-severity` and `AG239 reference-url-corrected`: see "Rules". Both make a run less strict,
  never more.

Rules

- Every finding now has a permanent rule id (`AG001` to `AG303`), shown in the text report and as `rule` in JSON.
  Each rule has a page under [docs/rules/](docs/rules/README.md). `--allow` (and the Action's `allow` input)
  accepts rule ids as well as codes.
- New input rules for YAML: `AG007 invalid-yaml` (error), `AG008 yaml-implicit-type` (warning).
- New rules for file-level changes in `git-diff` and `batch`: `AG301 advisory-file-deleted` (review),
  `AG302 advisory-file-added` (info), `AG303 advisory-file-moved` (info).
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) sets out what may change in which kind of release.
- `AG154 invalid-github-severity` is checked only on records with a GHSA id. Other databases use their own
  labels in `database_specific.severity` (Bitnami's vulndb writes `Medium`, `High`, `Unknown`), and every one of
  their records got this warning.
- New rule `AG239 reference-url-corrected` (info). A reference whose URL was corrected to another spelling of
  the same address (scheme added, http changed to https, a misspelt scheme fixed, surrounding punctuation, a
  leading `www.` or a trailing slash removed) is reported once, with both spellings, instead of as
  `reference-removed` (review) plus `reference-added`. A change that makes a URL worse (https to http, scheme
  removed, punctuation added) or points to another address is reported as before, and the reference's other
  keys are still compared.

Tests

- Property-based tests (`test/properties.test.ts`, [fast-check](https://github.com/dubzzz/fast-check), MIT,
  development only) generate valid records and check that removing any non-empty value anywhere needs review or
  makes the record invalid, that reordering keys changes nothing, that parsing never throws, that YAML round-trips,
  and that batch results do not depend on file order. The seed is fixed; `FC_SEED` and `FC_RUNS` explore more.

Library

- New exports `formatOf`, `RULES` and `findRule`, and the types `InputFormat`, `Rule` and `RuleGroup`.
- `validateText(text, format?)` and `parseAdvisoryText(text, format?)` take an optional format (`"json"`, the
  default, or `"yaml"`). `validateFile` and `diffFiles` read `.yaml` and `.yml` files as YAML, and
  `AnalyzeOptions` has an optional `formats`. Calls written for 0.4.1 behave as before for JSON files.

Output

- JSON findings gain a `rule` field; `outputSchemaVersion` stays 1 (an added field is compatible).
- The text report shows the rule id before each finding code.
- Output is byte-identical for the same input and version, whatever the time zone, locale or platform; golden
  files in `test/golden/` and a cross-locale check in `verify:pack` hold this in place.

## 0.4.1

No source code changed: the CLI, the library, every finding code and every exit code behave as in 0.4.0. See the
[release notes](https://github.com/zuhairhalawa/AdvisoryGuard/blob/main/docs/release-notes-v0.4.1.md).

- The `description` in `action.yml` is shorter, 107 characters instead of 187, because GitHub Marketplace
  requires fewer than 125. The action's name, branding, inputs, outputs and behavior are unchanged.
- `CITATION.cff` now has the Zenodo DOI `10.5281/zenodo.25306881`, which stands for all versions and points to the
  latest one. The README has a DOI badge and a short "Cite" section.
- Examples that name the action or the tarball now use 0.4.1.
- 0.4.0 remains valid and is not affected. Its own DOI is `10.5281/zenodo.25306882`.

## 0.4.0

This release updates the vendored OSV schema, adds a GitHub Action, and is the first release meant to be built,
signed and uploaded by the release workflow. No finding code changed, and no `diff` result changes unless an
identifier breaks the new schema rule below. See the
[release notes](https://github.com/zuhairhalawa/AdvisoryGuard/blob/main/docs/release-notes-v0.4.0.md).

Validation

- The vendored OSV schema is now v1.9.3 (was v1.9.2). `id`, `aliases`, `related` and `upstream` may contain only
  letters, digits and `:`, `_`, `.`, `-`. Anything else is a new error, `invalid-identifier-characters`, and
  `validate` exits 2. A `diff` whose edited file breaks this rule also exits 2.
- The ecosystems `Raspberry Pi OS`, `Liberica JDK` and `Liberica NIK` and the id prefixes `GRADLE-` and `RPI-` are
  now accepted.
- `validate` now also warns when a reference URL uses the `vbscript:` scheme (`unsafe-url-scheme`), as it already
  did for `javascript:` and `data:`. Found by CodeQL.

Reading files

- Each file is opened once, then checked and read through that open file. The 25 MB limit and the regular-file
  check now hold even if the file is replaced or grows while it is read, and a named pipe is refused without
  waiting for a writer. An unreadable file is reported as "Cannot access" instead of "Cannot read"; the exit code
  is still 3. Found by CodeQL.

GitHub Action

- New: the repository is a GitHub Action (`uses: zuhairhalawa/AdvisoryGuard@v0.4.0`) that runs `validate` or
  `diff`, with outputs for the exit code, the status and the JSON report. It installs the exact npm version of
  its release and checks registry signatures and provenance. See `docs/github-action.md`.

Releases

- Built by the release workflow on GitHub-hosted runners and published to npm with provenance. The GitHub
  release carries the tarball, a `SHA256SUMS` file and a signed build attestation. `docs/RELEASING.md` says how
  to verify all of them and how to rebuild the tarball from the tag.

Project

- New `CONTRIBUTING.md` with a written testing policy, `CODE_OF_CONDUCT.md` (Contributor Covenant 3.0),
  `GOVERNANCE.md`, `CITATION.cff`, an issue form and a pull request template. `SECURITY.md` now lists supported
  versions, best-effort response aims and the disclosure policy.
- CI measures coverage and fails below a floor set just under the measured values (statements 95.30%, branches
  87.62%, functions 100%, lines 97.13%). CodeQL, OpenSSF Scorecard and Dependabot are configured, and every
  action is pinned to a full commit SHA.
- Development dependencies updated for advisories in `cross-spawn`, `minimatch`, `semver` and `vite`. None of
  them is part of the published package.
- The README no longer says that nothing warned the editor in the founding incident, and has a new "How this
  compares" section.
- The README documents the library API: what the package exports, an example, and that before 1.0 a minor
  release can change it. The library itself is unchanged.

## 0.3.0

This release changes finding codes and allow-list coverage, but not which edits need review when no allow list is
used. The cases come from running the tool on real advisory edits. See the
[release notes](https://github.com/zuhairhalawa/AdvisoryGuard/blob/main/docs/release-notes-v0.3.0.md) for what to
check.

- New `sibling-package-unchanged` finding: a range end changed for one package but not for another in the same
  advisory that had the same version data. A changed start does not count, because packages can have different
  histories. It needs review, because packages often share a fix but can really differ. A `--allow` list that used
  to pass such an edit now also has to name this code.
- New `known-range-converted` finding: `last_known_affected_version_range` replaced by a range's one new end. This
  was reported as an added event and a removed field, and the second suggested the value may have been dropped by
  accident. The finding says whether the two name the same end, comparing strings only. A `--allow` list naming
  `range-event-added,field-removed` no longer covers this case.
- New `known-range-removed` finding: `last_known_affected_version_range` removed while the ranges still have an
  end. This was `field-removed`, which suggested the value may have been dropped by accident, although the end
  had usually moved too. It still needs review, and it says whether the end also changed. With no end left it
  stays `field-removed`. `--allow field-removed` no longer covers this case.
- New `version-spelling-changed` finding: a range value that changes only in leading zeros, such as `2025.08.14` to
  `2025.8.14`. `--allow range-event-changed` no longer covers this case.
- New `version-leading-zero` warning from `validate`, for range events in `npm` packages and `SEMVER` ranges. The
  file is still valid OSV, so `validate` still exits 0.

## 0.2.0

This release changes finding codes, allow-list coverage and some exit codes. See the
[release notes](https://github.com/zuhairhalawa/AdvisoryGuard/blob/main/docs/release-notes-v0.2.0.md) for what to
check.

Terminal output

- Fixed the text sanitizer: its pattern contained literal `?` characters, so every `?` was printed as
  `\u003f` while bidirectional and zero-width characters passed through unescaped. Line feeds in advisory
  values are now escaped too, so they can no longer start a new output line. Other default-ignorable characters
  (such as U+034F, variation selectors and Hangul fillers) are escaped as well.
- `--json` output now writes the same characters as `\uXXXX` escapes. The parsed values are unchanged; only
  the bytes differ.
- Usage errors now escape file names and arguments.

Findings

- New `range-bound-converted` finding for `last_affected` replaced by `fixed` (or the reverse). These edits
  were reported as separate removed and added events with explanations that could point the wrong way. The
  finding says affected status may change and asks for a check of the release history, or of the repository for
  a GIT range. It lists several values in one range without pairing them, and applies only when both sides have
  the same number of values. The run still requires review, but a `--allow` list naming
  `range-event-removed,range-event-added` no longer covers this case.
- Several values of one kind changing in one range are now reported as removed and added, instead of being
  paired by text order (which could claim that 10.0.0 became 2.0.1). `--allow range-event-changed` no longer
  covers that case.
- Keys that the dedicated comparers do not read, inside an event, severity or reference object that both sides
  have, are now compared like any other field. Removing one needs review; it used to produce no finding and
  exit 0. This includes a non-string value under an event kind.
- Removing a reference entry when another entry keeps its URL now needs review (`reference-removed`). It used to
  be informational, because the URL was still present.
- Event explanations no longer say "open-ended" while another end remains in the range, "ends earlier" when a
  new `fixed` closes a new interval, or that versions between two `fixed` values "change status" for certain.
  Explanations of new `introduced`, `last_affected` and `limit` events now say "may".

Limits

- The scoring work of `affected` entry and range matching is now limited per comparison, and long runs of
  identical items and long lists of removed references no longer take quadratic time. This is not a limit on
  total run time.
- `pairing-limit` findings now also cover range, custom and severity lists over the per-list limit, and their
  counts match the entries reported separately. Lists of non-objects, such as strings, give no such finding.
- `pairing-limit` now needs review instead of being informational, because the comparison is incomplete. Allowing
  the removed and added codes no longer makes such a run pass; `--allow pairing-limit` accepts it explicitly.
- Array order no longer decides a result. Score ties are broken by content instead of position, and the work
  budget is spent in content order. Before this, reordering an array could change a finding's code and the exit
  code.

Invalid input

- An object as a range `type` or `repo`, and very large numbers of schema errors, now exit 2. They used to stop
  with an internal error (exit 70).

Verification for this release: typecheck, lint and all tests on Ubuntu, macOS and Windows with Node 22 and 24 in
CI, and on Windows with Node 24 locally; the packed tarball on Node 20 on the same three systems in CI; `npm audit`
with no known vulnerabilities; and the vendored schema check.

## 0.1.0

Initial release. Published to npm as `advisoryguard@0.1.0` on 2026-10-26.

- `advisoryguard validate <file>`: validates OSV records against the official OpenSSF OSV JSON schema
  (vendored unmodified, release v1.9.2, pinned commit and SHA-256 verified on load), plus extra checks
  (complete CVSS vectors, real calendar timestamps, CWE id format, duplicate JSON keys, `schema_version`,
  GitHub REST/GraphQL objects detected).
- `advisoryguard diff <before> <after>`: semantic comparison that detects deleted/changed CVSS entries
  (v3 and v4 kept distinct), package renames, range/version events, references, aliases, CWE and other
  metadata, ignoring ordering and formatting; `modified` updates are informational.
- Text and JSON output, `--allow`, `--fail-on`, exit codes 0/1/2/3.
- Fully offline: no network code; the packaged CLI is tested with networking blocked.
- Requires Node.js >= 20.

Verification performed for this release (local, Windows x64): typecheck, lint, 313 unit/CLI tests on
Node 24, production build, `npm pack` + install into a fresh project + installed CLI runs (46 checks),
tarball runtime check on Node 20.20, `npm audit` (0 vulnerabilities), a clean-copy rebuild, and validation of a
350-record sample of genuine GitHub advisories (0 errors). Linux and macOS are exercised by the CI workflow
only; it had not run when these local checks were performed.

Post-publication update: the first GitHub Actions CI run has since passed on Ubuntu, macOS and Windows.
