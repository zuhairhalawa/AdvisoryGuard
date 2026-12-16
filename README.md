# AdvisoryGuard

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25306881.svg)](https://doi.org/10.5281/zenodo.25306881)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18256/badge)](https://www.bestpractices.dev/projects/18256)

Catch accidental data loss and risky metadata changes **before** you submit an edit to a
[GitHub Security Advisory](https://docs.github.com/en/code-security/security-advisories) /
[OSV](https://ossf.github.io/osv-schema/) record.

AdvisoryGuard exists because of a real class of mistake: correcting a **package name** in an
advisory through the web form silently removed the advisory's **CVSS severity vector**. Other
contributors have reported the same kind of loss
([#9628](https://github.com/github/advisory-database/issues/9628),
[#11419](https://github.com/github/advisory-database/issues/11419)). The automated Copilot review on
advisory pull requests sometimes points such a loss out and sometimes does not. AdvisoryGuard is a
deterministic, offline complement: it compares the advisory JSON before and after your edit and tells
you, the same way every time, exactly what disappeared, what changed, and why it deserves a second look.

- Offline. The CLI has no network code at all (no telemetry, no API keys); the packaged CLI is
  tested with networking blocked. Free to run.
- Never modifies your files. Never executes anything found in advisory content.
- Validates against the **official OpenSSF OSV JSON schema** (vendored, pinned and hash-checked).
- Pure Node.js (>= 20, no native code), two runtime dependencies (`ajv` for the OSV schema, `yaml` for YAML
  input; `yaml` has no dependencies of its own).

> **Status:** available on npm. Install with `npm install -g advisoryguard` or run it directly with `npx advisoryguard --version`.

<p align="center">
  <img src="docs/assets/advisoryguard-cvss-removal-demo.gif" alt="Terminal recording: advisoryguard diff compares test/fixtures/regression-before.json with regression-after-bug.json. It reports two REVIEW findings, severity-removed for CVSS_V3 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H, base score 9.8, Critical) and for CVSS_V4, plus a package-renamed finding for @acme/parsr to @acme/parser, and finishes with REVIEW REQUIRED (3 changes need review, 1 informational) and exit code 1." width="880">
</p>

<p align="center"><sub>The real CLI run on this repository's regression fixtures: a package rename that silently dropped the CVSS v3 and v4 entries.</sub></p>

<details>
<summary>Text version of the animation (exact CLI output)</summary>

```text
$ advisoryguard diff test/fixtures/regression-before.json test/fixtures/regression-after-bug.json
AdvisoryGuard diff
  before: test/fixtures/regression-before.json
  after:  test/fixtures/regression-after-bug.json
  id:     GHSA-4xq9-w7rh-c3p2

Validation of test/fixtures/regression-after-bug.json

WARNING AG160 no-severity  severity
  No CVSS severity is present. If this advisory previously had one, make sure it was not dropped by an edit.

Changes

REVIEW  AG210 severity-removed  severity[CVSS_V3]
  CVSS_V3 severity was removed: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (base score 9.8, Critical).
  Why: A CVSS entry is what scanners and Dependabot use to rate this advisory. Editing an unrelated field (such as a package name) should never delete it. If the removal is not intentional, restore the entry.

REVIEW  AG210 severity-removed  severity[CVSS_V4]
  CVSS_V4 severity was removed: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N.
  Why: A CVSS entry is what scanners and Dependabot use to rate this advisory. Editing an unrelated field (such as a package name) should never delete it. If the removal is not intentional, restore the entry.

REVIEW  AG222 package-renamed  affected[npm/@acme/parser].package.name
  Package name changed from "@acme/parsr" to "@acme/parser" (npm).
  Why: The advisory now flags a different package. Correcting a typo is normal, but verify the new name exists in the registry, and that the severity, version ranges and references were left untouched by the edit.

INFO    AG204 modified-updated  modified
  modified timestamp updated: 2026-03-02T10:15:30Z -> 2026-03-05T14:00:00Z. This is expected for any edit and is not a vulnerability change.

REVIEW REQUIRED (3 changes need review, 1 informational)
```

Exit code: `1` (changes that require human review).

</details>

## Quick demo

`regression-before.json` is an advisory with CVSS v3 + v4 and two packages. In
`regression-after-bug.json` the npm package name was fixed (`@acme/parsr` -> `@acme/parser`),
and the CVSS entries were lost in the process:

```text
$ advisoryguard diff regression-before.json regression-after-bug.json
AdvisoryGuard diff
  before: test/fixtures/regression-before.json
  after:  test/fixtures/regression-after-bug.json
  id:     GHSA-4xq9-w7rh-c3p2

Validation of test/fixtures/regression-after-bug.json

WARNING AG160 no-severity  severity
  No CVSS severity is present. If this advisory previously had one, make sure it was not dropped by an edit.

Changes

REVIEW  AG210 severity-removed  severity[CVSS_V3]
  CVSS_V3 severity was removed: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (base score 9.8, Critical).
  Why: A CVSS entry is what scanners and Dependabot use to rate this advisory. Editing an unrelated field (such as a package name) should never delete it. If the removal is not intentional, restore the entry.

REVIEW  AG210 severity-removed  severity[CVSS_V4]
  CVSS_V4 severity was removed: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N.
  Why: A CVSS entry is what scanners and Dependabot use to rate this advisory. Editing an unrelated field (such as a package name) should never delete it. If the removal is not intentional, restore the entry.

REVIEW  AG222 package-renamed  affected[npm/@acme/parser].package.name
  Package name changed from "@acme/parsr" to "@acme/parser" (npm).
  Why: The advisory now flags a different package. Correcting a typo is normal, but verify the new name exists in the registry, and that the severity, version ranges and references were left untouched by the edit.

INFO    AG204 modified-updated  modified
  modified timestamp updated: 2026-03-02T10:15:30Z -> 2026-03-05T14:00:00Z. This is expected for any edit and is not a vulnerability change.

REVIEW REQUIRED (3 changes need review, 1 informational)
$ echo $?
1
```

With a correct edit (same rename, severity intact, even if a tool reordered every key and array)
you only get the rename to confirm:

```text
REVIEW  AG222 package-renamed  affected[npm/@acme/parser].package.name
  Package name changed from "@acme/parsr" to "@acme/parser" (npm).
INFO    AG204 modified-updated  modified
REVIEW REQUIRED (1 change needs review, 1 informational)
```

## Install

Requires Node.js 20 or newer.

From npm ([`advisoryguard`](https://www.npmjs.com/package/advisoryguard)):

```sh
npm install --global advisoryguard
advisoryguard --help
# or without installing
npx advisoryguard diff before.json after.json
```

From source (for development or unreleased changes):

```sh
git clone https://github.com/zuhairhalawa/AdvisoryGuard.git
cd AdvisoryGuard
npm ci
npm run build
npm pack                       # creates advisoryguard-0.5.0.tgz
npm install --global ./advisoryguard-0.5.0.tgz
```

## Usage

```sh
advisoryguard validate advisory.json
advisoryguard diff before.json after.json
```

### Git mode

In a repository that stores OSV records, `git-diff` compares every changed advisory file between two
revisions, reading both versions straight from git objects (no checkout, nothing written, no network):

```sh
advisoryguard git-diff origin/main...HEAD -- advisories/   # what a pull request changes (merge base to HEAD)
advisoryguard git-diff v1..v2                               # two commits or tags
advisoryguard git-diff --staged                             # HEAD against the index, for a pre-commit hook
```

Files ending in `.json` are compared; restrict them with paths after `--`. A deleted advisory needs review
(`advisory-file-deleted`), an added one is validated, and a file deleted and added under the same name (as when
an advisory moves from `unreviewed/` to `github-reviewed/`) is compared as one record. The report has one
section per file and a summary; the exit code is the worst result over all files. See
[docs/git-mode.md](docs/git-mode.md).

### YAML input

Files ending in `.yaml` or `.yml` are read as YAML, as the [PyPA advisory database](https://github.com/pypa/advisory-database)
stores its OSV records (`vulns/<package>/PYSEC-*.yaml`). `git-diff` and `batch` pick up YAML files only with
`--yaml`, because repositories also hold YAML that is not advisory data (such as workflow files); pass the advisory
directory after `--` as well. YAML is read as YAML 1.2 with the core schema, through the
[`yaml`](https://github.com/eemeli/yaml) package: `yes`, `no` and timestamps stay strings, and anything without a
JSON equivalent (custom tags, `!!binary`, `.inf`, several documents in one file) is rejected (`AG007`). An
unquoted value that YAML reads as a number spelled differently, such as the version `2.10` read as `2.1`, is
reported (`AG008`). Mapping keys follow the same tag rules; a key YAML reads as a number, boolean or null is kept
as written (`2.10:` stays `"2.10"`), and reported (`AG008`) if YAML would spell it differently. A YAML record and
its JSON form compare as identical. YAML files may be at most 1 MiB (the largest PyPA record was 36 kB on
2026-12-16), because the YAML parser needs far more memory per byte than `JSON.parse`; aliases may repeat at most
10,000 values in total. A larger record can be checked as JSON: a `.yaml` or `.yml` file over 1 MiB whose text is
JSON is read as JSON, as 0.4.1 read it, with the JSON limit.

### Batch mode

`batch` compares two directory snapshots (files paired by relative path) or a list of before/after pairs, with
a summary and per-file results, and the same exit codes:

```sh
advisoryguard batch exports/2026-12-15 exports/2026-12-16
advisoryguard batch --pairs pairs.tsv        # one "before<TAB>after" per line; "-" for a missing side
```

See [docs/batch-mode.md](docs/batch-mode.md).

Getting `before.json`: you need the advisory in **OSV JSON** format (not the REST/GraphQL object).
Download it from the [GitHub Advisory Database](https://github.com/github/advisory-database)
(`advisories/github-reviewed/YYYY/MM/GHSA-xxxx-xxxx-xxxx/GHSA-xxxx-xxxx-xxxx.json`) or from
`https://api.osv.dev/v1/vulns/GHSA-xxxx-xxxx-xxxx`, keep a copy, edit another copy, and diff the two.

| Option | Meaning |
| --- | --- |
| `-f, --format text\|json`, `--json` | Output format (default `text`). |
| `--allow code1,code2` | Acknowledge intended review findings by code or rule id (e.g. `package-renamed` or `AG222`). They are still listed as `ALLOWED` but no longer fail the run. Never hides invalid data. |
| `--fail-on review\|invalid` | `diff` only. `review` (default) exits 1 on review findings; `invalid` only fails for invalid data. |
| `--no-color` | Disable color (also honors `NO_COLOR`; `FORCE_COLOR` forces it). |

Every report prints each finding's rule id and code (`findings[].rule` and `findings[].code` in JSON output). The
full list, with one page per rule, is in [docs/rules/](docs/rules/README.md) (see "Rules" below).

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Valid / nothing that requires review (informational findings only). |
| 1 | `diff`: changes that require human review. |
| 2 | Invalid advisory data: malformed JSON, OSV schema violations, bad CVSS vectors, unsupported `schema_version` (for `diff`: the *edited* advisory is invalid). |
| 3 | Usage error, unreadable file, or a git problem (`git-diff`: unknown revision, not a repository, an object that is not available locally). |

### CI example

```yaml
- run: npx advisoryguard diff advisories/before.json advisories/after.json --allow package-renamed
```

### GitHub Action

The repository is also a GitHub Action that runs `validate`, `diff` or `git-diff` and fails the step like the CLI
does:

```yaml
- uses: zuhairhalawa/AdvisoryGuard@v0.5.0   # better: the full commit SHA of the release
  with:
    command: diff
    before: ${{ runner.temp }}/before.json
    after: advisories/GHSA-xxxx-xxxx-xxxx.json
```

Inputs, outputs, what it downloads and a complete pull-request workflow are in
[docs/github-action.md](docs/github-action.md).

### JSON output

`--json` prints a stable object (`outputSchemaVersion: 1`) with `status` (`clean|review|invalid`),
`summary`, `findings[]` (`code`, `rule`, `level`, `path`, `message`, `why`, `before`, `after`),
per-document `validation`, and `exitCode`. What may change in which release is set out in
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

### Deterministic output

The output is a function of the input bytes and the AdvisoryGuard version only: no clock, locale, time zone,
randomness or directory-listing order is involved, and lines end in `\n` on every platform. The same files
compared twice, on any machine, give byte-identical JSON (and byte-identical text with `--no-color`), so reports
can be diffed, cached or hashed. `test/determinism.test.ts` pins the exact bytes of several reports in
`test/golden/`, and `npm run verify:pack` compares the installed CLI's JSON across three time zones and locales.

### Rules

Every finding has a permanent rule id (`AG001` to `AG303`) next to its code. `advisoryguard rules` lists them
and `advisoryguard rules AG210` explains one; each has a page under [docs/rules/](docs/rules/README.md). Ids are
never renumbered, reused or removed.

### Library API

The package can also be imported as an ES module (Node.js 20 or newer). The CLI is a thin layer over
`validateFile` and `diffFiles`. All functions are synchronous and never write; only `validateFile`, `diffFiles` and
`readAdvisoryFile` read files. The TypeScript declarations ship in the package.

```js
import { diffFiles, validateFile } from "advisoryguard";

const check = validateFile("after.json");
console.log(check.valid, check.findings.map((f) => `${f.level} ${f.rule} ${f.code}`));

const result = diffFiles("before.json", "after.json", { allow: ["AG222"] });
console.log(result.status, result.counts, result.acknowledged);
```

With the quick demo's files (`test/fixtures/regression-before.json` as `before.json`,
`regression-after-bug.json` as `after.json`), this prints:

```text
true [ 'warning AG160 no-severity' ]
review { error: 0, review: 2, warning: 0, info: 1 } 1
```

| Export | Purpose |
| --- | --- |
| `validateFile(path)`, `validateText(text, format?)` | Validate one advisory, as `advisoryguard validate` does. `validateFile` reads `.yaml` and `.yml` files as YAML; `validateText` reads JSON unless `format` is `"yaml"`. Returns a `ValidationResult`: `valid`, `schemaVersion`, `findings`. |
| `diffFiles(beforePath, afterPath, options?)`, `diffTexts(beforeText, afterText, options?)` | Compare two versions, as `advisoryguard diff` does. `options.allow` takes review codes or rule ids to acknowledge, as `--allow` does; `options.formats` (`{ before?, after? }`, each `"json"` or `"yaml"`) says how to read each side (`diffFiles` chooses from the file names). Returns a `DiffResult`: `status` (`clean`, `review` or `invalid`), `identical`, `advisoryId`, `findings` (sorted by level), `before` and `after` (each a `ValidationResult`), `counts` (per level, without acknowledged findings) and `acknowledged`. |
| `validateAdvisory(data, duplicateKeys?)` | Validate an already parsed object. Returns a `ValidationResult`. |
| `diffAdvisories(before, after)` | Compare two already parsed objects. Returns the findings only: no validation, sorting, allow list or status. |
| `readAdvisoryFile(path)` | Read a file as UTF-8 text, up to 25 MB. |
| `parseAdvisoryText(text, format?)` | Parse JSON (or, with `"yaml"`, YAML) text, detecting duplicate keys. Returns `{ ok: true, data, duplicateKeys, warnings? }` (`warnings` holds YAML `yaml-implicit-type` findings) or `{ ok: false, finding }`. |
| `formatOf(path)` | `"yaml"` for names ending in `.yaml` or `.yml`, otherwise `"json"`. |
| `AdvisoryIoError` | Thrown by `readAdvisoryFile`, `validateFile` and `diffFiles` when a file is missing, not a regular file, too large or unreadable; `path` names the file. |
| `parseCvss(vector, expected?)` | Parse and check a CVSS v2, v3.0, v3.1 or v4.0 vector; `expected` (`"2"`, `"3"` or `"4"`) requires that major version. Returns `{ ok: true, value: { version, metrics } }` or `{ ok: false, error }`. |
| `cvss3BaseScore(parsed)` | CVSS v3.x base score of a parsed vector, or `null` for other versions. |
| `RULES`, `findRule(idOrCode)` | The rule registry: every rule's `id`, `code`, `group`, `levels`, `summary`, `detail` and `since`. Each finding's `rule` field is one of these ids. |
| `VERSION` | The package version. |
| Types | `ValidationResult`, `DiffResult`, `DiffStatus`, `Finding`, `Level`, `JsonObject`, `JsonValue`, `AnalyzeOptions`, `InputFormat`, `Rule`, `RuleGroup`. |

Malformed JSON is not thrown: it comes back as an `error` finding such as `invalid-json`. `status` is `invalid`
only when the edited (`after`) advisory is invalid; if `before` is invalid there is nothing to compare and
`findings` is empty, so check `before.valid` as well.

Findings can contain text taken from the advisory. The CLI escapes control and invisible characters in it when it
prints a report (see "Security notes"); the library returns that text unescaped, so escape it yourself before
printing it to a terminal.

Stability: rule ids and finding codes are permanent from 0.5.0. The exports above follow semantic versioning from
1.0.0: removing or changing one then needs a major release. Before 1.0.0, a minor release (for example 0.6.0) can
still change them; every such change is listed in `CHANGELOG.md`. The `git-diff` and `batch` commands are not
exported yet; their functions may change in minor releases until they are. See
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## What it checks

**validate** - checks the record against the official OSV schema
([`ossf/osv-schema`](https://github.com/ossf/osv-schema) `validation/schema.json`, release **v1.9.3**,
commit `256a65f`, Apache-2.0, vendored unmodified in `vendor/osv-schema/`). That means, among other
things: required `id`/`modified`; `id` must carry a registered database prefix (`GHSA-`, `CVE-`, ...);
`id`, `aliases`, `related` and `upstream` may contain only letters, digits and `:`, `_`, `.`, `-` (new in schema v1.9.3);
`affected[].package.ecosystem` must be a listed ecosystem (case-sensitive); range events must have
exactly one key, include `introduced`, and not combine `fixed` with `last_affected`; GIT ranges need a
`repo` and full commit hashes; severity vectors must match the CVSS v2/v3/v4 syntax of their `type`;
`affected[].severity` is not allowed when top-level `severity` exists; unknown **top-level** fields are
rejected (custom data belongs in `database_specific`).

On top of the schema it adds a few checks, each reported with its own code:

- CVSS vectors must also contain all mandatory base metrics (the schema's regex accepts partial vectors);
- timestamps must be real calendar dates (`2026-02-31T00:00:00Z` matches the schema's pattern but is not a date);
- `database_specific.cwe_ids` entries must look like `CWE-79`; on GHSA records, `database_specific.severity` should
  be one of GitHub's labels (other databases use their own labels there, so it is not checked on them);
- duplicate keys in the JSON text (which `JSON.parse` would silently collapse), and unsupported / newer `schema_version`;
- GitHub REST/GraphQL advisory objects (not OSV) are recognised and rejected with a pointer to the OSV format.

Problems are `error` (invalid, exit 2) or `warning` (valid but unusual: missing severity, duplicate
references, scheme-less URLs, non-semver versions in a SEMVER range, leading zeros in an npm or SEMVER version, ...). JSON Schema
`format` keywords (`uri`, `date-time`) are treated as annotations, as in the specification's default
mode, so a genuine GitHub record with a scheme-less reference URL is valid with a warning.

**diff** - semantic comparison, independent of key order, array order and formatting. Reordering an array can
change only how a result is displayed: the order of findings and values, which spelling of a URL is shown, and
the indexes in paths:

| Area | Behavior |
| --- | --- |
| `severity[]` (also `affected[].severity`) | Matched by type, so CVSS v3 and v4 (and several entries) stay distinct. Removed = review, changed = review (with metric delta and v3 base score), added = info. |
| `affected[]` | Matched by ecosystem+name; a lone unmatched package in the same ecosystem is treated as a **rename** so its ranges/severity are still compared. Removed/added packages = review. |
| ranges / events | `introduced`, `fixed`, `last_affected`, `limit` added/removed/changed = review, with an explanation (e.g. removing the only `fixed` leaves the range open-ended). Replacing `last_affected` with `fixed` (or the reverse) in a range, with the same number of values on both sides, = one review finding (`range-bound-converted`), because `last_affected` is an inclusive end and `fixed` an exclusive one, so affected status may change and needs checking against the package's release history (the repository's history for a GIT range). Several values of one kind in a range are listed without being paired. Replacing `database_specific.last_known_affected_version_range` with a range's one new end = one review finding (`known-range-converted`), which says whether the two name the same end. Removing that note while the ranges still have an end = review (`known-range-removed`), which says whether the end also changed. With no end left it is an ordinary removed field. A value that changes only in leading zeros = review (`version-spelling-changed`). A range end changing for one package but not for another that had the same version data = review (`sibling-package-unchanged`). Explicit `versions[]` additions/removals = review. |
| references, aliases, related, upstream | Removal = review (lost provenance / cross-references); addition = info. URLs compared ignoring trailing slash and host case. A reference URL corrected to another spelling of the same address (scheme added, http to https, surrounding punctuation or a leading `www.` removed) = one info finding (`reference-url-corrected`) with both spellings; a URL made worse or pointing elsewhere is still a removal and an addition. |
| CWE (`database_specific.cwe_ids`), GitHub severity label | Removal/change = review; addition = info. |
| `id`, `published`, `withdrawn` | Changes = review (withdrawing is flagged). Two exceptions = info: setting a missing `published`, and changing the date of an existing `withdrawn`. |
| `modified` | Updated = **info** (expected). Moving backwards or deleting = review. |
| `summary` / `details` | Wording edits = info. Emptied = review. `details` shrinking below half of its length (if >= 200 chars) = review (heuristic). |
| Everything else | Generic structural diff: a removed field/list item is **never silent** (review); additions and most value changes are info; changed values of fields whose name contains severity/cwe/cve/fix/patch/affect/version/range/score are review. Other keys inside event, severity and reference objects are compared the same way, matched by event value, severity type or URL. |

A change is never declared "wrong" - `review` means "a human should confirm this was intended",
and every such finding says why.

## How this compares

- **Linting one record:** use the OpenSSF
  [OSV linter](https://github.com/ossf/osv-schema/tree/main/tools/osv-linter). It has stable rule IDs, can check
  that packages and versions exist in their registries, and already runs in the CI of several advisory
  databases. AdvisoryGuard's `validate` covers the OSV schema plus a few offline checks (complete CVSS base
  metrics, real calendar dates, duplicate JSON keys, leading zeros) and exists mainly so that `diff` never
  compares invalid data. The two can run side by side.
- **Reviewing an edit:** AdvisoryGuard's `diff` compares two versions of the same record field by field and
  names what was lost or changed. That is its main purpose. No other tool that compares two versions of one
  advisory this way was found when this section was written (December 2026).
- **Reviews by people or by an AI reviewer** see the change in context and can judge whether it is right.
  AdvisoryGuard cannot; it gives the same answer for the same two files every time, offline, so that a
  removed vector or range is never missed silently. It is a complement, not a replacement.

## Limitations (please read)

- **One schema version.** Every record is validated against the single bundled schema (OSV
  v1.9.3), whatever `schema_version` it declares. It does not track upstream automatically; update
  with `npm run update:schema -- <tag>` and re-run the tests. `npm run verify:schema` (needs network)
  proves the vendored file is byte-identical to upstream at the pinned commit.
- **One schema engine.** Validation uses Ajv only; the schema was not cross-checked with a second
  JSON Schema implementation. Ajv's raw oneOf/if-then errors are translated into plainer messages.
- **Tested on real data, not exhaustively.** The test suite includes 11 unmodified GitHub advisories
  (`test/fixtures/real/`). Release 0.3.0 was also checked against a sample of 350 genuine records
  (reviewed and unreviewed, 2019-2026, taken from the start of six month directories, so not a random
  sample), and release 0.4.0 with the v1.9.3 schema against 210 more (the first 30 of seven month
  directories, 2021-2026, reviewed and unreviewed): all validated without errors. It has not been run
  against the whole database.
- **No registry verification.** AdvisoryGuard cannot tell you whether `@acme/parser` exists on
  npm. It flags renames and asks you to check. Registry lookups are deliberately not implemented
  (the tool is offline by design).
- **CVSS v4 scores are not computed**, only v4 vectors are validated and compared metric by metric.
  v3.x base scores are computed from the base metrics (temporal/environmental metrics ignored).
- Rename detection is heuristic: when exactly one unmatched affected entry per ecosystem remains
  on each side it is treated as the same entry. A genuine "replace package A with unrelated package B"
  edit looks the same and is still reported as review.
- A key dropped from an event, severity entry or reference is named only if the same item is on both sides,
  meaning the same event value, severity type or URL. If that identifying value also changed, the item's own
  finding is reported and the dropped key is not named.
- A package or custom field name long enough to make the report larger than Node can hold as one string stops
  the run with an internal error (exit 70). It never gives a pass.
- When changed ranges share no value, the tool cannot know which became which, so a report can pair them
  differently from the edit you made. Every changed value is still reported, though the text report can shorten
  long lists.
- The comparison treats every JSON array as unordered, which is right for advisories but would be
  wrong for order-sensitive data in custom extension fields.
- Matching of unmatched `affected` entries (the rename heuristic) and of their version ranges is bounded
  to 250,000 candidate comparisons per list (per ecosystem in the rename step) and 20 million units of
  scoring work per comparison. A unit is one scored pair plus the size of the pair's smaller token set.
  Beyond those limits the entries or ranges are reported as removed/added, together with a `pairing-limit`
  finding. That finding needs review because the comparison is then incomplete, so allowing the removed and
  added codes is not enough for a run to pass; allow `pairing-limit` as well to accept it explicitly. Lists
  of non-objects, such as strings, give no such finding.
- Those limits cover only that scoring work. They do not cover parsing, validation, exact matching,
  canonicalization, sorting or the other comparers. Custom list fields, severity lists and the other keys
  of events, severity entries and references have only the per-list limit. None of this is a run-time
  guarantee: a crafted custom list of about 1.5 MB took over a minute in one local measurement, and a file
  near the 25 MB size limit can take far longer.
- `sibling-package-unchanged` compares each package's version data as written, so it can only ask whether a
  package was left out. Packages can really differ, and it does not notice packages whose ranges already differed
  before the edit. Only a changed end counts, so a package left behind when another's start changes is not named.
  Allow the code when the difference is intended.
- `known-range-converted` compares strings only. It reads `< Y` and `<= Y`; any other form is reported as not
  naming the same end, even if it does.
- The leading-zero checks read spelling only, and cover range events in `npm` packages and `SEMVER` ranges. They
  cannot tell whether a version was published. Other ecosystems can allow these spellings, so `validate` says
  nothing about them there.
- The tool does not compare versions, so a `range-bound-converted` finding cannot say whether any release
  changes status. Check the package's release history. If a value stays the same on both sides, the finding
  says that this end now includes or excludes it. Several values of one kind in a range are listed without
  being paired.
- It compares two files you provide; it does not fetch advisories or talk to GitHub.
- A newer OSV schema may allow things this version rejects (for example a new ecosystem); you would
  see an `unknown-ecosystem`-style error until the vendored schema is updated.

## Security notes

Input is parsed with `JSON.parse` only (no `eval`, no code or command execution from advisory
content) or the `yaml` package for `.yaml` and `.yml` files, and is size-limited (25 MB for JSON, 1 MiB for text read as YAML)
and depth-limited. Control characters other than tab, and line-break,
bidirectional, zero-width and other default-ignorable characters, in advisory text and file names are
escaped before being printed, in text and JSON output and in usage errors. The JSON parses back to the same
values. Text that uses these characters legitimately, such as a Persian ZWNJ or a joined emoji, is shown
with escapes in the report only. A value that literally contains the text `\u200b` can look the same as the
real character in text output; JSON output tells them apart. Lookalike letters from other alphabets are not
detected. Tests check the output bytes, not how any terminal draws them. Files are opened read-only. The
shipped source contains no network or dynamic-code APIs, and `npm run verify:pack` runs the installed CLI with
all network access blocked to confirm it. The only child process is the local `git` executable in `git-diff`,
started without a shell and with a fixed list of read-only plumbing commands (`rev-parse`, `merge-base`,
`diff-tree`, `diff-index`, `cat-file`). A revision that starts with `-` is refused before git runs. On Windows,
`git` is looked up only in the absolute directories on `PATH`, never in the current directory, so a `git.exe`
inside the repository being checked is not run. Every call
disables git's transports (`protocol.allow=never`) and lazy fetching (`GIT_NO_LAZY_FETCH=1`), so an object
missing from a partial clone is reported as unavailable instead of being downloaded. `npm audit` reports no known vulnerabilities at
release time.
This is a review aid, not a security boundary: it cannot decide whether an advisory is *correct*.

## Platforms

Pure JavaScript, so there is nothing platform-specific to compile. The GitHub Actions workflow runs the
full pipeline on Ubuntu, macOS and Windows with Node 22 and 24, and installs the packed tarball on Node 20
(the minimum supported version) on the same three systems. The first run of this workflow passed on
all three systems. See `CHANGELOG.md` for what has been verified for each release.

## Development

```sh
npm ci
npm run check         # typecheck + lint + tests + build (needs Node >= 22.12 for the test runner)
npm run coverage      # tests with coverage of src/; fails below the floor in vitest.config.ts
npm run verify:pack   # pack, install into a fresh temp project, run the installed CLI offline
npm run verify:schema # (network) vendored OSV schema == upstream at the pinned commit
```

How to contribute, the testing policy and the review process: [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: [SECURITY.md](SECURITY.md). Governance: [GOVERNANCE.md](GOVERNANCE.md).
How releases are made and how to verify one: [docs/RELEASING.md](docs/RELEASING.md).

Third-party material: see `THIRD_PARTY_NOTICES.md` (OSV schema: Apache-2.0; test data: CC BY 4.0).

## Cite

To cite AdvisoryGuard, use the metadata in [CITATION.cff](CITATION.cff). Releases are archived on Zenodo. The
DOI [10.5281/zenodo.25306881](https://doi.org/10.5281/zenodo.25306881) stands for all versions and always points
to the latest one. Each version has its own DOI; for example, 0.4.0 is
[10.5281/zenodo.25306882](https://doi.org/10.5281/zenodo.25306882).

## License

MIT (c) zuhairhalawa
