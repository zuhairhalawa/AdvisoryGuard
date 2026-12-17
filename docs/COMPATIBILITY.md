# Compatibility policy

AdvisoryGuard follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) from version 1.0.0. This
page says what counts as the public interface, and which kind of release may change each part of it.

Rule ids and finding codes are permanent from 0.5.0, the first release with rule ids (see "Rule ids and finding
codes" below). The rest of this policy applies from 1.0.0: before it, a minor release (0.x.0) may still change
commands, options, exit codes, JSON output, Action inputs and library exports, and the changelog lists every such
change. Releases before 0.5.0 made no promise.

## What is stable

| Interface | Stable? | Notes |
| --- | --- | --- |
| Commands and options (`validate`, `diff`, `git-diff`, `batch`, `rules`, and their options) | yes | Removing or renaming one is a major change. Adding one is a minor change. |
| Exit codes (0, 1, 2, 3, 70) | yes | The meaning of each code never changes within a major version. |
| Rule ids (`AG001` ...) and finding codes (`severity-removed` ...) | yes, permanently | See below. |
| JSON output (`--json`) | yes, versioned by `outputSchemaVersion` | See below. |
| GitHub Action inputs and outputs | yes | Same rules as the command-line options. |
| Library exports listed in the README ("Library API") | yes | Removing an export or changing its signature or result shape incompatibly is a major change; new exports and new optional parameters are minor. Anything not exported from the package entry point is internal. |
| Text output | no | Written for people. Wording, layout and colours may change in any release. Scripts should use `--json`. |
| Finding messages and `why` texts | no | Also in JSON: they are explanations, not data. Match on `rule` or `code`. |

## Rule ids and finding codes

- Every rule has an id (`AG` and three digits) and a code. Both are permanent: an id is never renumbered, never
  given to another rule and never removed, and the same holds for codes. `test/fixtures/rule-ids.json` is an
  append-only list of every id and code ever assigned, and the test suite fails if any entry changes or
  disappears.
- **New rules** may be added in minor releases. A new rule at `review` level can make a run that passed before
  exit 1. Pin an exact version (for example `advisoryguard@1.2.3`, or the Action at a full commit hash) if that
  must never happen without a deliberate upgrade. The changelog lists every new rule under "Rules".
- **Changing a rule's level** to a stricter one (for example `info` to `review`) is allowed in a minor release and
  is listed in the changelog. Making a rule less strict is allowed in any release.
- **Retiring a rule** (no longer reporting it) needs a major release. The id stays in the registry, marked as
  retired, and `--allow` with a retired id or code is still accepted without error.
- **Changing what a rule detects** in a way that makes it report noticeably more often is a minor change and is
  listed in the changelog; fixing a false positive or a false negative can happen in a patch release.
- `--allow` accepts ids and codes interchangeably, so existing allow lists keep working.

## JSON output

`outputSchemaVersion` (currently `1`) is an integer that changes only when the JSON output changes
incompatibly. Consumers should check it and ignore fields they do not know.

| Change | Release | `outputSchemaVersion` |
| --- | --- | --- |
| A new field anywhere | minor | unchanged |
| A new value of an open set: a finding `code` or `rule`, a `source.kind`, a `change` kind | minor | unchanged |
| A new `level` or a new top-level or per-file `status` value | major | incremented |
| A field removed or renamed, or its type or meaning changed | major | incremented |

The order of keys and of array items is deterministic: the same input given to the same version always produces
the same bytes (see "Deterministic output" in the README). The order of findings may change in a minor release.

## Data and environment

- **The bundled OSV schema** is updated in minor releases. A newer schema can make records valid or invalid that
  were not before; the changelog says so.
- **Node.js**: support for a Node.js major version is dropped only in a major release, and only after that
  version has reached its end of life.
- **Git** (for `git-diff`): the oldest supported git version is raised only in a major release.

## Deprecation

Before an interface is removed in a major release, the previous minor release documents the replacement in the
changelog and, where possible, prints a notice on standard error when the old form is used.
