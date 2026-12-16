# AdvisoryGuard v0.4.0

The vendored OSV schema moves to v1.9.3, the repository becomes a GitHub Action, and this is the first release
meant to be built, signed and published by the release workflow, so it can be checked against the source. There
is no new CLI command or option, and no finding code changed.

## Who should update

- Anyone who validates records that use the ecosystems `Raspberry Pi OS`, `Liberica JDK` or `Liberica NIK`, or
  ids starting with `GRADLE-` or `RPI-`. Version 0.3.0 rejects them.
- Anyone who wants to run AdvisoryGuard as a GitHub Action, or to verify where the package came from.

No known vulnerability in the tool itself is fixed here. CodeQL's first full scan led to two small hardening
changes, listed under "Behaviour changes to check".

## Behaviour changes to check

| Change | Who it affects |
| --- | --- |
| `id`, `aliases`, `related` and `upstream` may contain only letters, digits and `:`, `_`, `.`, `-` (OSV schema v1.9.3). Anything else is the new error `invalid-identifier-characters`, exit code 2. A wrong prefix is still reported as `invalid-id-prefix`. | Records with spaces, slashes or invisible characters in identifiers |
| The ecosystems `Raspberry Pi OS`, `Liberica JDK`, `Liberica NIK` and the id prefixes `GRADLE-`, `RPI-` are accepted. | Records that 0.3.0 rejected for these |
| `validate` also warns when a reference URL uses the `vbscript:` scheme (`unsafe-url-scheme`, a warning), as it already did for `javascript:` and `data:`. | Records with such a reference |
| Each file is opened once, then checked and read through that open file, so the 25 MB limit and the regular-file check hold even if the file is replaced or grows while it is read. A named pipe is refused without waiting. An unreadable file is reported as "Cannot access" instead of "Cannot read"; the exit code is still 3. | Scripts that match the text of that error message |

## How the schema update was tested

- Two new unit tests cover the identifier rule for each of the four fields and the new ecosystems and prefixes.
  The suite has 531 tests.
- 210 unmodified records from the GitHub Advisory Database (the first 30 of seven month directories: reviewed
  2021-05, 2023-08, 2025-03, 2026-06 and 2026-11, unreviewed 2024-02 and 2026-11, at commit `7a4b863` of
  2026-12-16) were validated with 0.3.0 and with this release. All 210 were valid with both, and no exit code
  changed. The sample is not random, and it is not the whole database.

## GitHub Action

```yaml
- uses: zuhairhalawa/AdvisoryGuard@v0.4.0   # better: this release's full commit SHA
  with:
    command: diff
    before: ${{ runner.temp }}/before.json
    after: advisories/GHSA-xxxx-xxxx-xxxx.json
```

It runs `advisoryguard@0.4.0` from npm after checking registry signatures and provenance, prints the report, adds
it to the job summary, and sets the outputs `exit-code`, `status` and `report`. The check itself stays offline.
See [docs/github-action.md](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.4.0/docs/github-action.md) and
the example pull-request workflow in `docs/examples/advisory-review.yml`.

## Verifying this release

This release was built by the release workflow on a GitHub-hosted runner from the tagged commit. It carries:

- npm provenance on the registry (`npm audit signatures` checks it);
- `SHA256SUMS` for the tarball on this release;
- `advisoryguard-0.4.0.tgz.sigstore.json`, a signed SLSA build provenance attestation
  (`gh attestation verify` checks it).

The steps, including how to rebuild the tarball from the tag and compare it, are in
[Verify a release](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.4.0/docs/RELEASING.md#verify-a-release).
Versions 0.1.0 to 0.3.0 were published by hand and have none of these.

## Project and process

- `CONTRIBUTING.md` with a written testing policy, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `CITATION.cff`, an
  issue form and a pull request template. `SECURITY.md` lists supported versions, best-effort response aims and
  the disclosure policy.
- Coverage of `src/` is measured in CI: statements 95.30%, branches 87.62%, functions 100%, lines 97.13%. CI fails
  if it drops below a floor just under those values.
- CodeQL, OpenSSF Scorecard and Dependabot are configured, and every GitHub Action used is pinned to a full commit.
- The README's account of the founding incident is corrected: automated review on advisory pull requests
  sometimes does point out such a loss. AdvisoryGuard is described as a deterministic, offline complement, and a
  new section compares it with the OpenSSF OSV linter.

## What this does not change

The limits in the README still apply. In particular, every record is validated against one bundled schema
whatever `schema_version` it declares, and the tool does not compare versions.
