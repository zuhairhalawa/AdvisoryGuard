# Governance

## Model

AdvisoryGuard is a single-maintainer project. The maintainer is
[@zuhairhalawa](https://github.com/zuhairhalawa), who created it, owns the GitHub repository and the npm package,
and makes the final decision on every change, release and policy. There is no steering group, no company behind
the project and no paid support. The maintainer is a volunteer who works on the project in spare time, so the
response times in this file and in [SECURITY.md](SECURITY.md) are aims, not guarantees.

Decisions are made in public where possible: in issues, pull requests and discussions, with the reason written
down. Security reports are the exception and are handled privately (see [SECURITY.md](SECURITY.md)).

## Roles

| Role | Who | What they can do |
| --- | --- | --- |
| Maintainer | @zuhairhalawa | Everything below, plus merging, releasing, repository settings, npm package settings, handling security reports and code of conduct reports |
| Contributor | Anyone | Open issues, discussions and pull requests, review pull requests |

There are no other roles with write access today. If someone becomes a regular contributor, the maintainer may
invite them as a second maintainer; that change, and the permissions it carries, will be recorded in this file.

## Maintainer responsibilities

The maintainer:

- reviews pull requests and responds to issues, aiming for a first response within two weeks;
- keeps `main` releasable: CI passing, coverage at or above the floor, `npm audit` clean, the vendored OSV
  schema verified;
- handles vulnerability reports as described in [SECURITY.md](SECURITY.md), with the aims stated there;
- releases only through the release workflow, as described in [docs/RELEASING.md](docs/RELEASING.md), and
  approves each staged npm version with two-factor authentication;
- keeps two-factor authentication enabled on the GitHub and npm accounts that control the project;
- records user-visible changes in `CHANGELOG.md` and in release notes, including changes to finding codes;
- enforces the [code of conduct](CODE_OF_CONDUCT.md).

## How changes are decided

- Bug fixes and small improvements with tests are merged once CI passes and the maintainer has reviewed them.
- New findings, new options, changes to finding codes, exit codes or the JSON output, and new runtime
  dependencies are discussed in an issue first. The maintainer decides, and writes down why.
- The maintainer's own changes also go through pull requests and CI. Because there is no second reviewer, they
  are not independently reviewed; this is a known limit of a one-person project.

## Continuity

**Open item.** If the maintainer became unavailable, nobody else could currently merge changes, publish to npm or
change repository settings. A continuity arrangement (for example a trusted second person with access to the
repository and the npm package, or a documented handover) has not been decided. Until it is, users should be
aware that the project depends on one person.

The code is MIT licensed, so anyone can fork it and continue under a new name at any time.

## Changes to this document

Changes to governance are made by pull request, like any other change, and are noted in the changelog.
