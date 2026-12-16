# Security policy

AdvisoryGuard is an offline, read-only command line tool. It never opens network connections, never executes
content from the files it reads, and never writes to them. The GitHub Action in this repository installs the
published npm package and then runs the same CLI.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.4.x | Yes |
| 0.3.x and older | No. Upgrade to the latest release. |

Only the latest released minor version receives fixes. Before 1.0, a fix is released as a new patch or minor
version; older versions are not patched.

## Reporting a vulnerability

Report it privately through GitHub:
**<https://github.com/zuhairhalawa/AdvisoryGuard/security/advisories/new>**
(the "Report a vulnerability" button on the repository's Security tab). Please do not open a public issue,
discussion or pull request for a vulnerability.

Useful things to include:

- the AdvisoryGuard version and how you ran it (CLI, library or GitHub Action), with the operating system and
  Node.js version;
- the input files or a way to make them, the command, and what happened;
- what an attacker could achieve, as you see it.

### What counts as a vulnerability here

In scope: a crafted advisory file or file name that makes AdvisoryGuard crash, hang far beyond the documented
limits, execute code, read or write files other than the ones it was given, make a network request, or print
output that hides or misstates a finding (for example a terminal escape sequence that gets through the
sanitizer). Also in scope: a problem in the release process or in the GitHub Action that could let someone
publish or run code that did not come from this repository.

Not in scope: whether an advisory's content is correct (AdvisoryGuard is a review aid and cannot decide that),
the documented limitations in the README, and vulnerabilities in development-only dependencies that do not ship
in the npm package. Those can be ordinary issues.

## What to expect

AdvisoryGuard has a single volunteer maintainer who works on it in spare time. These are aims, not guarantees:

- a first reply within 14 days of your report;
- for a confirmed vulnerability of medium severity or higher, a fixed release within 60 days of the report where
  that is possible, and if it is not, a published advisory that explains the risk and any workaround;
- replies in the private report when there is news.

If you have had no reply after 14 days, add a comment to the private report.

## Disclosure policy

This project uses coordinated disclosure. When a fix is released, the maintainer publishes a GitHub security
advisory for the repository, requests a CVE identifier through GitHub when appropriate, names the fixed version
in the changelog and release notes, and credits the reporter unless they prefer not to be named. If no fix is
possible, the advisory explains the risk and any workaround instead. Please keep the details private until the
advisory is published, or until 90 days after your report, whichever comes first. If a vulnerability is already
public or being exploited, please say so in the report.

## Verifying what you install

Releases made by this repository's release workflow (0.4.0 and later) are built on GitHub-hosted runners and
carry npm provenance, a SHA-256 checksum file and a signed build attestation. See
[Verify a release](docs/RELEASING.md#verify-a-release). Versions 0.1.0 to 0.3.0 were published by hand and have
none of these.
