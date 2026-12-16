# AdvisoryGuard v0.4.1

A small release for the GitHub Action's metadata and the citation metadata. No source code changed: the CLI, the
library, every finding code and every exit code behave as in 0.4.0.

## Who should update

Nobody needs to update for a change in behavior, because there is none. Version 0.4.0 remains valid and is not
affected. Update to 0.4.1 if you want the shorter action description or the DOI in the citation metadata.

## What changed

- **Action description.** GitHub Marketplace requires an action's `description` to be fewer than 125 characters.
  The one in 0.4.0 had 187. It now has 107: "Validate an OSV advisory, or diff two versions of one and flag
  removed CVSS vectors, ranges and references." The action's name, branding, inputs, outputs and behavior are
  unchanged. This meets that requirement for a Marketplace listing; the release itself does not list the action.
- **Citation metadata.** `CITATION.cff` now has the Zenodo DOI
  [10.5281/zenodo.25306881](https://doi.org/10.5281/zenodo.25306881). That DOI stands for all versions and always
  points to the latest one. The README has a DOI badge and a short "Cite" section.
- **Examples.** The README, `docs/github-action.md` and the example workflow now show `@v0.4.1`.

## Version 0.4.0

Version 0.4.0 keeps its own DOI, [10.5281/zenodo.25306882](https://doi.org/10.5281/zenodo.25306882), and its
release, tag and npm package are not changed. See the
[0.4.0 release notes](https://github.com/zuhairhalawa/AdvisoryGuard/blob/v0.4.0/docs/release-notes-v0.4.0.md).

## What this does not change

The limits in the README still apply.
