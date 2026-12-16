# Releasing

A version tag runs [`release.yml`](../.github/workflows/release.yml). It checks the release, packs the tarball,
signs a build attestation for it, uploads it to npm's stage queue with provenance, and creates a **draft**
GitHub release with the tarball, `SHA256SUMS` and the signed bundle. Nothing becomes public until the maintainer
approves the staged package with 2FA on npm and then publishes the draft.

| Job | Permissions | What it does |
| --- | --- | --- |
| `build` | `contents: read` | Checks the tag and the release documents, runs `npm run check`, `verify:schema` and `npm audit`, packs and tests the tarball, writes `SHA256SUMS` and the build facts |
| `attest` | `id-token`, `attestations: write` | Signs a SLSA build provenance attestation for the tarball |
| `stage` | `id-token` (environment `npm-release`) | Checks the tarball's SHA-256, runs `npm stage publish --provenance` |
| `draft-release` | `contents: write` | Creates the draft release with the three files |

**Status:** versions 0.1.0 to 0.3.0 were published by hand and have no provenance. The earlier, single-job
version of this workflow passed its dry run on a pull request on 2026-11-06. The current four-job version has not
run on GitHub yet, and no real upload has ever run, so 0.4.0 is also the workflow's first real test. Open the
pull request that brings in this version of the workflow first: it runs the dry run.

## One-time setup

These are settings on GitHub, npm and Zenodo. Only the maintainer can change them.

1. **GitHub environment `npm-release`.** Repository Settings, Environments, New environment `npm-release`. Under
   "Deployment branches and tags" choose "Selected branches and tags" and add the tag rule `v*`, so that only a
   version tag can use it. (The workflow creates the environment without rules if it does not exist; the rule is
   what makes it useful.)
2. **npm trusted publisher.** See step 3 below. It must be done right before the first tag, because npm removes a
   new trusted publisher that has no successful publish within 2 days.
3. **Zenodo** (only for a DOI). Sign in to Zenodo with GitHub, open the GitHub page in the Zenodo account menu,
   press "Sync now" and switch on `zuhairhalawa/AdvisoryGuard`. Zenodo archives releases that are *published*
   after the switch is on, so do this before publishing the draft. Zenodo reads `CITATION.cff`.
4. **Immutable releases** (optional). Repository Settings, section Releases, "Enable release immutability". It
   applies only to releases published afterwards. A published release's tag and assets can then no longer be
   changed or deleted (the title and notes still can), and GitHub adds a release attestation. The
   draft-then-publish flow below is the one GitHub recommends for it. The cost: a mistake in a published
   release's files can only be fixed with a new version.

## Steps for each release

### 1. Prepare the version

In a pull request:

```sh
npm version <version> --no-git-tag-version --ignore-scripts
```

and update, for the same version:

- `CITATION.cff`: the line `version: <version>`;
- `CHANGELOG.md`: a section headed exactly `## <version>`;
- `docs/release-notes-v<version>.md`: the release notes;
- `README.md`: the tarball name in "From source", and any version in examples.

The workflow refuses a tag if the notes file, the changelog section or the `CITATION.cff` version is missing.
Merge the pull request once CI passes.

### 2. Check that main is ready

```sh
git fetch origin
git switch --detach origin/main
npm ci && npm run check && npm run coverage && npm run verify:pack && npm audit --audit-level=moderate
```

### 3. Allow the workflow to upload (first time, or if it has expired)

Do this right before tagging. npm does not check these values when you save them, so a mistake only shows up
when the workflow runs.

On npmjs.com, open the package's Settings, then Trusted Publisher, then GitHub Actions:

| Field | Value |
| --- | --- |
| Organization or user | `zuhairhalawa` |
| Repository | `AdvisoryGuard` |
| Workflow filename | `release.yml` |
| Environment name | `npm-release` |
| Allowed actions | Leave `npm publish` and `npm dist-tag` unticked, so that only staging is allowed |

Or with npm 11.15 or later, logged in as a maintainer:

```sh
npm trust github advisoryguard --file release.yml --repo zuhairhalawa/AdvisoryGuard --env npm-release --allow-stage-publish
npm trust list advisoryguard
```

### 4. Tag the merged commit

```sh
git fetch origin
git tag -a v<version> <merge-commit> -m "AdvisoryGuard v<version>"
git push origin refs/tags/v<version>
```

The workflow stops if the tag does not match `package.json`, if the commit is not on `main`, or if the version is
already on npm. Never move a tag or reuse a version.

### 5. Check what was staged, then approve it

The `build` job's summary lists the commit, the Node and npm versions, the sha1, the integrity and the SHA-256.
Compare them with what npm holds:

```sh
npm stage list advisoryguard
npm stage view <stage-id>            # shasum and integrity must match the build summary
npm stage download <stage-id>        # optional: then compare its SHA-256 with SHA256SUMS
npm stage approve <stage-id>         # asks for 2FA
```

or use the Staged Packages page on npmjs.com. Do not use a recovery code for this: npm places a 72-hour hold on
publishing after one is used.

### 6. Check the published package

```sh
npm view advisoryguard@<version> version dist.shasum dist.integrity dist.attestations
npx --yes advisoryguard@<version> --version
```

`dist.attestations` must be present. The package page on npmjs.com shows the provenance.

### 7. Publish the draft release

On GitHub, open the draft release for `v<version>`. It already has the notes, the tarball, `SHA256SUMS` and the
signed bundle. To list or update the GitHub Action on the Marketplace, tick "Publish this Action to the GitHub
Marketplace" and choose the categories. Then publish. If Zenodo is switched on, it archives the release and
mints a DOI within minutes.

### 8. Verify the release

Run [Verify a release](#verify-a-release) once against the published files.

## If something goes wrong

- **The upload fails with an authentication error:** the trusted publisher is probably missing, expired or has a
  wrong value. Fix it on npmjs.com and re-run the failed jobs. The tag does not need to change.
- **The checks fail:** fix the problem under a new version. Do not move the tag.
- **The staged package is wrong:** reject it (`npm stage reject <stage-id>` or the Staged Packages page), delete
  the draft release, and release a new version.
- **The draft release was not created** (for example the `draft-release` job failed after staging): re-run that
  job, or create the release by hand from the `release` and `signature` artifacts of the run.

## Verify a release

Anyone can check a release from 0.4.0 on. Replace `0.4.0` with the version.

**1. Checksums.** Download the tarball and `SHA256SUMS` from the GitHub release:

```sh
gh release download v0.4.0 --repo zuhairhalawa/AdvisoryGuard
sha256sum --check SHA256SUMS          # macOS: shasum -a 256 -c SHA256SUMS
```

**2. Same bytes as npm.** The file on npm is the file on the release:

```sh
npm pack advisoryguard@0.4.0          # downloads the registry tarball
sha256sum advisoryguard-0.4.0.tgz     # must equal the line in SHA256SUMS
```

**3. Build attestation.** It proves that this repository's release workflow built the tarball from the tag:

```sh
gh attestation verify advisoryguard-0.4.0.tgz --repo zuhairhalawa/AdvisoryGuard \
  --signer-workflow zuhairhalawa/AdvisoryGuard/.github/workflows/release.yml \
  --source-ref refs/tags/v0.4.0
```

Add `--bundle advisoryguard-0.4.0.tgz.sigstore.json` to use the bundle attached to the release instead of
fetching it. For a check with no network at all, save the trust root first with
`gh attestation trusted-root > trusted_root.jsonl` and add `--custom-trusted-root trusted_root.jsonl`.

**4. npm provenance.** In any project that installed the package:

```sh
npm audit signatures                  # checks registry signatures and provenance attestations
```

**5. Release attestation** (only if immutable releases were enabled before the release was published):

```sh
gh release verify v0.4.0 --repo zuhairhalawa/AdvisoryGuard
gh release verify-asset v0.4.0 advisoryguard-0.4.0.tgz --repo zuhairhalawa/AdvisoryGuard
```

**6. Rebuild it yourself.** The release notes name the commit and the Node and npm versions used. With the same
versions:

```sh
git clone https://github.com/zuhairhalawa/AdvisoryGuard.git
cd AdvisoryGuard
git checkout v0.4.0
npm ci
npm pack
gzip -dc advisoryguard-0.4.0.tgz | sha256sum   # compare with "SHA-256 of its uncompressed tar stream" in the notes
```

Compare the uncompressed tar stream, not the `.tgz`. In a test on 2026-12-16 with Node 24.24.0 and npm 11.21.3,
two clean builds on one Mac gave byte-identical tarballs, and a build in a Linux container gave the same tar
stream but different gzip bytes. So the contents are reproducible; the compression can differ by platform.

## Checking the workflow without releasing

Pull requests that change `release.yml`, and manual runs from the Actions tab, do everything except signing, the
upload and the release. They end with `npm stage publish --dry-run`, using a throwaway version number, because
npm refuses even a dry run for a version it already has.
