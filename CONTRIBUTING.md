# Contributing to AdvisoryGuard

Thank you for looking. AdvisoryGuard has one maintainer (see [GOVERNANCE.md](GOVERNANCE.md)), so the process
below is small on purpose. It exists so that every change is tested, reviewed and recorded in the same way.

## Ways to contribute

- **Report a bug or a wrong finding.** Open an [issue](https://github.com/zuhairhalawa/AdvisoryGuard/issues).
  Include the AdvisoryGuard version (`advisoryguard --version`), the command, the exit code, and the smallest
  pair of advisory files that shows the problem. Public advisory records are fine to attach. Do not attach
  advisory data that is not public yet.
- **Report a vulnerability in AdvisoryGuard itself.** Do not open an issue. Follow [SECURITY.md](SECURITY.md).
- **Ask a question or propose an idea.** Use [Discussions](https://github.com/zuhairhalawa/AdvisoryGuard/discussions)
  or an issue.
- **Send a change.** Open a pull request against `main`. For anything larger than a small fix, such as a new
  finding, a new option or a change to an existing finding code, open an issue first so that the design can be
  agreed before you write it.

## How a change gets in

1. Fork the repository and create a branch from `main`.
2. Make the change, with tests (see the testing policy below).
3. Run `npm run check` and `npm run coverage` locally. Both must pass.
4. Add a line to `CHANGELOG.md` under a heading for the next version. Say what changed for a user, not how.
5. Open a pull request. Describe what the change does and why, and how you tested it.
6. CI runs the full pipeline on Ubuntu, macOS and Windows with Node 22 and 24, installs the packed tarball on
   Node 20, measures coverage, runs `npm audit`, checks the vendored OSV schema, and runs CodeQL. All of it must
   pass.
7. The maintainer reviews the pull request and merges it, asks for changes, or explains why it will not be
   merged. The maintainer aims to give a first response within two weeks. This is a one-person project, so it
   can take longer; a polite reminder in the pull request is welcome.

## Requirements for every change

- **Tests.** See the testing policy. A pull request that changes behaviour without a test will not be merged.
- **Type checking and linting.** `npm run typecheck` and `npm run lint` must pass with no new warnings or
  disabled rules. The TypeScript configuration is strict; do not weaken it.
- **No network, no child processes, no dynamic code.** The shipped CLI must stay offline. Do not add code in
  `src/` that opens network connections, starts processes, or evaluates code. `npm run verify:pack` runs the
  installed CLI with networking blocked to check this.
- **No new runtime dependency** without an issue that explains why. The package has one (`ajv`) and every new
  one becomes part of every user's supply chain.
- **Output safety.** Text that comes from an advisory file must go through the existing sanitizers in
  `src/core/util.ts` before it is printed. Add a test if you print anything new.
- **Finding codes are part of the interface.** Scripts use them in `--allow` lists. Do not rename or remove a
  code, or change what it covers, without a changelog entry that says what users must check.
- **Commit messages** follow the style already in the history: a short prefix such as `feat(diff):`, `fix:`,
  `test:`, `docs:`, `ci:` or `build(deps):`, then a plain sentence. The body says why.

## Testing policy

1. **Every change in behaviour comes with a test** in `test/` that fails without the change and passes with it.
   This covers new findings, changed findings, new options and changed exit codes.
2. **Every bug fix comes with a regression test** that reproduces the bug.
3. **Tests use real data where possible.** `test/fixtures/real/` holds unmodified advisories from the GitHub
   Advisory Database, pinned to one commit (see its README). Synthetic files must say that they are synthetic.
4. **Coverage must not fall.** `npm run coverage` fails when statement, branch, function or line coverage of
   `src/` drops below the floor in `vitest.config.ts`. The floor sits just below the measured values. Raise it
   when coverage rises. Never lower it to make a change pass, and never delete or skip a test to make a run pass.
5. **Tests must not use the network.** They run offline in CI.

## Running the suite

Development needs Node.js 22.12 or later (the test runner needs it). The published CLI runs on Node.js 20 or
later.

```sh
npm ci
npm run check          # typecheck, lint, tests, build
npm run coverage       # tests with coverage of src/, fails below the floor
npm run verify:pack    # pack, install into a temporary project, run the installed CLI with networking blocked
npm run verify:schema  # needs network: the vendored OSV schema equals upstream at the pinned commit
npx vitest run test/diff.test.ts   # one test file
```

## Where things are

| Path | What it holds |
| --- | --- |
| `src/cli/` | Argument parsing, exit codes, help text |
| `src/core/validate.ts` | Schema validation and the extra checks, with their finding codes |
| `src/core/diff/` | The comparers for `diff`; finding codes are defined where they are raised |
| `src/core/load.ts` | Reading and parsing files, size and depth limits, duplicate keys |
| `src/report/` | Text and JSON output |
| `vendor/osv-schema/` | The vendored OSV schema, its licence and its pinned hash |
| `test/` | Vitest test files and fixtures |
| `action.yml`, `action/run.sh` | The GitHub Action (see `docs/github-action.md`) |

## Legal

AdvisoryGuard is MIT licensed. By opening a pull request you agree that your contribution is licensed under the
same licence, as section D.6 of the
[GitHub Terms of Service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service#6-contributions-under-repository-license)
already provides ("inbound = outbound"). You must have the right to contribute what you send.

The project does not require a Developer Certificate of Origin sign-off (`git commit -s`) at present. Reason:
there is one maintainer and few outside contributions, the licence is permissive, and the terms above already
cover the licence grant, so a sign-off check would add a step for contributors without changing who owns what.
This will be reconsidered if the project gains another maintainer or regular outside contributors.

## Conduct

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
