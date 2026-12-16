# Git mode

`advisoryguard git-diff` compares the advisory files that differ between two git revisions, or between a
revision and the index. Both versions of each file are read from the git object database with plumbing
commands, so nothing needs to be checked out and the working tree is never read or written.

```text
advisoryguard git-diff <base>..<head>    [options] [-- <path>...]
advisoryguard git-diff <base>...<head>   [options] [-- <path>...]
advisoryguard git-diff <base> <head>     [options] [-- <path>...]
advisoryguard git-diff --staged [<base>] [options] [-- <path>...]
```

| Form | Compares |
| --- | --- |
| `A..B` or `A B` | the tree of `A` with the tree of `B` |
| `A...B` | the merge base of `A` and `B` with `B`: what a pull request from `B` into `A` changes |
| `--staged [A]` | `A` (default `HEAD`) with the index: what the next commit would change |

Before a repository's first commit, `--staged` without a revision compares the index with the empty tree, as
`git diff --staged` does, so every staged file counts as added. An omitted side of `..` or `...` means `HEAD`, as
in git. Revisions are anything `git rev-parse` accepts (branches, tags, commit ids, `HEAD~2`), except that a
revision may not start with `-`.

## Which files

- Regular files whose names end in `.json`. Symbolic links and submodules are skipped.
- Paths after `--` limit the files, as in `git diff -- <path>`. In a repository that also has other JSON files
  (such as `package.json`), pass the advisory directory: `-- advisories/`. The `--` comes after the command and
  its revisions; a `--` before the command only ends the options, as in 0.4.1.
- Changes are reported per file:

| Change | Result |
| --- | --- |
| modified | the two versions are compared exactly as `advisoryguard diff` compares two files |
| added | the new file is validated (`advisory-file-added`, informational); invalid data exits 2 |
| deleted | `advisory-file-deleted` needs review |
| moved | a file deleted under one path and added under another with the same file name, when that name occurs once on each side, is compared as one record (`advisory-file-moved`, informational) |

GitHub moves an advisory from `advisories/unreviewed/` to `advisories/github-reviewed/` when it is reviewed, and
the file name is the advisory id, which is why moves are paired by file name. Git's own rename detection is
switched off (`--no-renames`), because its similarity score could pair different files and depends on git's
configuration.

## Output and exit code

The text report has one section per file, sorted by path, then a summary line. `--json` gives an object with
`source` (the range, and the full ids of the two commits), `status`, `summary` and `files[]`; each file has the
same `findings` and `validation` as the `diff` report. The exit code is the worst over all files:

| Code | Meaning |
| --- | --- |
| 0 | nothing needs review |
| 1 | at least one change needs review (`--fail-on invalid` turns this into 0) |
| 2 | at least one edited or added advisory is invalid |
| 3 | usage error, a git problem, or a file that could not be read; the report still lists every other file |

`--allow` works as for `diff` and applies to every file.

## Offline and read-only

Git mode runs the local `git` executable without a shell, with these commands only: `rev-parse`, `merge-base`,
`diff-tree`, `diff-index --cached` and `cat-file`. Every call sets `-c protocol.allow=never` (no transport can be
used) and `GIT_NO_LAZY_FETCH=1` (no missing object is fetched; this variable needs git 2.44 or later, and on older
versions the disabled transports have the same effect), and `GIT_OPTIONAL_LOCKS=0` (the index is not refreshed).
In a partial or shallow clone, a file whose contents are not present locally is reported as an error for that
file. Files larger than 25 MB are not read (YAML: 1 MiB, unless the file's text is JSON). File contents are read
in `cat-file` calls of at most 64 MiB each, one call at a time, so a change of any total size is read; if git
fails on one call, the files it held are errors and every other file is still compared.

On Windows, Node.js would look for `git` in the current directory before `PATH`, so git mode looks it up itself,
in the absolute directories on `PATH` only (`git.com`, then `git.exe`, in each). A `git.exe` committed to the
repository being checked, or found through a relative `PATH` entry, is never run.

Git 2.24 or later is needed (for `rev-parse --end-of-options`).

## Examples

```sh
# What a pull request branch changes, as the reviewer sees it
advisoryguard git-diff origin/main...HEAD -- advisories/

# Every advisory changed by the last commit
advisoryguard git-diff HEAD~1..HEAD

# Before committing: what is staged
advisoryguard git-diff --staged -- advisories/

# One file between two tags
advisoryguard git-diff v1.0..v1.1 -- advisories/github-reviewed/2024/01/GHSA-xxxx-xxxx-xxxx/GHSA-xxxx-xxxx-xxxx.json
```
