# Batch mode

`advisoryguard batch` compares many advisory files in one run: two directory snapshots of a database, or a list
of before/after pairs. Each file is compared exactly as `advisoryguard diff` compares two files, and the report
adds a summary.

```text
advisoryguard batch <before-dir> <after-dir> [options]
advisoryguard batch --pairs <list-file>     [options]
```

## Two directory snapshots

Typical uses: an export or conversion run compared with the previous one, or a database checked out at two
dates. Regressions like the 2023 conversion change that removed `last_affected` events from many advisories at
once ([github/advisory-database#1800](https://github.com/github/advisory-database/issues/1800)) show up as one
report over every changed record.

- Every regular file whose name ends in `.json`, at any depth, is included. Symbolic links are not followed.
- Files are paired by their path relative to each directory. Files with identical bytes are counted but not
  listed (the header says how many). The 25 MB limit applies to this comparison too: a file over the limit is an
  error for that file, even when both sides are identical.
- A file only in the before directory is deleted (`advisory-file-deleted`, needs review); a file only in the
  after directory is added and validated (`advisory-file-added`, informational).
- A deleted and an added file with the same file name, when that name occurs exactly once on each side, are
  compared as one moved record (`advisory-file-moved`), as git mode does.
- Paths in the report use `/` on every platform, so reports from different systems can be compared byte for byte.

## A list of pairs

```text
# before<TAB>after; "-" marks a side that does not exist
old/GHSA-xxxx-xxxx-xxxx.json	new/GHSA-xxxx-xxxx-xxxx.json
-	new/GHSA-yyyy-yyyy-yyyy.json
old/GHSA-zzzz-zzzz-zzzz.json	-
```

One pair per line, separated by a tab. Empty lines and lines starting with `#` are ignored. Relative paths are
read relative to the directory of the list file. Paths are shown in the report as they are written in the list.

## Output and exit codes

The text report has one section per changed file, sorted by path, then a summary. `--json` gives `source`
(for directories also `unchanged`, the number of identical files), `status`, `summary` (files per status and per
kind of change, findings per level, acknowledged findings) and `files[]`, each with `findings` and `validation`
as in the `diff` report.

| Code | Meaning |
| --- | --- |
| 0 | nothing needs review |
| 1 | at least one change needs review (`--fail-on invalid` turns this into 0) |
| 2 | at least one edited or added advisory is invalid |
| 3 | usage error (such as a missing directory or a malformed list), or a file that could not be read; the report still lists every other file |

The exit code is the worst over all files; the order of the files never changes the report or the exit code.
`--allow` applies to every file.

## Examples

```sh
# Did tonight's export lose anything compared with yesterday's?
advisoryguard batch exports/2026-12-15 exports/2026-12-16 --json > report.json

# Compare files collected from pull requests
advisoryguard batch --pairs pairs.tsv --allow modified-updated
```
