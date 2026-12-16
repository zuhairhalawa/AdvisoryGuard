import { execFileSync } from "node:child_process";
import { statSync } from "node:fs";
import { win32 } from "node:path";
import { isAdvisoryFileName, pairMovedFiles } from "./batch.js";
import type { BatchItem } from "./batch.js";
import { MAX_FILE_BYTES } from "./load.js";

/**
 * Git mode reads advisory files straight from the object database with git plumbing commands, so no
 * checkout is needed and the working tree is never touched. It runs the local `git` executable with a
 * fixed argument list and no shell. Transports are disabled for every call (`protocol.allow=never`) and
 * lazy fetching of missing objects is switched off, so git mode never uses the network, even in a
 * partial clone: an object that is not present locally is reported as unavailable.
 */

/** A problem running git or resolving what the user asked for. The CLI reports it as exit code 3. */
export class GitError extends Error {
  /** The first line git wrote to standard error, if any. */
  readonly detail: string;
  /** True when git itself could not be run, so the message must be passed on unchanged. */
  readonly noGit: boolean;
  constructor(message: string, detail = "", noGit = false) {
    super(message);
    this.name = "GitError";
    this.detail = detail;
    this.noGit = noGit;
  }
}

export interface GitOptions {
  /** Repository directory (any directory inside the work tree, or a bare repository). Default: the current directory. */
  repo?: string;
  /** The git executable. Default: `git` from PATH. */
  gitBinary?: string;
  /** Environment for git. Default: this process's environment. Network and prompts are always switched off. */
  env?: Record<string, string | undefined>;
  /** Also compare `.yaml` and `.yml` files. */
  yaml?: boolean;
  /** Files larger than this are reported as errors and not read. Default: the same limit as for files on disk. */
  maxFileBytes?: number;
  /**
   * File contents are read from git in calls of at most this many bytes (a single larger file is read on its
   * own), one call when its first file is needed. Default: 64 MiB.
   */
  blobChunkBytes?: number;
}

/** What to compare: two commits, or a commit and the index (staged changes). */
export interface GitRange {
  /** The full id of the commit on the before side. */
  base: string;
  /** The full id of the commit on the after side, or null for the index. */
  head: string | null;
  /** True when `base` is the merge base of the two revisions the user named (`A...B`). */
  mergeBase: boolean;
  /** The revisions as the user wrote them, for the report. */
  spec: string;
}

const CONFIG = ["-c", "protocol.allow=never", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false"];
/** The largest amount of git output accepted in one call. Blob contents are read in smaller calls. */
const MAX_GIT_OUTPUT = 1024 * 1024 * 1024;
/** The default size of one `cat-file --batch` call; see {@link GitOptions.blobChunkBytes}. */
const BLOB_CHUNK_BYTES = 64 * 1024 * 1024;

function gitEnv(options: GitOptions): Record<string, string | undefined> {
  return {
    ...(options.env ?? process.env),
    GIT_NO_LAZY_FETCH: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_OPTIONAL_LOCKS: "0",
    GIT_PAGER: "cat",
    LC_ALL: "C",
  };
}

const NO_GIT = "git was not found. Git mode needs the git executable on PATH.";

function isFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

/** A Windows directory that does not depend on the current directory: `C:\...` or `\\server\...`. */
const WINDOWS_ABSOLUTE_DIR = /^(?:[A-Za-z]:[\\/]|[\\/]{2})/;

/**
 * The program to run as git. On Windows, Node (libuv) looks for a bare program name in the current
 * directory before PATH, and reads relative PATH entries from there too. Git mode usually runs inside a
 * checkout of changes someone else made, so a `git.exe` committed there would run. On Windows, git is
 * therefore looked up in the absolute PATH entries only, trying `git.com` and then `git.exe` in each,
 * as Windows does. Elsewhere the system looks git up in PATH and never in the current directory.
 */
export function gitProgram(options: GitOptions, platform: NodeJS.Platform = process.platform, exists: (path: string) => boolean = isFile): string {
  if (options.gitBinary !== undefined) return options.gitBinary;
  if (platform !== "win32") return "git";
  const env = gitEnv(options);
  const key = Object.keys(env).find((k) => k.toUpperCase() === "PATH");
  for (const entry of (key === undefined ? "" : (env[key] ?? "")).split(";")) {
    const dir = entry.length >= 2 && entry.startsWith('"') && entry.endsWith('"') ? entry.slice(1, -1) : entry;
    if (!WINDOWS_ABSOLUTE_DIR.test(dir)) continue;
    for (const name of ["git.com", "git.exe"]) {
      const candidate = win32.join(dir, name);
      if (exists(candidate)) return candidate;
    }
  }
  throw new GitError(NO_GIT, "", true);
}


function firstLine(text: string): string {
  const line = text
    .split("\n")
    .map((l) => l.trim())
    .find((l) => l !== "");
  return line ?? "";
}

/** Run git and return its standard output. Throws {@link GitError} with git's own message on failure. */
function git(args: readonly string[], options: GitOptions, input?: string, maxBuffer = MAX_GIT_OUTPUT): Buffer {
  const repoArgs = options.repo === undefined ? [] : ["-C", options.repo];
  const program = gitProgram(options);
  try {
    return execFileSync(program, [...repoArgs, ...CONFIG, ...args], {
      env: gitEnv(options),
      input,
      maxBuffer,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
  } catch (e) {
    const err = e as NodeJS.ErrnoException & { status?: number | null; stderr?: Buffer | string };
    if (err.code === "ENOENT") throw new GitError(NO_GIT, "", true);
    const command = `git ${args[0] ?? ""}`;
    if (err.code === "ENOBUFS") throw new GitError(`${command} wrote more than the ${maxBuffer} bytes expected, so its output was not read.`);
    const detail = firstLine(err.stderr === undefined ? "" : String(err.stderr));
    throw new GitError(detail ? `${command}: ${detail}` : `${command} exited with status ${String(err.status ?? "unknown")}`, detail);
  }
}

/** Reject anything git could read as an option, before it reaches git at all. */
function checkRevision(rev: string): void {
  if (rev === "") throw new GitError("An empty revision was given.");
  if (rev.startsWith("-")) throw new GitError(`"${rev}" is not a revision (revisions cannot start with "-").`);
}

/** The full id of the commit a revision names. */
export function resolveCommit(rev: string, options: GitOptions = {}): string {
  checkRevision(rev);
  let out: string;
  try {
    out = git(["rev-parse", "--verify", "--quiet", "--end-of-options", `${rev}^{commit}`], options).toString("utf8").trim();
  } catch (e) {
    // With --quiet, git prints nothing for an unknown revision; anything it does print is another problem.
    if (e instanceof GitError && e.noGit) throw e;
    const detail = e instanceof GitError ? e.detail : "";
    throw new GitError(detail ? `Cannot resolve "${rev}": ${detail}` : `"${rev}" does not name a commit in this repository.`, detail);
  }
  return out;
}

/** The merge base git diff would use for `a...b`. */
export function mergeBase(a: string, b: string, options: GitOptions = {}): string {
  try {
    return git(["merge-base", a, b], options).toString("utf8").trim();
  } catch (e) {
    if (e instanceof GitError && e.noGit) throw e;
    const detail = e instanceof GitError ? e.detail : "";
    throw new GitError(
      detail ? `Cannot find the merge base: ${detail}` : `The two revisions have no common ancestor, so "...", which compares against the merge base, cannot be used.`,
      detail,
    );
  }
}

/**
 * The id of the empty tree in the repository's object format. Git knows this tree without storing it. A git
 * too old to know `--show-object-format` prints the option back, and does not support SHA-256 either.
 */
function emptyTree(options: GitOptions): string {
  const format = git(["rev-parse", "--show-object-format"], options).toString("utf8").trim();
  return format === "sha256" ? "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321" : "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
}

/**
 * Parse the revisions given on the command line, in the forms `git diff` accepts: `A..B` and `A B`
 * compare two commits; `A...B` compares B with the merge base of A and B, which is what a pull request
 * shows. With `staged`, the one optional revision (default `HEAD`) is compared with the index.
 */
export function parseRange(revs: readonly string[], staged: boolean, options: GitOptions = {}): GitRange {
  if (staged) {
    if (revs.length > 1) throw new GitError("--staged compares one revision (default HEAD) with the index; give at most one revision.");
    const rev = revs[0] ?? "HEAD";
    if (rev.includes("..")) throw new GitError("--staged compares one revision with the index; a range cannot be used.");
    try {
      return { base: resolveCommit(rev, options), head: null, mergeBase: false, spec: `${rev} (index)` };
    } catch (e) {
      // Before the first commit, HEAD names a branch that does not exist yet, and rev-parse fails without a
      // message. git diff --staged then compares the index with the empty tree, and so does this, so that a
      // pre-commit hook does not block a repository's first commit. A revision that was named must exist.
      const err = e as GitError;
      if (revs.length > 0 || err.noGit || err.detail !== "") throw e;
      return { base: emptyTree(options), head: null, mergeBase: false, spec: "HEAD (index; no commits yet)" };
    }
  }
  if (revs.length === 2) {
    const [a, b] = revs as [string, string];
    return { base: resolveCommit(a, options), head: resolveCommit(b, options), mergeBase: false, spec: `${a} ${b}` };
  }
  if (revs.length !== 1) throw new GitError("Give a range (A..B or A...B), two revisions, or --staged.");
  const spec = revs[0] as string;
  const three = spec.indexOf("...");
  if (three >= 0) {
    const a = spec.slice(0, three) || "HEAD";
    const b = spec.slice(three + 3) || "HEAD";
    const ca = resolveCommit(a, options);
    const cb = resolveCommit(b, options);
    return { base: mergeBase(ca, cb, options), head: cb, mergeBase: true, spec };
  }
  const two = spec.indexOf("..");
  if (two >= 0) {
    const a = spec.slice(0, two) || "HEAD";
    const b = spec.slice(two + 2) || "HEAD";
    return { base: resolveCommit(a, options), head: resolveCommit(b, options), mergeBase: false, spec };
  }
  throw new GitError(`"${spec}" is a single revision. Give a range (A..B or A...B), two revisions, or --staged.`);
}

interface RawChange {
  status: string;
  oldMode: string;
  newMode: string;
  oldId: string;
  newId: string;
  path: string;
}

/** Parse `--raw -z` output: `:oldmode newmode oldid newid status NUL path NUL`, renames switched off. */
function parseRaw(out: Buffer): RawChange[] {
  const fields = out.toString("utf8").split("\0");
  const changes: RawChange[] = [];
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const meta = fields[i] as string;
    const path = fields[i + 1] as string;
    const m = /^:([0-7]{6}) ([0-7]{6}) ([0-9a-f]+) ([0-9a-f]+) ([A-Z])[0-9]*$/.exec(meta);
    if (!m) throw new GitError(`Unexpected output from git: ${JSON.stringify(meta.slice(0, 80))}`);
    changes.push({ oldMode: m[1] as string, newMode: m[2] as string, oldId: m[3] as string, newId: m[4] as string, status: m[5] as string, path });
  }
  return changes;
}

/** A regular file (executable or not); symbolic links and submodules are not advisory records. */
function isRegular(mode: string): boolean {
  return mode === "100644" || mode === "100755";
}

/** Read the contents of one chunk of blobs, whose sizes are known, in one `cat-file --batch` call. */
function readChunk(chunk: readonly string[], sizes: ReadonlyMap<string, number>, options: GitOptions): Map<string, string> {
  // Each blob comes as "<id> blob <size>\n<contents>\n", so the output size is known before git runs.
  let expected = 0;
  for (const id of chunk) expected += (sizes.get(id) as number) + id.length + 32;
  const out = git(["cat-file", "--batch"], options, chunk.join("\n") + "\n", expected);
  const result = new Map<string, string>();
  let pos = 0;
  for (const id of chunk) {
    const eol = out.indexOf(10, pos);
    const size = sizes.get(id) as number;
    const header = out.subarray(pos, eol).toString("utf8");
    if (!header.startsWith(`${id} blob ${size}`)) throw new GitError(`Unexpected output from git cat-file for ${id}.`);
    result.set(id, out.subarray(eol + 1, eol + 1 + size).toString("utf8"));
    pos = eol + 1 + size + 1;
  }
  return result;
}

/**
 * A reader for the blobs `ids` lists, in the order they will be read. One `cat-file --batch-check` call gives
 * every size first; files over the size limit, and missing objects, are errors and are never read. The others
 * are read in chunks of at most `blobChunkBytes`, a chunk when its first blob is needed, so a large change
 * never needs one huge git call or all its files in memory at once. A blob is kept only until its last read.
 * If git fails on one chunk, the files in it are errors and the other chunks are still read.
 */
function blobReader(ids: readonly string[], options: GitOptions): (id: string) => string | Error {
  const errors = new Map<string, Error>();
  const sizes = new Map<string, number>();
  const unique = [...new Set(ids)];
  if (unique.length > 0) {
    const check = git(["cat-file", "--batch-check"], options, unique.join("\n") + "\n").toString("utf8").split("\n");
    for (const line of check) {
      const m = /^([0-9a-f]+) (\S+)(?: ([0-9]+))?$/.exec(line.trim());
      if (!m) continue;
      const [, id, type, size] = m as unknown as [string, string, string, string | undefined];
      if (type === "missing") {
        errors.set(id, new Error(`The blob ${id} is not available in the local repository (a partial or shallow clone?). Git mode never fetches objects.`));
      } else if (type !== "blob") {
        errors.set(id, new Error(`Object ${id} is a ${type}, not a file.`));
      } else if (Number(size) > (options.maxFileBytes ?? MAX_FILE_BYTES)) {
        errors.set(id, new Error(`File too large (${size ?? "?"} bytes, limit ${options.maxFileBytes ?? MAX_FILE_BYTES}).`));
      } else {
        sizes.set(id, Number(size));
      }
    }
  }

  const limit = options.blobChunkBytes ?? BLOB_CHUNK_BYTES;
  const chunks: string[][] = [];
  const chunkOf = new Map<string, number>();
  let bytes = 0;
  for (const id of unique) {
    const size = sizes.get(id);
    if (size === undefined) continue;
    const last = chunks.at(-1);
    if (last === undefined || bytes + size > limit) {
      chunks.push([id]);
      bytes = size;
    } else {
      last.push(id);
      bytes += size;
    }
    chunkOf.set(id, chunks.length - 1);
  }

  const remaining = new Map<string, number>();
  for (const id of ids) remaining.set(id, (remaining.get(id) ?? 0) + 1);
  const kept = new Map<string, string>();
  return (id: string): string | Error => {
    const known = errors.get(id);
    if (known !== undefined) return known;
    let text = kept.get(id);
    if (text === undefined) {
      const chunk = chunkOf.get(id);
      if (chunk === undefined) return new Error(`git did not report object ${id}.`);
      const blobs = chunks[chunk] as string[];
      try {
        for (const [blob, content] of readChunk(blobs, sizes, options)) {
          if (blob === id || (remaining.get(blob) as number) > 0) kept.set(blob, content);
        }
      } catch (e) {
        if (!(e instanceof GitError)) throw e;
        for (const blob of blobs) errors.set(blob, new Error(e.message));
        return errors.get(id) as Error;
      }
      text = kept.get(id) as string;
    }
    const left = (remaining.get(id) as number) - 1;
    remaining.set(id, left);
    if (left <= 0) kept.delete(id);
    return text;
  };
}

/**
 * The advisory files that differ between the two sides of a range, ready for {@link compareBatch}.
 * Only regular files whose names end in `.json` are included. A deleted and an added file with the same
 * name are paired as one moved file. `pathspecs` restrict the paths as in `git diff -- <pathspec>`.
 */
export function gitBatchItems(range: GitRange, pathspecs: readonly string[] = [], options: GitOptions = {}): BatchItem[] {
  const common = ["-r", "-z", "--raw", "--no-renames", "--no-abbrev", "--no-ext-diff", "--no-textconv"];
  const raw =
    range.head === null
      ? git(["diff-index", "--cached", ...common, range.base, "--", ...pathspecs], options)
      : git(["diff-tree", ...common, range.base, range.head, "--", ...pathspecs], options);

  interface Side {
    path: string;
    id: string;
  }
  const modified: { path: string; oldId: string; newId: string }[] = [];
  const deleted: Side[] = [];
  const added: Side[] = [];
  for (const c of parseRaw(raw)) {
    if (!isAdvisoryFileName(c.path, options.yaml === true)) continue;
    const before = isRegular(c.oldMode) && c.status !== "A";
    const after = isRegular(c.newMode) && c.status !== "D";
    if (before && after) modified.push({ path: c.path, oldId: c.oldId, newId: c.newId });
    else if (before) deleted.push({ path: c.path, id: c.oldId });
    else if (after) added.push({ path: c.path, id: c.newId });
  }
  const pairs = pairMovedFiles(deleted, added);
  const ids = [
    ...modified.flatMap((m) => [m.oldId, m.newId]),
    ...pairs.moved.flatMap((m) => [m.from.id, m.to.id]),
    ...pairs.deleted.map((d) => d.id),
    ...pairs.added.map((a) => a.id),
  ];
  // The ids are listed in the order compareBatch reads them: each item's before side, then its after side.
  const read = blobReader(ids, options);
  const reader = (id: string, path: string) => (): string => {
    const v = read(id);
    if (v instanceof Error) throw new Error(`${path}: ${v.message}`);
    return v;
  };

  const items: BatchItem[] = [];
  for (const m of modified) {
    items.push({ change: "modified", beforePath: m.path, afterPath: m.path, readBefore: reader(m.oldId, m.path), readAfter: reader(m.newId, m.path) });
  }
  for (const { from, to } of pairs.moved) {
    items.push({ change: "renamed", beforePath: from.path, afterPath: to.path, readBefore: reader(from.id, from.path), readAfter: reader(to.id, to.path) });
  }
  for (const d of pairs.deleted) items.push({ change: "deleted", beforePath: d.path, afterPath: null, readBefore: reader(d.id, d.path) });
  for (const a of pairs.added) items.push({ change: "added", beforePath: null, afterPath: a.path, readAfter: reader(a.id, a.path) });
  return items;
}
