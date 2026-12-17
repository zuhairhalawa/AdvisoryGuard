import { readdirSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { isAdvisoryFileName, pairMovedFiles } from "./batch.js";
import type { BatchItem } from "./batch.js";
import { AdvisoryIoError, readAdvisoryBytes, readAdvisoryFile } from "./load.js";

/**
 * Batch inputs from the file system: two directory snapshots of a database, or a list of before/after
 * pairs. Paths in reports use "/" on every platform, so a report does not depend on where it ran.
 */

function isDirectory(path: string): boolean {
  try {
    return statSync(path).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Relative paths ("/"-separated) of the advisory files under `root`, sorted. Symbolic links are not
 * followed, so a link cannot pull in files from outside the snapshot or loop.
 */
export function listAdvisoryFiles(root: string, yaml = false): string[] {
  if (!isDirectory(root)) throw new AdvisoryIoError(root, `Not a directory: ${root}`);
  const out: string[] = [];
  const walk = (dir: string, prefix: string): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (e) {
      throw new AdvisoryIoError(dir, `Cannot read directory ${dir}: ${(e as Error).message}`);
    }
    for (const entry of entries) {
      const rel = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
      if (entry.isDirectory()) walk(join(dir, entry.name), rel);
      else if (entry.isFile() && isAdvisoryFileName(entry.name, yaml)) out.push(rel);
    }
  };
  walk(root, "");
  return out.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function reader(path: string): () => string {
  return () => readAdvisoryFile(path);
}

/**
 * Whether two files have the same bytes. Each is read once through the same checks and size limit as
 * every other read. Unreadable or oversized files count as different, so the comparison reports why.
 */
function sameBytes(a: string, b: string): boolean {
  try {
    return readAdvisoryBytes(a).equals(readAdvisoryBytes(b));
  } catch {
    return false;
  }
}

export interface DirectoryItems {
  items: BatchItem[];
  /** Advisory files present on both sides with identical bytes. */
  unchanged: number;
}

/** Compare two directory snapshots: files are paired by relative path, then moved files by name. */
export function directoryBatchItems(beforeDir: string, afterDir: string, yaml = false): DirectoryItems {
  const before = listAdvisoryFiles(beforeDir, yaml);
  const after = listAdvisoryFiles(afterDir, yaml);
  const afterSet = new Set(after);
  const beforeSet = new Set(before);
  const items: BatchItem[] = [];
  let unchanged = 0;
  const deleted: { path: string }[] = [];
  for (const rel of before) {
    if (!afterSet.has(rel)) {
      deleted.push({ path: rel });
      continue;
    }
    const b = join(beforeDir, ...rel.split("/"));
    const a = join(afterDir, ...rel.split("/"));
    if (sameBytes(b, a)) {
      unchanged++;
      continue;
    }
    items.push({ change: "modified", beforePath: rel, afterPath: rel, readBefore: reader(b), readAfter: reader(a) });
  }
  const added = after.filter((rel) => !beforeSet.has(rel)).map((rel) => ({ path: rel }));
  const pairs = pairMovedFiles(deleted, added);
  for (const { from, to } of pairs.moved) {
    items.push({
      change: "renamed",
      beforePath: from.path,
      afterPath: to.path,
      readBefore: reader(join(beforeDir, ...from.path.split("/"))),
      readAfter: reader(join(afterDir, ...to.path.split("/"))),
    });
  }
  for (const d of pairs.deleted) items.push({ change: "deleted", beforePath: d.path, afterPath: null, readBefore: reader(join(beforeDir, ...d.path.split("/"))) });
  for (const a of pairs.added) items.push({ change: "added", beforePath: null, afterPath: a.path, readAfter: reader(join(afterDir, ...a.path.split("/"))) });
  return { items, unchanged };
}

/**
 * Parse a pairs list: one pair per line, `<before><TAB><after>`. `-` on one side means the file does not
 * exist there (added or deleted). Empty lines and lines starting with `#` are ignored. Relative paths are
 * read relative to the list file's directory. Paths are shown as written in the list.
 */
export function pairsBatchItems(listPath: string, text: string): BatchItem[] {
  const baseDir = dirname(resolve(listPath));
  const full = (p: string): string => (isAbsolute(p) ? p : join(baseDir, p));
  const items: BatchItem[] = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.trim() === "" || line.startsWith("#")) return;
    const parts = line.split("\t");
    if (parts.length !== 2) {
      throw new AdvisoryIoError(listPath, `${listPath} line ${i + 1}: expected "<before><TAB><after>", found ${parts.length === 1 ? "no tab" : `${parts.length - 1} tabs`}.`);
    }
    const [b, a] = parts.map((p) => p.trim()) as [string, string];
    if ((b === "-" || b === "") && (a === "-" || a === "")) {
      throw new AdvisoryIoError(listPath, `${listPath} line ${i + 1}: at least one side must name a file.`);
    }
    if (b === "-" || b === "") items.push({ change: "added", beforePath: null, afterPath: a, readAfter: reader(full(a)) });
    else if (a === "-" || a === "") items.push({ change: "deleted", beforePath: b, afterPath: null, readBefore: reader(full(b)) });
    else items.push({ change: "modified", beforePath: b, afterPath: a, readBefore: reader(full(b)), readAfter: reader(full(a)) });
  });
  return items;
}
