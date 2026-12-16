import { allowSet, diffTexts, sortFindings, validateText } from "./analyze.js";
import type { AnalyzeOptions } from "./analyze.js";
import { formatOf, parseAdvisoryText } from "./load.js";
import type { InputFormat } from "./load.js";
import type { DiffStatus, Finding, Level, ValidationResult } from "./types.js";
import { getOwn, isString } from "./util.js";

/** How a file differs between the two sides of a batch comparison. */
export type FileChange = "modified" | "added" | "deleted" | "renamed";

/** `error` means the file could not be read, so it was not checked. */
export type FileStatus = DiffStatus | "error";

/**
 * One file to compare. The text of each side is read through a callback, so that a file that cannot be
 * read is reported as an error for that file alone and the others are still checked.
 */
export interface BatchItem {
  change: FileChange;
  /** Path on the before side; null for an added file. */
  beforePath: string | null;
  /** Path on the after side; null for a deleted file. */
  afterPath: string | null;
  readBefore?: () => string;
  readAfter?: () => string;
}

export interface BatchFileResult {
  /** The after path, or the before path for a deleted file. Results are sorted by it. */
  path: string;
  beforePath: string | null;
  afterPath: string | null;
  change: FileChange;
  status: FileStatus;
  advisoryId: string | null;
  /** True when both sides exist and are semantically identical. */
  identical: boolean;
  findings: Finding[];
  before: ValidationResult | null;
  after: ValidationResult | null;
  /** Findings per level, excluding acknowledged ones. */
  counts: Record<Level, number>;
  acknowledged: number;
  /** Why the file could not be checked, when status is `error`. */
  error: string | null;
}

export interface BatchSummary {
  files: number;
  clean: number;
  review: number;
  invalid: number;
  error: number;
  modified: number;
  added: number;
  deleted: number;
  renamed: number;
  /** Findings per level over all files, excluding acknowledged ones. */
  findings: Record<Level, number>;
  acknowledged: number;
}

export interface BatchResult {
  /** The worst file status: error, then invalid, then review, then clean. */
  status: FileStatus;
  files: BatchFileResult[];
  summary: BatchSummary;
}

const STATUS_RANK: Record<FileStatus, number> = { clean: 0, review: 1, invalid: 2, error: 3 };

function emptyCounts(): Record<Level, number> {
  return { error: 0, review: 0, warning: 0, info: 0 };
}

/** The record's id for display; null when the text does not parse or has no string id. */
function idOf(text: string, format: InputFormat): string | null {
  const parsed = parseAdvisoryText(text, format);
  if (!parsed.ok) return null;
  const id = getOwn(parsed.data, "id");
  return isString(id) ? id : null;
}

function tally(findings: Finding[]): { counts: Record<Level, number>; acknowledged: number } {
  const counts = emptyCounts();
  let acknowledged = 0;
  for (const f of findings) {
    if (f.acknowledged === true) acknowledged++;
    else counts[f.level]++;
  }
  return { counts, acknowledged };
}

function acknowledge(findings: Finding[], allow: ReadonlySet<string>): Finding[] {
  return findings.map((f) => (f.level === "review" && allow.has(f.code) ? { ...f, acknowledged: true } : f));
}

function failed(item: BatchItem, path: string, message: string): BatchFileResult {
  return {
    path,
    beforePath: item.beforePath,
    afterPath: item.afterPath,
    change: item.change,
    status: "error",
    advisoryId: null,
    identical: false,
    findings: [],
    before: null,
    after: null,
    counts: emptyCounts(),
    acknowledged: 0,
    error: message,
  };
}

function compareItem(item: BatchItem, options: AnalyzeOptions, allow: ReadonlySet<string>): BatchFileResult {
  const path = item.afterPath ?? item.beforePath ?? "";
  let beforeText: string | null = null;
  let afterText: string | null = null;
  try {
    if (item.change !== "added") beforeText = item.readBefore ? item.readBefore() : null;
    if (item.change !== "deleted") afterText = item.readAfter ? item.readAfter() : null;
  } catch (e) {
    return failed(item, path, (e as Error).message);
  }

  if (beforeText !== null && afterText !== null) {
    const r = diffTexts(beforeText, afterText, { ...options, formats: { before: formatOf(item.beforePath), after: formatOf(item.afterPath) } });
    let findings = r.findings;
    if (item.change === "renamed") {
      const moved: Finding = {
        code: "advisory-file-moved",
        rule: "AG303",
        level: "info",
        path: "$",
        message: `The file moved from ${item.beforePath ?? "?"} to ${item.afterPath ?? "?"}; the two versions were compared.`,
        before: item.beforePath ?? "",
        after: item.afterPath ?? "",
      };
      findings = sortFindings([...findings, moved]);
    }
    const { counts, acknowledged } = tally(findings);
    return {
      path,
      beforePath: item.beforePath,
      afterPath: item.afterPath,
      change: item.change,
      status: r.status,
      advisoryId: r.advisoryId,
      identical: r.identical,
      findings,
      before: r.before,
      after: r.after,
      counts,
      acknowledged,
      error: null,
    };
  }

  if (afterText !== null) {
    const after = validateText(afterText, formatOf(item.afterPath));
    const findings: Finding[] = [
      {
        code: "advisory-file-added",
        rule: "AG302",
        level: "info",
        path: "$",
        message: `A new advisory file was added: ${path}. It was validated; there is no earlier version to compare.`,
      },
    ];
    const { counts, acknowledged } = tally(findings);
    return {
      path,
      beforePath: null,
      afterPath: item.afterPath,
      change: item.change,
      status: after.valid ? "clean" : "invalid",
      advisoryId: idOf(afterText, formatOf(item.afterPath)),
      identical: false,
      findings,
      before: null,
      after,
      counts,
      acknowledged,
      error: null,
    };
  }

  if (beforeText !== null) {
    const before = validateText(beforeText, formatOf(item.beforePath));
    const findings = acknowledge(
      [
        {
          code: "advisory-file-deleted",
          rule: "AG301",
          level: "review",
          path: "$",
          message: `The advisory file ${path} was deleted.`,
          why: "Consumers that mirror the database stop seeing this record, and nothing tells them it was retracted. If the advisory is wrong, marking it withdrawn keeps that signal; deleting it should be deliberate.",
        },
      ],
      allow,
    );
    const { counts, acknowledged } = tally(findings);
    return {
      path,
      beforePath: item.beforePath,
      afterPath: null,
      change: item.change,
      status: counts.review > 0 ? "review" : "clean",
      advisoryId: idOf(beforeText, formatOf(item.beforePath)),
      identical: false,
      findings,
      before,
      after: null,
      counts,
      acknowledged,
      error: null,
    };
  }

  return failed(item, path, "Nothing to compare: neither side of this item can be read.");
}

/** Compare every item. Results are sorted by path, so the order of the input never changes the report. */
export function compareBatch(items: readonly BatchItem[], options: AnalyzeOptions = {}): BatchResult {
  const allow = allowSet(options.allow);
  const files = items
    .map((item) => compareItem(item, options, allow))
    .sort((x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : 0));

  const summary: BatchSummary = {
    files: files.length,
    clean: 0,
    review: 0,
    invalid: 0,
    error: 0,
    modified: 0,
    added: 0,
    deleted: 0,
    renamed: 0,
    findings: emptyCounts(),
    acknowledged: 0,
  };
  let status: FileStatus = "clean";
  for (const f of files) {
    summary[f.status]++;
    summary[f.change]++;
    for (const level of Object.keys(f.counts) as Level[]) summary.findings[level] += f.counts[level];
    summary.acknowledged += f.acknowledged;
    if (STATUS_RANK[f.status] > STATUS_RANK[status]) status = f.status;
  }
  return { status, files, summary };
}

/** File names of advisory records that batch and git modes pick up: `.json`, and with `yaml` also `.yaml` and `.yml`. */
export function isAdvisoryFileName(name: string, yaml = false): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith(".json") || (yaml && (lower.endsWith(".yaml") || lower.endsWith(".yml")));
}

/** The last path segment, for either separator. */
export function baseName(path: string): string {
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] ?? path;
}

/**
 * Pair deleted and added files that share a file name as one moved file. GitHub moves an advisory from
 * `unreviewed/` to `github-reviewed/` when it is reviewed, and the file name is the advisory id. Only a
 * name that occurs exactly once on each side is paired, so that the pairing never depends on order.
 */
export function pairMovedFiles<T extends { path: string }>(
  deleted: readonly T[],
  added: readonly T[],
): { moved: { from: T; to: T }[]; deleted: T[]; added: T[] } {
  const count = (list: readonly T[]): Map<string, number> => {
    const m = new Map<string, number>();
    for (const x of list) m.set(baseName(x.path), (m.get(baseName(x.path)) ?? 0) + 1);
    return m;
  };
  const dc = count(deleted);
  const ac = count(added);
  const unique = (name: string): boolean => dc.get(name) === 1 && ac.get(name) === 1;
  const addedByName = new Map(added.filter((a) => unique(baseName(a.path))).map((a) => [baseName(a.path), a] as const));
  const moved: { from: T; to: T }[] = [];
  const pairedAdded = new Set<T>();
  const restDeleted: T[] = [];
  for (const d of deleted) {
    const to = unique(baseName(d.path)) ? addedByName.get(baseName(d.path)) : undefined;
    if (to) {
      moved.push({ from: d, to });
      pairedAdded.add(to);
    } else restDeleted.push(d);
  }
  return { moved, deleted: restDeleted, added: added.filter((a) => !pairedAdded.has(a)) };
}
