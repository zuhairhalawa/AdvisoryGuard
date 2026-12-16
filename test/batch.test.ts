import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { EXIT, run } from "../src/cli/main.js";
import type { CliIo } from "../src/cli/main.js";
import { baseName, compareBatch, pairMovedFiles } from "../src/core/batch.js";
import { MAX_FILE_BYTES } from "../src/core/load.js";
import { directoryBatchItems, listAdvisoryFiles, pairsBatchItems } from "../src/core/snapshot.js";
import { base, edit } from "./helpers.js";

const tmp = mkdtempSync(join(tmpdir(), "advisoryguard-batch-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function cli(args: string[]): { code: number; out: string; err: string } {
  let out = "";
  let err = "";
  const io: CliIo = { stdout: { write: (s: string) => ((out += s), true) }, stderr: { write: (s: string) => ((err += s), true) }, env: {} };
  return { code: run(args, io), out, err };
}

function put(root: string, rel: string, content: unknown): void {
  const full = join(root, ...rel.split("/"));
  mkdirSync(join(full, ".."), { recursive: true });
  writeFileSync(full, typeof content === "string" ? content : JSON.stringify(content, null, 2));
}

const withId = (id: string) => edit((d) => (d.id = id));

/** Two snapshots: one unchanged, one modified (CVSS lost), one moved, one deleted, one added, plus noise. */
function snapshots(name: string): { before: string; after: string } {
  const before = join(tmp, name, "before");
  const after = join(tmp, name, "after");
  put(before, "reviewed/GHSA-aaaa-aaaa-aaaa.json", withId("GHSA-aaaa-aaaa-aaaa"));
  put(after, "reviewed/GHSA-aaaa-aaaa-aaaa.json", withId("GHSA-aaaa-aaaa-aaaa"));
  put(before, "reviewed/GHSA-bbbb-bbbb-bbbb.json", withId("GHSA-bbbb-bbbb-bbbb"));
  put(after, "reviewed/GHSA-bbbb-bbbb-bbbb.json", edit((d) => ((d.id = "GHSA-bbbb-bbbb-bbbb"), delete d.severity)));
  put(before, "unreviewed/GHSA-cccc-cccc-cccc.json", withId("GHSA-cccc-cccc-cccc"));
  put(after, "reviewed/GHSA-cccc-cccc-cccc.json", withId("GHSA-cccc-cccc-cccc"));
  put(before, "reviewed/GHSA-dddd-dddd-dddd.json", withId("GHSA-dddd-dddd-dddd"));
  put(after, "reviewed/GHSA-eeee-eeee-eeee.json", withId("GHSA-eeee-eeee-eeee"));
  put(before, "notes.txt", "not an advisory");
  put(after, "notes.txt", "changed, still not an advisory");
  return { before, after };
}

describe("batch over two directory snapshots", () => {
  const { before, after } = snapshots("dirs");

  it("lists only what changed, pairs moves by file name, and exits with the worst result", () => {
    const r = cli(["batch", before, after]);
    expect(r.code).toBe(EXIT.REVIEW);
    expect(r.out).toContain("1 advisory file with identical bytes on both sides is not listed.");
    expect(r.out).toContain("reviewed/GHSA-bbbb-bbbb-bbbb.json");
    expect(r.out).toContain("severity-removed");
    expect(r.out).toContain("moved from unreviewed/GHSA-cccc-cccc-cccc.json");
    expect(r.out).toContain("advisory-file-deleted");
    expect(r.out).toContain("advisory-file-added");
    expect(r.out).not.toContain("notes.txt");
    expect(r.out).not.toContain("GHSA-aaaa-aaaa-aaaa.json");
    expect(r.out).toContain("4 files: 2 review, 2 clean (1 modified, 1 moved, 1 added, 1 deleted).");
  });

  it("JSON report: source, summary and files sorted by path, with / separators on every platform", () => {
    const j = JSON.parse(cli(["batch", before, after, "--json"]).out);
    expect(j.command).toBe("batch");
    expect(j.source).toEqual({ kind: "directories", before, after, unchanged: 1 });
    expect(j.summary).toMatchObject({ files: 4, review: 2, clean: 2, modified: 1, renamed: 1, added: 1, deleted: 1 });
    expect(j.files.map((f: { path: string }) => f.path)).toEqual([
      "reviewed/GHSA-bbbb-bbbb-bbbb.json",
      "reviewed/GHSA-cccc-cccc-cccc.json",
      "reviewed/GHSA-dddd-dddd-dddd.json",
      "reviewed/GHSA-eeee-eeee-eeee.json",
    ]);
    const deleted = j.files.find((f: { change: string }) => f.change === "deleted");
    expect(deleted).toMatchObject({ advisoryId: "GHSA-dddd-dddd-dddd", afterPath: null, status: "review" });
    expect(deleted.validation.after).toBeNull();
    expect(deleted.validation.before.valid).toBe(true);
  });

  it("--allow and --fail-on apply to every file", () => {
    expect(cli(["batch", before, after, "--allow", "severity-removed,advisory-file-deleted"]).code).toBe(EXIT.OK);
    expect(cli(["batch", before, after, "--fail-on", "invalid"]).code).toBe(EXIT.OK);
  });

  it("identical snapshots", () => {
    const r = cli(["batch", before, before]);
    expect(r.code).toBe(EXIT.OK);
    expect(r.out).toContain("No advisory files differ.");
    expect(r.out).toContain("OK: no changes require review.");
  });

  it("does not follow symbolic links", () => {
    const root = join(tmp, "links");
    put(root, "real/GHSA-ffff-ffff-ffff.json", withId("GHSA-ffff-ffff-ffff"));
    let linked = true;
    try {
      symlinkSync(join(root, "real"), join(root, "loop"), "dir");
      symlinkSync(join(root, "real", "GHSA-ffff-ffff-ffff.json"), join(root, "file-link.json"));
    } catch {
      linked = false; // Windows without the symlink privilege
    }
    expect(listAdvisoryFiles(root)).toEqual(["real/GHSA-ffff-ffff-ffff.json"]);
    expect(typeof linked).toBe("boolean");
  });

  it("an invalid edited file makes the run exit 2", () => {
    const b = join(tmp, "inv", "b");
    const a = join(tmp, "inv", "a");
    put(b, "x.json", base());
    put(a, "x.json", "{ broken");
    const r = cli(["batch", b, a]);
    expect(r.code).toBe(EXIT.INVALID);
    expect(r.out).toContain("INVALID: 1 edited advisory is not valid OSV data");
  });

  it("a directory that does not exist is a usage error", () => {
    const r = cli(["batch", join(tmp, "nope"), after]);
    expect(r.code).toBe(EXIT.USAGE);
    expect(r.err).toContain("Not a directory");
    expect(cli(["batch", after]).code).toBe(EXIT.USAGE);
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)("an unreadable directory is a usage error", () => {
    const root = join(tmp, "locked");
    put(root, "inner/x.json", base());
    chmodSync(join(root, "inner"), 0o000);
    try {
      expect(() => listAdvisoryFiles(root)).toThrow(/Cannot read directory/);
    } finally {
      chmodSync(join(root, "inner"), 0o755);
    }
  });

  it("the size limit holds for files with identical bytes on both sides", () => {
    const b = join(tmp, "oversized", "b");
    const a = join(tmp, "oversized", "a");
    put(b, "big.json", "");
    put(a, "big.json", "");
    // Sparse on most file systems, so nothing large is written to disk.
    truncateSync(join(b, "big.json"), MAX_FILE_BYTES + 1);
    truncateSync(join(a, "big.json"), MAX_FILE_BYTES + 1);
    const { items, unchanged } = directoryBatchItems(b, a);
    expect(unchanged).toBe(0);
    const result = compareBatch(items);
    expect(result.status).toBe("error");
    expect(result.files.find((f) => f.path === "big.json")?.error).toMatch(/File too large/);
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)("a file that cannot be read is an error for that file only", () => {
    const b = join(tmp, "unreadable", "b");
    const a = join(tmp, "unreadable", "a");
    put(b, "x.json", base());
    put(a, "x.json", edit((d) => (d.summary = "changed")));
    put(b, "y.json", base());
    put(a, "y.json", edit((d) => (d.summary = "changed too")));
    chmodSync(join(a, "x.json"), 0o000);
    try {
      const { items } = directoryBatchItems(b, a);
      const result = compareBatch(items);
      expect(result.status).toBe("error");
      expect(result.files.find((f) => f.path === "x.json")?.error).toMatch(/Cannot access/);
      expect(result.files.find((f) => f.path === "y.json")?.status).toBe("clean");
      const r = cli(["batch", b, a]);
      expect(r.code).toBe(EXIT.USAGE);
      expect(r.out).toContain("ERROR: 1 file could not be read");
    } finally {
      chmodSync(join(a, "x.json"), 0o644);
    }
  });
});

describe("batch --pairs", () => {
  const dir = join(tmp, "pairs");
  put(dir, "b1.json", base());
  put(dir, "a1.json", edit((d) => d.references.pop()));
  put(dir, "new.json", withId("GHSA-gggg-gggg-gggg"));
  put(dir, "old.json", withId("GHSA-hhhh-hhhh-hhhh"));

  it("compares each listed pair; '-' marks a side that does not exist", () => {
    const list = join(dir, "list.tsv");
    writeFileSync(list, ["# before\tafter", "", "b1.json\ta1.json", "-\tnew.json", "old.json\t-", `${join(dir, "b1.json")}\t${join(dir, "b1.json")}`, ""].join("\n"));
    const j = JSON.parse(cli(["batch", "--pairs", list, "--json"]).out);
    expect(j.source).toEqual({ kind: "pairs", list });
    expect(j.summary).toMatchObject({ files: 4, modified: 2, added: 1, deleted: 1 });
    const edited = j.files.find((f: { path: string }) => f.path === "a1.json");
    expect(edited.beforePath).toBe("b1.json");
    expect(edited.findings.map((f: { code: string }) => f.code)).toContain("reference-removed");
    expect(j.exitCode).toBe(1);
    expect(cli(["batch", "--pairs", list]).out).toContain(`pairs:  ${list}`);
  });

  it("a listed file that does not exist is an error for that pair", () => {
    const list = join(dir, "missing.tsv");
    writeFileSync(list, "b1.json\tnot-there.json\nb1.json\ta1.json\n");
    const r = cli(["batch", "--pairs", list]);
    expect(r.code).toBe(EXIT.USAGE);
    expect(r.out).toContain("File not found");
    expect(r.out).toContain("REVIEW ");
  });

  it("malformed lists are usage errors", () => {
    const bad = (name: string, text: string): string => {
      const p = join(dir, name);
      writeFileSync(p, text);
      return p;
    };
    expect(cli(["batch", "--pairs", bad("notab.tsv", "b1.json a1.json\n")]).err).toContain("line 1: expected \"<before><TAB><after>\", found no tab");
    expect(cli(["batch", "--pairs", bad("tabs.tsv", "a\tb\tc\n")]).err).toContain("found 2 tabs");
    expect(cli(["batch", "--pairs", bad("empty.tsv", "-\t-\n")]).err).toContain("at least one side must name a file");
    expect(cli(["batch", "--pairs", join(dir, "no-list.tsv")]).code).toBe(EXIT.USAGE);
    expect(cli(["batch", "--pairs", bad("ok.tsv", "b1.json\ta1.json\n"), "extra"]).code).toBe(EXIT.USAGE);
  });

  it("Windows line endings in the list", () => {
    const p = join(dir, "crlf.tsv");
    writeFileSync(p, "b1.json\ta1.json\r\n");
    expect(pairsBatchItems(p, "b1.json\ta1.json\r\n")).toHaveLength(1);
    expect(cli(["batch", "--pairs", p]).code).toBe(EXIT.REVIEW);
  });
});

describe("compareBatch and pairing", () => {
  it("never pairs a file name that occurs more than once on a side", () => {
    const d = [{ path: "a/x.json" }, { path: "b/x.json" }, { path: "c/y.json" }];
    const a = [{ path: "d/x.json" }, { path: "e/y.json" }];
    const r = pairMovedFiles(d, a);
    expect(r.moved.map((m) => `${m.from.path}>${m.to.path}`)).toEqual(["c/y.json>e/y.json"]);
    expect(r.deleted.map((x) => x.path)).toEqual(["a/x.json", "b/x.json"]);
    expect(r.added.map((x) => x.path)).toEqual(["d/x.json"]);
    expect(baseName("a\\b\\c.json")).toBe("c.json");
  });

  it("the order of the items never changes the result", () => {
    const items = [
      { change: "deleted" as const, beforePath: "b.json", afterPath: null, readBefore: () => JSON.stringify(base()) },
      { change: "added" as const, beforePath: null, afterPath: "a.json", readAfter: () => JSON.stringify(base()) },
    ];
    expect(JSON.stringify(compareBatch(items))).toBe(JSON.stringify(compareBatch([...items].reverse())));
  });

  it("an item with nothing to read is an error", () => {
    const r = compareBatch([{ change: "deleted", beforePath: "x.json", afterPath: null }]);
    expect(r.files[0]).toMatchObject({ status: "error", error: "Nothing to compare: neither side of this item can be read." });
  });

  it("an added file that does not parse has no id and is invalid", () => {
    const r = compareBatch([{ change: "added", beforePath: null, afterPath: "x.json", readAfter: () => "[]" }]);
    expect(r.files[0]).toMatchObject({ status: "invalid", advisoryId: null });
    const noId = compareBatch([{ change: "added", beforePath: null, afterPath: "x.json", readAfter: () => JSON.stringify({ modified: "2026-01-01T00:00:00Z" }) }]);
    expect(noId.files[0]?.advisoryId).toBeNull();
  });
});
