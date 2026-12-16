import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { EXIT, run } from "../src/cli/main.js";
import type { CliIo } from "../src/cli/main.js";
import { compareBatch } from "../src/core/batch.js";
import type { BatchItem } from "../src/core/batch.js";
import { GitError, gitBatchItems, gitProgram, mergeBase, parseRange, resolveCommit } from "../src/core/git.js";
import { base, edit } from "./helpers.js";
import { stringify } from "yaml";
import { createRepo } from "./gitRepo.js";
import type { TestRepo } from "./gitRepo.js";

const ADV = "advisories/github-reviewed/2026/03/GHSA-4xq9-w7rh-c3p2/GHSA-4xq9-w7rh-c3p2.json";
const OTHER = "advisories/github-reviewed/2026/03/GHSA-2222-3333-4444/GHSA-2222-3333-4444.json";
const UNREVIEWED = "advisories/unreviewed/2026/03/GHSA-5555-6666-7777/GHSA-5555-6666-7777.json";
const REVIEWED = "advisories/github-reviewed/2026/03/GHSA-5555-6666-7777/GHSA-5555-6666-7777.json";

function cli(args: string[]): { code: number; out: string; err: string } {
  let out = "";
  let err = "";
  const io: CliIo = { stdout: { write: (s: string) => ((out += s), true) }, stderr: { write: (s: string) => ((err += s), true) }, env: {} };
  return { code: run(args, io), out, err };
}

function other(): Record<string, unknown> {
  return edit((d) => {
    d.id = "GHSA-2222-3333-4444";
  });
}

function moved(): Record<string, unknown> {
  return edit((d) => {
    d.id = "GHSA-5555-6666-7777";
  });
}

let repo: TestRepo;
let c1: string;
let c2: string;
let c3: string;
let feature: string;

beforeAll(() => {
  repo = createRepo();
  repo.write(ADV, base());
  repo.write(OTHER, other());
  repo.write(UNREVIEWED, moved());
  repo.write("README.md", "not an advisory\n");
  c1 = repo.commit("first");
  // c2: the CVSS loss from the README's example, a moved advisory, and a non-advisory change.
  repo.write(
    ADV,
    edit((d) => {
      delete d.severity;
      d.modified = "2026-03-05T14:00:00Z";
    }),
  );
  repo.remove(UNREVIEWED);
  repo.write(
    REVIEWED,
    edit((d) => {
      d.id = "GHSA-5555-6666-7777";
      d.references.push({ type: "WEB", url: "https://example.test/new" });
    }),
  );
  repo.write("README.md", "still not an advisory\n");
  c2 = repo.commit("second");
  // A feature branch from c2 that deletes one advisory and adds another.
  repo.git("checkout", "-q", "-b", "feature");
  repo.remove(OTHER);
  repo.write("advisories/github-reviewed/2026/04/GHSA-8888-9999-cccc/GHSA-8888-9999-cccc.json", edit((d) => (d.id = "GHSA-8888-9999-cccc")));
  feature = repo.commit("feature");
  // main moves on after the branch point.
  repo.git("checkout", "-q", "main");
  repo.write(ADV, edit((d) => (d.modified = "2026-03-06T00:00:00Z")));
  c3 = repo.commit("third");
  // Many git processes: allow for a slow or busy machine.
}, 120000);

afterAll(() => repo.cleanup());

describe("git-diff between two commits", () => {
  it("reports the lost CVSS vectors, the moved file and nothing for non-advisory files", () => {
    const r = cli(["git-diff", "-C", repo.dir, `${c1}..${c2}`]);
    expect(r.code).toBe(EXIT.REVIEW);
    expect(r.out).toContain(ADV);
    expect(r.out).toContain("severity-removed");
    expect(r.out).toContain(`moved from ${UNREVIEWED}`);
    expect(r.out).toContain("advisory-file-moved");
    expect(r.out).not.toContain("README.md");
    expect(r.out).toContain("2 files: 1 review, 1 clean (1 modified, 1 moved).");
    expect(r.out).toContain("REVIEW REQUIRED");
  });

  it("accepts two revisions as two arguments, the same as A..B", () => {
    const a = cli(["git-diff", "--repo", repo.dir, c1, c2, "--json"]);
    const b = cli(["git-diff", "--repo", repo.dir, `${c1}..${c2}`, "--json"]);
    const pa = JSON.parse(a.out);
    const pb = JSON.parse(b.out);
    expect(pa.files).toEqual(pb.files);
    expect(pa.source).toMatchObject({ kind: "git", base: c1, head: c2, mergeBase: false });
  });

  it("A...B compares B with the merge base, as a pull request does", () => {
    const pr = JSON.parse(cli(["git-diff", "-C", repo.dir, "main...feature", "--json"]).out);
    expect(pr.source).toMatchObject({ base: c2, head: feature, mergeBase: true, spec: "main...feature" });
    // Sorted by path: 2026/03 before 2026/04.
    expect(pr.files.map((f: { path: string; change: string }) => `${f.change} ${f.path}`)).toEqual([
      `deleted ${OTHER}`,
      "added advisories/github-reviewed/2026/04/GHSA-8888-9999-cccc/GHSA-8888-9999-cccc.json",
    ]);
    expect(pr.status).toBe("review");
    expect(pr.exitCode).toBe(1);
    // Two dots compare the two tips, so main's later change appears as well.
    const tips = JSON.parse(cli(["git-diff", "-C", repo.dir, "main..feature", "--json"]).out);
    expect(tips.files.map((f: { path: string }) => f.path)).toContain(ADV);
  });

  it("an omitted side of a range means HEAD", () => {
    const r = parseRange([`${c2}..`], false, { repo: repo.dir });
    expect(r).toMatchObject({ base: c2, head: c3, mergeBase: false });
    const m = parseRange(["...feature"], false, { repo: repo.dir });
    expect(m).toMatchObject({ base: c2, head: feature, mergeBase: true });
  });

  it("a deleted advisory needs review and can be acknowledged", () => {
    const r = cli(["git-diff", "-C", repo.dir, "main...feature"]);
    expect(r.out).toContain("advisory-file-deleted");
    expect(r.out).toContain("advisory-file-added");
    expect(r.code).toBe(EXIT.REVIEW);
    const allowed = cli(["git-diff", "-C", repo.dir, "main...feature", "--allow", "advisory-file-deleted"]);
    expect(allowed.code).toBe(EXIT.OK);
    expect(allowed.out).toContain("ALLOWED");
    expect(cli(["git-diff", "-C", repo.dir, "main...feature", "--fail-on", "invalid"]).code).toBe(EXIT.OK);
  });

  it("paths after -- limit the files", () => {
    const r = JSON.parse(cli(["git-diff", "-C", repo.dir, `${c1}..${c2}`, "--json", "--", "advisories/github-reviewed/2026/03/GHSA-4xq9-w7rh-c3p2"]).out);
    expect(r.files.map((f: { path: string }) => f.path)).toEqual([ADV]);
    const none = cli(["git-diff", "-C", repo.dir, `${c1}..${c2}`, "--", "nothing-here"]);
    expect(none.code).toBe(EXIT.OK);
    expect(none.out).toContain("No advisory files differ.");
  });

  it('after a leading "--", git-diff takes revisions only (a path list needs "--" after the command)', () => {
    const r = JSON.parse(cli(["-C", repo.dir, "--json", "--", "git-diff", `${c1}..${c2}`]).out);
    expect(r.files).toHaveLength(2);
    const second = cli(["-C", repo.dir, "--", "git-diff", `${c1}..${c2}`, "--", "advisories/"]);
    expect(second.code).toBe(EXIT.USAGE);
    expect(second.err).toContain("Give a range");
  });

  it("the JSON report has a summary and per-file results", () => {
    const r = JSON.parse(cli(["git-diff", "-C", repo.dir, `${c1}..${c2}`, "--json"]).out);
    expect(r).toMatchObject({ tool: "advisoryguard", outputSchemaVersion: 1, command: "git-diff", status: "review", exitCode: 1 });
    expect(r.summary).toMatchObject({ files: 2, review: 1, clean: 1, modified: 1, renamed: 1, added: 0, deleted: 0, error: 0 });
    const lost = r.files.find((f: { path: string }) => f.path === ADV);
    expect(lost.findings.filter((f: { code: string }) => f.code === "severity-removed")).toHaveLength(2);
    expect(lost.validation.before.valid).toBe(true);
    expect(lost.advisoryId).toBe("GHSA-4xq9-w7rh-c3p2");
    const mv = r.files.find((f: { change: string }) => f.change === "renamed");
    expect(mv).toMatchObject({ beforePath: UNREVIEWED, afterPath: REVIEWED, status: "clean", error: null });
  });

  it("gives the same bytes on every run", () => {
    const a = cli(["git-diff", "-C", repo.dir, `${c1}..${c2}`, "--json"]).out;
    const b = cli(["git-diff", "-C", repo.dir, `${c1}..${c2}`, "--json"]).out;
    expect(a).toBe(b);
  });
});

describe("git-diff --staged", () => {
  it("compares HEAD with the index, ignoring unstaged changes", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      r.commit("one");
      r.write(ADV, edit((d) => d.references.pop()));
      r.git("add", ADV);
      r.write(OTHER, other()); // untracked: not part of the index
      const res = JSON.parse(cli(["git-diff", "-C", r.dir, "--staged", "--json"]).out);
      expect(res.source).toMatchObject({ head: null, spec: "HEAD (index)" });
      expect(res.files).toHaveLength(1);
      expect(res.files[0].findings.map((f: { code: string }) => f.code)).toContain("reference-removed");
      expect(cli(["git-diff", "-C", r.dir, "--staged"]).out).toContain("the index (staged changes)");
      expect(cli(["git-diff", "-C", r.dir, "--staged", "HEAD"]).code).toBe(EXIT.REVIEW);
    } finally {
      r.cleanup();
    }
  });

  it("a commit that only deletes an advisory needs review (what the pre-commit hook relies on)", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      r.commit("one");
      r.git("rm", "-q", ADV);
      const res = cli(["git-diff", "-C", r.dir, "--staged"]);
      expect(res.code).toBe(EXIT.REVIEW);
      expect(res.out).toContain("AG301 advisory-file-deleted");
    } finally {
      r.cleanup();
    }
  });

  // Before the first commit HEAD names a branch that does not exist yet. git diff --staged then compares the
  // index with the empty tree, and so must the hook, or it would block the first commit of a repository.
  it.each(["sha1", "sha256"] as const)("with no commit yet (%s), the staged files are compared with the empty tree", (format) => {
    const r = createRepo(format);
    try {
      r.write(ADV, base());
      r.write(OTHER, edit((d) => (d.id = "")));
      r.git("add", ADV);
      const res = cli(["git-diff", "-C", r.dir, "--staged", "--json"]);
      expect(res.code).toBe(EXIT.OK);
      const json = JSON.parse(res.out);
      expect(json.source).toMatchObject({ spec: "HEAD (index; no commits yet)", head: null, base: r.git("hash-object", "-t", "tree", "/dev/null") });
      expect(json.files).toHaveLength(1);
      expect(json.files[0]).toMatchObject({ path: ADV, change: "added", status: "clean" });
      // An invalid staged file still fails the first commit.
      r.git("add", OTHER);
      expect(cli(["git-diff", "-C", r.dir, "--staged"]).code).toBe(EXIT.INVALID);
      // A revision that is named must exist, as in git.
      expect(cli(["git-diff", "-C", r.dir, "--staged", "HEAD"]).err).toContain('"HEAD" does not name a commit');
    } finally {
      r.cleanup();
    }
  });

  it("a HEAD that names something other than a commit is still an error", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      r.git("add", ADV);
      writeFileSync(join(r.dir, ".git", "HEAD"), `${r.git("write-tree")}\n`);
      const res = cli(["git-diff", "-C", r.dir, "--staged"]);
      expect(res.code).toBe(EXIT.USAGE);
      expect(res.err).toContain('Cannot resolve "HEAD"');
    } finally {
      r.cleanup();
    }
  });
});

describe("git-diff on invalid data", () => {
  it("exit 2 when an edited or added advisory is invalid", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      const first = r.commit("one");
      r.write(ADV, edit((d) => (d.severity[0].score = "CVSS:3.1/AV:N")));
      r.write("advisories/new.json", "{ not json");
      r.commit("two");
      const res = cli(["git-diff", "-C", r.dir, `${first}..HEAD`]);
      expect(res.code).toBe(EXIT.INVALID);
      expect(res.out).toContain("invalid-json");
      expect(res.out).toContain("invalid-cvss-vector");
      expect(res.out).toContain("INVALID: 2 edited advisories are not valid OSV data");
    } finally {
      r.cleanup();
    }
  });
});

describe("files git mode cannot read", () => {
  it("a missing object is an error for that file, and the run exits 3", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      const first = r.commit("one");
      r.write(ADV, edit((d) => (d.summary = "changed")));
      r.commit("two");
      // Delete the loose object of the new version, as in a partial clone that never fetched it.
      const id = r.git("rev-parse", `HEAD:${ADV}`);
      rmSync(join(r.dir, ".git", "objects", id.slice(0, 2), id.slice(2)));
      const res = cli(["git-diff", "-C", r.dir, `${first}..HEAD`]);
      expect(res.code).toBe(EXIT.USAGE);
      expect(res.out).toContain("is not available in the local repository");
      expect(res.out).toContain("ERROR: 1 file could not be read");
      const json = JSON.parse(cli(["git-diff", "-C", r.dir, `${first}..HEAD`, "--json"]).out);
      expect(json.files[0]).toMatchObject({ status: "error", findings: [] });
      expect(json.summary.error).toBe(1);
    } finally {
      r.cleanup();
    }
  });

  // A wrapper around git that records how many bytes each `cat-file --batch` call wrote, and can make the
  // n-th such call fail or write 1 MB more than git did. POSIX only: Windows cannot run a shell script as a
  // program without a shell.
  function recordingGit(dir: string, failCall = 0, floodCall = 0): { binary: string; log: string } {
    const binary = join(dir, "recording-git.sh");
    const log = join(dir, "batch-calls.log");
    writeFileSync(
      binary,
      [
        "#!/bin/sh",
        'batch=0; for a in "$@"; do [ "$a" = "--batch" ] && batch=1; done',
        'if [ "$batch" = 0 ]; then exec git "$@"; fi',
        `n=$(( $(cat "${log}" 2>/dev/null | wc -l) + 1 ))`,
        `if [ "$n" = "${failCall}" ]; then echo "${"$"}n:failed" >> "${log}"; echo "fatal: simulated failure" >&2; exit 128; fi`,
        `out="${dir}/out.$$"; git "$@" > "$out"; s=$?; echo "$n:$(wc -c < "$out" | tr -d ' ')" >> "${log}"; cat "$out"; rm -f "$out"`,
        `if [ "$n" = "${floodCall}" ]; then head -c 1000000 /dev/zero; fi`,
        "exit $s",
        "",
      ].join("\n"),
    );
    chmodSync(binary, 0o755);
    return { binary, log };
  }

  /** A repository whose second commit changes 6 advisories of about 100 kB each. */
  function bigChange(): { r: TestRepo; first: string } {
    const r = createRepo();
    const pad = "x".repeat(100_000);
    const path = (i: number): string => `advisories/github-reviewed/2026/05/GHSA-777${i}-2222-3333/GHSA-777${i}-2222-3333.json`;
    for (let i = 0; i < 6; i++) r.write(path(i), edit((d) => ((d.id = `GHSA-777${i}-2222-3333`), (d.details = pad))));
    const first = r.commit("one");
    for (let i = 0; i < 6; i++) r.write(path(i), edit((d) => ((d.id = `GHSA-777${i}-2222-3333`), (d.details = pad + "y"))));
    r.commit("two");
    return { r, first };
  }

  it.skipIf(process.platform === "win32")("blobs are read in bounded calls, and every file is still checked", () => {
    const { r, first } = bigChange();
    try {
      const git = recordingGit(r.dir);
      const options = { repo: r.dir, gitBinary: git.binary, blobChunkBytes: 300_000 };
      const result = compareBatch(gitBatchItems(parseRange([`${first}..HEAD`], false, options), [], options));
      expect(result.files).toHaveLength(6);
      expect(result.summary.error).toBe(0);
      expect(result.files.every((f) => f.status === "clean")).toBe(true);
      // 12 blobs of about 100 kB: no call may carry more than the 300 kB chunk (plus the object headers).
      const calls = readFileSync(git.log, "utf8").trim().split("\n").map((l) => Number(l.split(":")[1]));
      expect(calls.length).toBeGreaterThanOrEqual(4);
      expect(Math.max(...calls)).toBeLessThanOrEqual(300_000 + 1000);
    } finally {
      r.cleanup();
    }
  });

  it.skipIf(process.platform === "win32")("git failing while reading one chunk is an error for those files only", () => {
    const { r, first } = bigChange();
    try {
      const git = recordingGit(r.dir, 2);
      const options = { repo: r.dir, gitBinary: git.binary, blobChunkBytes: 300_000 };
      const result = compareBatch(gitBatchItems(parseRange([`${first}..HEAD`], false, options), [], options));
      expect(result.files).toHaveLength(6);
      expect(result.status).toBe("error");
      const errors = result.files.filter((f) => f.status === "error");
      expect(errors.length).toBeGreaterThan(0);
      expect(errors.length).toBeLessThan(6);
      expect(errors[0]?.error).toContain("simulated failure");
    } finally {
      r.cleanup();
    }
  });

  it.skipIf(process.platform === "win32")("more output than the sizes git reported is an error that names the limit", () => {
    const { r, first } = bigChange();
    try {
      const git = recordingGit(r.dir, 0, 1);
      const options = { repo: r.dir, gitBinary: git.binary, blobChunkBytes: 300_000 };
      const result = compareBatch(gitBatchItems(parseRange([`${first}..HEAD`], false, options), [], options));
      expect(result.files).toHaveLength(6);
      const errors = result.files.filter((f) => f.status === "error");
      expect(errors.length).toBeGreaterThan(0);
      expect(errors.length).toBeLessThan(6);
      expect(errors[0]?.error).toMatch(/git cat-file wrote more than the [0-9]+ bytes expected/);
    } finally {
      r.cleanup();
    }
  });

  it("a blob shared by two files, or read twice, is read again when it is needed", () => {
    const r = createRepo();
    try {
      // Both files have the same contents on each side, so the two items share their two blobs.
      r.write(ADV, base());
      r.write(OTHER, base());
      const first = r.commit("one");
      r.write(ADV, edit((d) => (d.summary = "changed")));
      r.write(OTHER, edit((d) => (d.summary = "changed")));
      r.commit("two");
      for (const blobChunkBytes of [undefined, 1]) {
        const options = { repo: r.dir, blobChunkBytes };
        const [one, two] = gitBatchItems(parseRange([`${first}..HEAD`], false, options), [], options) as [BatchItem, BatchItem];
        const reads = [one.readAfter, one.readBefore, one.readBefore, two.readBefore, two.readAfter, two.readAfter].map((read) => JSON.parse(read?.() ?? "null").summary);
        expect(reads).toEqual(["changed", base().summary, base().summary, base().summary, "changed", "changed"]);
      }
    } finally {
      r.cleanup();
    }
  });

  it("a file over the size limit is not read", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      const first = r.commit("one");
      r.write(ADV, edit((d) => (d.summary = "changed")));
      r.commit("two");
      const range = parseRange([`${first}..HEAD`], false, { repo: r.dir });
      const result = compareBatch(gitBatchItems(range, [], { repo: r.dir, maxFileBytes: 100 }));
      expect(result.status).toBe("error");
      expect(result.files[0]?.error).toMatch(/File too large \([0-9]+ bytes, limit 100\)/);
    } finally {
      r.cleanup();
    }
  });

  it("symbolic links and submodules are not advisory files", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      const first = r.commit("one");
      let linked = true;
      try {
        symlinkSync("GHSA-4xq9-w7rh-c3p2.json", join(r.dir, "advisories/github-reviewed/2026/03/GHSA-4xq9-w7rh-c3p2/link.json"));
      } catch {
        linked = false; // Windows without the symlink privilege
      }
      r.commit("two");
      const items = gitBatchItems(parseRange([`${first}..HEAD`], false, { repo: r.dir }), [], { repo: r.dir });
      expect(items).toEqual([]);
      expect(typeof linked).toBe("boolean");
    } finally {
      r.cleanup();
    }
  });
});

describe("git-diff --yaml", () => {
  it("compares .yaml and .yml files only when asked", () => {
    const r = createRepo();
    try {
      const yamlOf = (d: Record<string, unknown>): string => stringify(d);
      r.write("vulns/pkg/PYSEC-2026-1.yaml", yamlOf(base()));
      r.write(".github/workflows/ci.yml", "on: push\n");
      const first = r.commit("one");
      r.write("vulns/pkg/PYSEC-2026-1.yaml", yamlOf(edit((d) => delete d.severity)));
      r.write(".github/workflows/ci.yml", "on: [push]\n");
      r.commit("two");
      expect(cli(["git-diff", "-C", r.dir, `${first}..HEAD`]).out).toContain("No advisory files differ.");
      const j = JSON.parse(cli(["git-diff", "-C", r.dir, `${first}..HEAD`, "--yaml", "--json", "--", "vulns/"]).out);
      expect(j.files.map((f: { path: string }) => f.path)).toEqual(["vulns/pkg/PYSEC-2026-1.yaml"]);
      expect(j.files[0].findings.map((f: { code: string }) => f.code)).toContain("severity-removed");
      // Without a path, every YAML file is an advisory file, which is why --yaml is opt-in.
      const all = JSON.parse(cli(["git-diff", "-C", r.dir, `${first}..HEAD`, "--yaml", "--json"]).out);
      expect(all.files.map((f: { path: string; status: string }) => `${f.path} ${f.status}`)).toEqual([
        ".github/workflows/ci.yml invalid",
        "vulns/pkg/PYSEC-2026-1.yaml review",
      ]);
    } finally {
      r.cleanup();
    }
  });
});

describe("git problems are usage errors (exit 3)", () => {
  it("an unknown revision", () => {
    const r = cli(["git-diff", "-C", repo.dir, "nope..main"]);
    expect(r.code).toBe(EXIT.USAGE);
    expect(r.err).toContain('"nope" does not name a commit in this repository');
  });

  it("a revision that looks like an option never reaches git", () => {
    expect(() => resolveCommit("--output=/tmp/x", { repo: repo.dir })).toThrow(/cannot start with "-"/);
    expect(() => resolveCommit("", { repo: repo.dir })).toThrow(/empty revision/);
    const r = cli(["git-diff", "-C", repo.dir, "main", "--", "x"]);
    expect(r.code).toBe(EXIT.USAGE);
  });

  it("a directory that is not a repository", () => {
    const dir = readdirSync(repo.dir).includes(".git") ? join(repo.dir, "..") : repo.dir;
    const r = cli(["git-diff", "-C", join(dir, "definitely-not-a-repo-dir"), "a..b"]);
    expect(r.code).toBe(EXIT.USAGE);
    expect(r.err).toMatch(/Cannot resolve "a"|git rev-parse/);
  });

  it("A...B without a common ancestor", () => {
    const r = createRepo();
    try {
      r.write(ADV, base());
      r.commit("one");
      r.git("checkout", "-q", "--orphan", "other");
      r.commit("unrelated");
      expect(() => mergeBase(r.git("rev-parse", "main"), r.git("rev-parse", "other"), { repo: r.dir })).toThrow(/no common ancestor/);
      expect(cli(["git-diff", "-C", r.dir, "main...other"]).code).toBe(EXIT.USAGE);
    } finally {
      r.cleanup();
    }
  });

  it("merge-base failing for another reason passes git's message on", () => {
    expect(() => mergeBase("0".repeat(40), "1".repeat(40), { repo: repo.dir })).toThrow(/Cannot find the merge base: /);
  });

  it("wrong numbers of revisions", () => {
    expect(() => parseRange([], false, { repo: repo.dir })).toThrow(/Give a range/);
    expect(() => parseRange(["a", "b", "c"], false, { repo: repo.dir })).toThrow(/Give a range/);
    expect(() => parseRange(["main"], false, { repo: repo.dir })).toThrow(/is a single revision/);
    expect(() => parseRange(["a", "b"], true, { repo: repo.dir })).toThrow(/at most one revision/);
    expect(() => parseRange(["a..b"], true, { repo: repo.dir })).toThrow(/a range cannot be used/);
  });

  it("git missing from PATH", () => {
    expect(() => resolveCommit("HEAD", { repo: repo.dir, gitBinary: join(repo.dir, "no-such-git") })).toThrow(GitError);
    expect(() => resolveCommit("HEAD", { repo: repo.dir, gitBinary: join(repo.dir, "no-such-git") })).toThrow(/git was not found/);
  });

  it("JSON usage errors for git problems", () => {
    const r = cli(["git-diff", "-C", repo.dir, "nope..main", "--json"]);
    expect(r.code).toBe(EXIT.USAGE);
    expect(JSON.parse(r.out).error.kind).toBe("usage");
  });
});

describe("the git program that is run", () => {
  // On Windows, Node looks for a bare program name in the current directory before PATH, and reads
  // relative PATH entries from there. Git mode runs inside checkouts of other people's changes.
  it("on Windows, only absolute PATH entries are searched, never the current directory", () => {
    const seen: string[] = [];
    const git = "C:\\Program Files\\Git\\cmd\\git.exe";
    const isFile = (p: string): boolean => {
      seen.push(p);
      return p === git;
    };
    expect(gitProgram({ env: { Path: ".;tools;C:tools;\\tools;;C:\\Program Files\\Git\\cmd;D:\\other" } }, "win32", isFile)).toBe(git);
    // .com is tried before .exe, as Windows does; the relative and drive-relative entries are skipped.
    expect(seen).toEqual(["C:\\Program Files\\Git\\cmd\\git.com", git]);
    expect(gitProgram({ env: { PATH: '"C:\\Git Tools\\bin";C:\\x' } }, "win32", (p) => p === "C:\\Git Tools\\bin\\git.exe")).toBe("C:\\Git Tools\\bin\\git.exe");
    expect(gitProgram({ env: { PATH: "\\\\server\\share\\git" } }, "win32", (p) => p === "\\\\server\\share\\git\\git.exe")).toBe("\\\\server\\share\\git\\git.exe");
  });

  it("on Windows, git missing from the absolute PATH entries is reported as git missing", () => {
    // Every relative candidate "exists", as a planted git.exe would; none may be used.
    expect(() => gitProgram({ env: { PATH: ".;bin;C:bin" } }, "win32", () => true)).toThrow(/git was not found/);
    expect(() => gitProgram({ env: {} }, "win32", () => true)).toThrow(GitError);
    // The default check looks at the file system: no such directory, so no git.
    expect(() => gitProgram({ env: { PATH: "C:\\advisoryguard-no-such-dir\\bin" } }, "win32")).toThrow(/git was not found/);
  });

  it("elsewhere, git comes from PATH as usual, and an explicit program is used as given", () => {
    expect(gitProgram({}, "linux", () => false)).toBe("git");
    expect(gitProgram({}, "darwin", () => false)).toBe("git");
    expect(gitProgram({ gitBinary: "C:\\tools\\git.exe" }, "win32", () => false)).toBe("C:\\tools\\git.exe");
  });

  it.runIf(process.platform === "win32")("a git.exe in the current directory is not run (Windows only)", () => {
    const plant = mkdtempSync(join(tmpdir(), "advisoryguard-plant-"));
    const cwd = process.cwd();
    try {
      // The planted "git" is a copy of node.exe: whatever it is given, it cannot answer like git.
      copyFileSync(process.execPath, join(plant, "git.exe"));
      // Precondition: a plain spawn from that directory runs the planted program, so this test is not vacuous.
      const plain = spawnSync("git", ["--version"], { cwd: plant, encoding: "utf8" });
      expect(plain.stdout.trim()).toBe(process.version);
      process.chdir(plant);
      expect(resolveCommit("HEAD", { repo: repo.dir })).toBe(repo.git("rev-parse", "HEAD"));
      const r = cli(["git-diff", "-C", repo.dir, `${c1}..${c2}`]);
      expect(r.code).toBe(EXIT.REVIEW);
      expect(r.out).toContain("2 files: 1 review, 1 clean (1 modified, 1 moved).");
    } finally {
      process.chdir(cwd);
      rmSync(plant, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    }
  });
});

describe("git mode stays offline", () => {
  it("sets the environment that stops git from using the network", () => {
    // A remote that would need the network: any fetch must fail fast instead of connecting.
    const r = createRepo();
    try {
      r.write(ADV, base());
      r.commit("one");
      r.git("remote", "add", "origin", "https://example.invalid/repo.git");
      r.git("config", "remote.origin.promisor", "true");
      r.git("config", "remote.origin.partialclonefilter", "blob:none");
      const id = r.git("rev-parse", `HEAD:${ADV}`);
      r.write(ADV, edit((d) => (d.summary = "changed")));
      r.commit("two");
      rmSync(join(r.dir, ".git", "objects", id.slice(0, 2), id.slice(2)));
      const started = Date.now();
      const res = cli(["git-diff", "-C", r.dir, "HEAD~1..HEAD"]);
      expect(res.code).toBe(EXIT.USAGE);
      expect(res.out).toContain("Git mode never fetches objects");
      expect(Date.now() - started).toBeLessThan(30000);
    } finally {
      r.cleanup();
    }
  });
});
