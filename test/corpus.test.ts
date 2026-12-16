import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
// @ts-expect-error: a plain JavaScript script without type declarations
import { build, candidates, gitBlobId, rankKey, sample, stratumOf, verify } from "../scripts/corpus.mjs";
import { EXIT, run } from "../src/cli/main.js";
import type { CliIo } from "../src/cli/main.js";
import { edit } from "./helpers.js";
import { createRepo } from "./gitRepo.js";

const tmp = mkdtempSync(join(tmpdir(), "advisoryguard-corpus-"));
const repo = createRepo();
afterAll(() => {
  repo.cleanup();
  rmSync(tmp, { recursive: true, force: true });
});

const R = (id: string): string => `advisories/github-reviewed/2026/01/${id}/${id}.json`;
const U = (id: string): string => `advisories/unreviewed/2026/01/${id}/${id}.json`;
const withId = (id: string, f: (d: Record<string, any>) => void = () => {}) => edit((d) => ((d.id = id), f(d)));

// History: c0 adds files (no parent in scope: the root), c1 edits one reviewed file in a single-advisory
// commit, c2 edits two files in a batch commit and moves one advisory from unreviewed to reviewed.
repo.write(R("GHSA-2222-3333-4444"), withId("GHSA-2222-3333-4444"));
repo.write(R("GHSA-5555-6666-7777"), withId("GHSA-5555-6666-7777"));
repo.write(U("GHSA-8888-9999-cccc"), withId("GHSA-8888-9999-cccc"));
repo.write(U("GHSA-ffff-gggg-hhhh"), withId("GHSA-ffff-gggg-hhhh"));
repo.write("README.md", "not an advisory");
const c0 = repo.commit("Publish Advisories");
repo.write(R("GHSA-2222-3333-4444"), withId("GHSA-2222-3333-4444", (d) => delete d.severity));
const c1 = repo.commit("Publish GHSA-2222-3333-4444");
repo.write(R("GHSA-5555-6666-7777"), withId("GHSA-5555-6666-7777", (d) => (d.summary = "changed")));
repo.write(U("GHSA-8888-9999-cccc"), withId("GHSA-8888-9999-cccc", (d) => (d.details = "changed")));
repo.remove(U("GHSA-ffff-gggg-hhhh"));
repo.write(R("GHSA-ffff-gggg-hhhh"), withId("GHSA-ffff-gggg-hhhh", (d) => (d.summary = "reviewed")));
repo.write("README.md", "still not an advisory");
const c2 = repo.commit("Publish Advisories");

describe("corpus script", () => {
  it("classifies edits into strata", () => {
    expect(stratumOf("Publish GHSA-2222-3333-4444", R("x"))).toBe("reviewed-single");
    expect(stratumOf("Publish Advisories", R("x"))).toBe("reviewed-batch");
    expect(stratumOf("Advisory Database Sync", U("x"))).toBe("unreviewed");
    expect(stratumOf("Publish Advisories", "README.md")).toBeNull();
    expect(stratumOf("Publish Advisories", "advisories/other/x.json")).toBeNull();
  });

  it("finds every edit with a parent, and the move", () => {
    const all = candidates(repo.dir, c2) as { stratum: string; commit: string; pathBefore: string; pathAfter: string }[];
    expect(all.map((c) => `${c.stratum} ${c.commit === c1 ? "c1" : "c2"} ${c.pathAfter}`).sort()).toEqual(
      [
        `moved c2 ${R("GHSA-ffff-gggg-hhhh")}`,
        `reviewed-batch c2 ${R("GHSA-5555-6666-7777")}`,
        `reviewed-single c1 ${R("GHSA-2222-3333-4444")}`,
        `unreviewed c2 ${U("GHSA-8888-9999-cccc")}`,
      ].sort(),
    );
    expect(all.find((c) => c.stratum === "moved")?.pathBefore).toBe(U("GHSA-ffff-gggg-hhhh"));
    expect(all.some((c) => c.commit === c0)).toBe(false);
  });

  it("samples by rank key, independent of input order", () => {
    const mk = (n: number) => ({ stratum: "reviewed-batch", commit: `c${n}`, pathAfter: `p${n}` });
    const pool = Array.from({ length: 20 }, (_, i) => mk(i));
    const a = sample(pool, [0, 5, 0, 0]);
    const b = sample([...pool].reverse(), [0, 5, 0, 0]);
    expect(a.picked.map((p: { commit: string }) => p.commit)).toEqual(b.picked.map((p: { commit: string }) => p.commit));
    expect(a.population["reviewed-batch"]).toBe(20);
    const ranks = a.picked.map((p: { rank: string }) => p.rank);
    expect(ranks).toEqual([...ranks].sort());
    expect(ranks[0]).toBe(pool.map((p) => rankKey(p.commit, p.pathAfter)).sort()[0]);
  });

  it("builds a corpus that verifies, is reproducible, and runs through batch --pairs", () => {
    const out1 = join(tmp, "one");
    const out2 = join(tmp, "two");
    const m1 = build({ repo: repo.dir, commit: "HEAD", out: out1, sizes: [10, 10, 10, 10], source: "test" });
    build({ repo: repo.dir, commit: c2, out: out2, sizes: [10, 10, 10, 10], source: "test" });
    expect(m1.pairs).toHaveLength(4);
    expect(m1.source.commit).toBe(c2);
    expect(readFileSync(join(out1, "manifest.json"), "utf8")).toBe(readFileSync(join(out2, "manifest.json"), "utf8"));
    expect(verify(out1)).toEqual([]);
    expect(readFileSync(join(out1, "ATTRIBUTION.md"), "utf8")).toContain("CC-BY 4.0");
    const first = m1.pairs[0];
    expect(gitBlobId(readFileSync(join(out1, "pairs", first.pair, "before.json")))).toBe(first.blobBefore);

    let out = "";
    const io: CliIo = { stdout: { write: (s: string) => ((out += s), true) }, stderr: { write: (s: string) => ((out += s), true) }, env: {} };
    expect(run(["batch", "--pairs", join(out1, "pairs.tsv"), "--json"], io)).toBe(EXIT.REVIEW);
    expect(JSON.parse(out).summary.files).toBe(4);

    writeFileSync(join(out1, "pairs", first.pair, "after.json"), "tampered");
    rmSync(join(out1, "pairs", first.pair, "before.json"));
    expect(verify(out1)).toEqual([`${first.pair}/before.json is missing`, `${first.pair}/after.json: sha256 differs`, `${first.pair}/after.json: git blob id differs`]);
  });
});
