// Builds a reproducible corpus of real advisory edits from a clone of github/advisory-database.
//
//   node scripts/corpus.mjs build  --repo <clone> --commit <sha> --out <dir> [--fetch] [--per-stratum 100,100,50,50]
//   node scripts/corpus.mjs verify --out <dir>
//
// An edit is one advisory file changed by one commit: its version in the parent commit ("before") and in the
// commit ("after"). Edits are grouped into strata (see STRATA) and, within each stratum, ordered by
// sha256("<commit>:<path>") and the first k are taken, so the sample depends only on the pinned commit and the
// stratum sizes, not on the order in which git lists commits. Only commits whose parent is in the clone are used.
//
// Offline by default: every git call sets GIT_NO_LAZY_FETCH=1, so a blob missing from a partial clone is an error.
// With --fetch, the missing blobs of the sample (and only those) are fetched in one request from the clone's
// promisor remote. Nothing is ever written to the clone except those fetched objects.
//
// The advisory data is © GitHub, Inc. and contributors, licensed CC-BY 4.0; build writes ATTRIBUTION.md.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

export const STRATA = [
  { name: "reviewed-single", title: "github-reviewed file modified by a single-advisory commit (\"Publish GHSA-...\")" },
  { name: "reviewed-batch", title: "github-reviewed file modified by any other commit" },
  { name: "unreviewed", title: "unreviewed file modified" },
  { name: "moved", title: "file moved from unreviewed/ to github-reviewed/ (same file name, one commit)" },
];

const BASE_ENV = { GIT_NO_LAZY_FETCH: "1", GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", GIT_PAGER: "cat", LC_ALL: "C" };

export function git(repo, args, { input, lazy = false } = {}) {
  const env = { ...process.env, ...BASE_ENV };
  if (lazy) delete env.GIT_NO_LAZY_FETCH;
  return execFileSync("git", ["-C", repo, "-c", "core.quotePath=false", ...args], { env, input, encoding: "utf8", maxBuffer: 1 << 30, stdio: ["pipe", "pipe", "pipe"] });
}

export const sha256 = (data) => createHash("sha256").update(data).digest("hex");
export const rankKey = (commit, path) => sha256(`${commit}:${path}`);

/** The stratum of a modified path in a commit with subject `subject`, or null when out of scope. */
export function stratumOf(subject, path) {
  if (!path.endsWith(".json") || !path.startsWith("advisories/")) return null;
  if (path.startsWith("advisories/github-reviewed/")) return /^Publish GHSA-[0-9a-z-]+$/.test(subject) ? "reviewed-single" : "reviewed-batch";
  if (path.startsWith("advisories/unreviewed/")) return "unreviewed";
  return null;
}

const baseName = (p) => p.slice(p.lastIndexOf("/") + 1);

/**
 * Every candidate edit reachable from `commit`: {stratum, commit, parent, date, subject, pathBefore, pathAfter,
 * blobBefore, blobAfter}. Commits without a parent in the clone (the shallow boundary, the root) are skipped.
 */
export function candidates(repo, commit) {
  const shallow = new Set();
  const shallowFile = join(git(repo, ["rev-parse", "--git-dir"]).trim().replace(/^(?!\/)/, `${repo}/`), "shallow");
  if (existsSync(shallowFile)) for (const l of readFileSync(shallowFile, "utf8").split("\n")) if (l) shallow.add(l);
  const out = git(repo, ["log", "--no-renames", "--raw", "-z", "--no-abbrev", "--first-parent", "--format=%x01%H %P%x02%cI%x02%s", commit, "--", "advisories/"]);
  const result = [];
  for (const chunk of out.split("\x01").slice(1)) {
    const headerEnd = chunk.indexOf("\x00") === -1 ? chunk.length : chunk.indexOf("\x00");
    const header = chunk.slice(0, headerEnd).replace(/\n+$/, "");
    const [ids, date, subject] = header.split("\x02");
    const [sha, parent] = ids.split(" ");
    if (!parent || shallow.has(sha)) continue;
    const fields = chunk.slice(headerEnd + 1).replace(/^\n/, "").split("\x00");
    const deleted = new Map();
    const added = new Map();
    for (let i = 0; i + 1 < fields.length; i += 2) {
      // ":<old mode> <new mode> <old id> <new id> <status>", then the path.
      const meta = fields[i].replace(/^\n/, "").replace(/^:/, "").split(" ");
      if (meta.length < 5) continue;
      const [oldMode, newMode, oldId, newId, status] = meta;
      const path = fields[i + 1];
      if (status === "M" && oldMode === "100644" && newMode === "100644") {
        const stratum = stratumOf(subject, path);
        if (stratum) result.push({ stratum, commit: sha, parent, date, subject, pathBefore: path, pathAfter: path, blobBefore: oldId, blobAfter: newId });
      } else if (status === "D" && path.startsWith("advisories/unreviewed/") && path.endsWith(".json")) {
        deleted.set(baseName(path), deleted.has(baseName(path)) ? null : { path, id: oldId });
      } else if (status === "A" && path.startsWith("advisories/github-reviewed/") && path.endsWith(".json")) {
        added.set(baseName(path), added.has(baseName(path)) ? null : { path, id: newId });
      }
    }
    for (const [name, d] of deleted) {
      const a = added.get(name);
      if (d && a) result.push({ stratum: "moved", commit: sha, parent, date, subject, pathBefore: d.path, pathAfter: a.path, blobBefore: d.id, blobAfter: a.id });
    }
  }
  return result;
}

/** The first `k` candidates of each stratum by rank key; the order of `all` does not matter. */
export function sample(all, sizes) {
  const picked = [];
  const population = {};
  for (const [i, s] of STRATA.entries()) {
    const pool = all
      .filter((c) => c.stratum === s.name)
      .map((c) => ({ ...c, rank: rankKey(c.commit, c.pathAfter) }))
      .sort((a, b) => (a.rank < b.rank ? -1 : a.rank > b.rank ? 1 : 0));
    population[s.name] = pool.length;
    picked.push(...pool.slice(0, sizes[i] ?? 0));
  }
  return { picked, population };
}

/** Read blobs; with fetch, first fetch the missing ones in one request from the promisor remote. */
export function readBlobs(repo, ids, { fetch = false } = {}) {
  const unique = [...new Set(ids)].sort();
  const check = git(repo, ["cat-file", "--batch-check"], { input: unique.join("\n") + "\n" });
  const missing = check.split("\n").filter((l) => l.endsWith(" missing")).map((l) => l.split(" ")[0]);
  if (missing.length > 0) {
    if (!fetch) throw new Error(`${missing.length} blobs are not in the clone; run again with --fetch to download them (network).`);
    git(repo, ["-c", "fetch.negotiationAlgorithm=noop", "fetch", "origin", "--no-tags", "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", "--stdin"], { input: missing.join("\n") + "\n", lazy: true });
  }
  const blobs = new Map();
  const raw = execFileSync("git", ["-C", repo, "cat-file", "--batch"], { env: { ...process.env, ...BASE_ENV }, input: unique.join("\n") + "\n", maxBuffer: 1 << 30 });
  let at = 0;
  for (const id of unique) {
    const nl = raw.indexOf(0x0a, at);
    const [got, type, size] = raw.subarray(at, nl).toString("latin1").split(" ");
    if (got !== id || type !== "blob") throw new Error(`Unexpected object for ${id}: ${raw.subarray(at, nl).toString("latin1")}`);
    const start = nl + 1;
    blobs.set(id, raw.subarray(start, start + Number(size)));
    at = start + Number(size) + 1;
  }
  return blobs;
}

/** Git's blob id of some bytes, to check the files without git. */
export const gitBlobId = (bytes) => createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");

export const ATTRIBUTION = (source, commit, date) => `# Attribution

The advisory records in \`pairs/\` are unmodified copies of files from the GitHub Advisory Database,
${source}, at the commits listed in \`manifest.json\` (all reachable from \`${commit}\`, committed ${date}).

The GitHub Advisory Database is licensed under the Creative Commons Attribution 4.0 International License
(CC-BY 4.0): https://creativecommons.org/licenses/by/4.0/ . © GitHub, Inc. and the contributors to the database.
The files were not changed; they were selected and arranged into before/after pairs, and \`manifest.json\`,
\`pairs.tsv\` and this file were added, by the corpus script of AdvisoryGuard (scripts/corpus.mjs).
`;

export function build({ repo, commit, out, sizes, fetch = false, source = "https://github.com/github/advisory-database" }) {
  const pinned = git(repo, ["rev-parse", "--verify", "--end-of-options", `${commit}^{commit}`]).trim();
  const pinnedDate = git(repo, ["show", "-s", "--format=%cI", pinned]).trim();
  const oldest = git(repo, ["log", "--first-parent", "--format=%cI", "--reverse", pinned]).split("\n")[0];
  const all = candidates(repo, pinned);
  const { picked, population } = sample(all, sizes);
  const blobs = readBlobs(repo, picked.flatMap((p) => [p.blobBefore, p.blobAfter]), { fetch });
  if (existsSync(join(out, "pairs"))) rmSync(join(out, "pairs"), { recursive: true });
  const pairs = [];
  const tsv = ["# before\tafter (advisoryguard batch --pairs pairs.tsv)"];
  for (const [i, p] of picked.entries()) {
    const id = String(i + 1).padStart(3, "0");
    const dir = join(out, "pairs", id);
    mkdirSync(dir, { recursive: true });
    const before = blobs.get(p.blobBefore);
    const after = blobs.get(p.blobAfter);
    writeFileSync(join(dir, "before.json"), before);
    writeFileSync(join(dir, "after.json"), after);
    tsv.push(`pairs/${id}/before.json\tpairs/${id}/after.json`);
    pairs.push({
      pair: id,
      stratum: p.stratum,
      advisory: baseName(p.pathAfter).replace(/\.json$/, ""),
      commit: p.commit,
      parent: p.parent,
      committed: p.date,
      subject: p.subject,
      pathBefore: p.pathBefore,
      pathAfter: p.pathAfter,
      blobBefore: p.blobBefore,
      blobAfter: p.blobAfter,
      sha256Before: sha256(before),
      sha256After: sha256(after),
      rank: rankKey(p.commit, p.pathAfter),
    });
  }
  const manifest = {
    corpus: "advisoryguard-advisory-edits",
    formatVersion: 1,
    source: { repository: source, commit: pinned, committed: pinnedDate, oldestCommitInClone: oldest, license: "CC-BY-4.0" },
    sampling: {
      method: 'Within each stratum, candidates ordered by sha256("<commit>:<path after>") ascending; the first k taken.',
      strata: STRATA.map((s, i) => ({ ...s, population: population[s.name], sampled: Math.min(sizes[i] ?? 0, population[s.name]) })),
      scope: "First-parent history of the pinned commit, commits whose parent is in the clone, files under advisories/ ending in .json, regular files only.",
    },
    pairs,
  };
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
  writeFileSync(join(out, "pairs.tsv"), tsv.join("\n") + "\n");
  writeFileSync(join(out, "ATTRIBUTION.md"), ATTRIBUTION(source, pinned, pinnedDate));
  return manifest;
}

/** Check every file against the manifest: sha256 and git blob id. Returns a list of problems (empty when all is well). */
export function verify(out) {
  const manifest = JSON.parse(readFileSync(join(out, "manifest.json"), "utf8"));
  const problems = [];
  for (const p of manifest.pairs) {
    for (const [side, sha, blob] of [["before", p.sha256Before, p.blobBefore], ["after", p.sha256After, p.blobAfter]]) {
      const file = join(out, "pairs", p.pair, `${side}.json`);
      if (!existsSync(file)) {
        problems.push(`${p.pair}/${side}.json is missing`);
        continue;
      }
      const bytes = readFileSync(file);
      if (sha256(bytes) !== sha) problems.push(`${p.pair}/${side}.json: sha256 differs`);
      if (gitBlobId(bytes) !== blob) problems.push(`${p.pair}/${side}.json: git blob id differs`);
    }
  }
  return problems;
}

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 ? process.argv[i + 1] : fallback;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const cmd = process.argv[2];
  if (cmd === "build") {
    const sizes = (arg("--per-stratum", "100,100,50,50") ?? "").split(",").map(Number);
    const m = build({ repo: arg("--repo"), commit: arg("--commit", "HEAD"), out: arg("--out"), sizes, fetch: process.argv.includes("--fetch") });
    console.log(`${m.pairs.length} pairs from ${m.source.commit} written to ${arg("--out")}`);
    for (const s of m.sampling.strata) console.log(`  ${s.name}: ${s.sampled} of ${s.population}`);
  } else if (cmd === "verify") {
    const problems = verify(arg("--out"));
    for (const p of problems) console.log(p);
    console.log(problems.length === 0 ? "All files match the manifest." : `${problems.length} problems.`);
    process.exitCode = problems.length === 0 ? 0 : 1;
  } else {
    console.error("usage: node scripts/corpus.mjs build --repo <clone> --commit <sha> --out <dir> [--fetch] [--per-stratum a,b,c,d]\n       node scripts/corpus.mjs verify --out <dir>");
    process.exitCode = 3;
  }
}
