// Per-rule precision and recall of AdvisoryGuard's review findings against human labels.
//
//   node scripts/evaluate.mjs template --report <batch.json> > labels-<rater>.jsonl
//   node scripts/evaluate.mjs score --report <batch.json> --labels <a.jsonl> [--labels <b.jsonl>] [--json]
//
// <batch.json> is the output of `advisoryguard batch --pairs pairs.tsv --json` over the corpus. Only review-level
// findings are evaluated: they are the ones that make a run fail. The label format is documented in
// EVALUATION.md; in short, one JSON object per line:
//   {"pair":"001","rule":"AG243","path":"aliases","label":"useful"|"noise"|"wrong","rater":"A","note":"..."}
//   {"pair":"001","kind":"missed","rule":"AG210"|null,"rater":"A","note":"what should have been reported"}
// A finding is identified by pair, rule and path. With two raters, a finding counts only where both gave the same
// label; disagreements are listed for adjudication, and a label with "rater":"adjudicated" settles one.
// Pre-labels ("prelabel":{...}) written by `template` are suggestions with a stated rule-based reason. They are
// never counted as labels.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const LABELS = ["useful", "noise", "wrong"];

/** Review findings of a batch report, one entry per (pair, rule, path). */
export function reviewFindings(report) {
  const out = [];
  for (const file of report.files) {
    const pair = pairOf(file.path);
    for (const f of file.findings) if (f.level === "review") out.push({ pair, rule: f.rule, code: f.code, path: f.path, before: f.before, after: f.after });
  }
  return out;
}

/** "pairs/017/after.json" -> "017"; other paths are used as they are. */
export function pairOf(path) {
  const m = /(?:^|\/)pairs\/([^/]+)\/[^/]+$/.exec(path);
  return m ? m[1] : path;
}

export const keyOf = (x) => `${x.pair}\u0000${x.rule}\u0000${x.path}`;

/**
 * A rule-based pre-label, or null. Only mechanical reasons are used:
 * - a value that changed only in letter case or surrounding white space is a "noise" candidate.
 */
export function prelabel(f) {
  if (typeof f.before === "string" && typeof f.after === "string" && f.before !== f.after && f.before.trim().toLowerCase() === f.after.trim().toLowerCase()) {
    return { label: "noise", reason: "rule-based: before and after differ only in letter case or surrounding white space" };
  }
  return null;
}

export function template(report) {
  return reviewFindings(report)
    .map((f) => {
      const p = prelabel(f);
      return JSON.stringify({ pair: f.pair, rule: f.rule, code: f.code, path: f.path, label: null, rater: null, note: "", ...(p ? { prelabel: p } : {}) });
    })
    .join("\n");
}

/** Parse a JSONL label file; throws with the line number on a malformed line. */
export function parseLabels(text, name = "labels") {
  const out = [];
  for (const [i, line] of text.split("\n").entries()) {
    if (line.trim() === "") continue;
    let x;
    try {
      x = JSON.parse(line);
    } catch {
      throw new Error(`${name} line ${i + 1}: not JSON`);
    }
    if (x.kind !== "missed" && (x.label === null || x.label === undefined)) continue; // a template line not labelled yet
    if (typeof x.pair !== "string" || typeof x.rater !== "string" || x.rater === "") throw new Error(`${name} line ${i + 1}: "pair" and "rater" are required`);
    if (x.kind === "missed") {
      if (x.rule !== null && typeof x.rule !== "string") throw new Error(`${name} line ${i + 1}: "rule" must be a rule id or null`);
      out.push({ kind: "missed", pair: x.pair, rule: x.rule ?? null, rater: x.rater });
      continue;
    }
    if (!LABELS.includes(x.label)) throw new Error(`${name} line ${i + 1}: label must be one of ${LABELS.join(", ")}`);
    if (typeof x.rule !== "string" || typeof x.path !== "string") throw new Error(`${name} line ${i + 1}: "rule" and "path" are required`);
    out.push({ kind: "finding", pair: x.pair, rule: x.rule, path: x.path, label: x.label, rater: x.rater });
  }
  return out;
}

/** Cohen's kappa for two raters over the same items; null when undefined (no items, or no variation by chance). */
export function cohensKappa(pairs) {
  const n = pairs.length;
  if (n === 0) return null;
  const agree = pairs.filter(([a, b]) => a === b).length / n;
  let chance = 0;
  for (const l of LABELS) chance += (pairs.filter(([a]) => a === l).length / n) * (pairs.filter(([, b]) => b === l).length / n);
  return chance === 1 ? null : (agree - chance) / (1 - chance);
}

/** Wilson score interval (95%) for k successes out of n. */
export function wilson(k, n) {
  if (n === 0) return null;
  const z = 1.959963984540054;
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}

export function score(report, labels) {
  const findings = reviewFindings(report);
  const known = new Map(findings.map((f) => [keyOf(f), f]));
  const byKey = new Map();
  const unknown = [];
  for (const l of labels.filter((x) => x.kind === "finding")) {
    if (!known.has(keyOf(l))) {
      unknown.push(l);
      continue;
    }
    const m = byKey.get(keyOf(l)) ?? new Map();
    m.set(l.rater, l.label);
    byKey.set(keyOf(l), m);
  }
  const raters = [...new Set(labels.filter((l) => l.rater !== "adjudicated").map((l) => l.rater))].sort();
  const final = new Map();
  const disagreements = [];
  const kappaPairs = [];
  for (const [key, m] of byKey) {
    if (m.has("adjudicated")) {
      final.set(key, m.get("adjudicated"));
    }
    const given = raters.filter((r) => m.has(r)).map((r) => m.get(r));
    if (raters.length >= 2 && m.has(raters[0]) && m.has(raters[1])) kappaPairs.push([m.get(raters[0]), m.get(raters[1])]);
    if (final.has(key)) continue;
    if (given.length > 0 && given.every((g) => g === given[0])) final.set(key, given[0]);
    else if (given.length > 1) disagreements.push({ ...known.get(key), labels: Object.fromEntries(m) });
  }
  const missed = labels.filter((l) => l.kind === "missed");
  const rules = new Map();
  const row = (rule) => rules.get(rule) ?? rules.set(rule, { rule, findings: 0, labelled: 0, useful: 0, noise: 0, wrong: 0, missed: 0 }).get(rule);
  for (const f of findings) row(f.rule).findings++;
  for (const [key, label] of final) {
    const r = row(known.get(key).rule);
    r.labelled++;
    r[label]++;
  }
  for (const m of missed) if (m.rule) row(m.rule).missed++;
  const table = [...rules.values()]
    .sort((a, b) => (a.rule < b.rule ? -1 : 1))
    .map((r) => ({
      ...r,
      precision: r.labelled === 0 ? null : r.useful / r.labelled,
      precision95: wilson(r.useful, r.labelled),
      recall: r.useful + r.missed === 0 ? null : r.useful / (r.useful + r.missed),
    }));
  return {
    pairs: new Set(report.files.map((f) => pairOf(f.path))).size,
    reviewFindings: findings.length,
    labelled: final.size,
    raters,
    kappa: raters.length >= 2 ? cohensKappa(kappaPairs) : null,
    kappaItems: kappaPairs.length,
    disagreements,
    unknownLabels: unknown,
    missedWithoutRule: missed.filter((m) => !m.rule).length,
    rules: table,
  };
}

const pct = (x) => (x === null ? "-" : `${(100 * x).toFixed(1)}%`);

export function markdown(s) {
  const lines = [
    `Pairs: ${s.pairs}. Review findings: ${s.reviewFindings}. Labelled (agreed or adjudicated): ${s.labelled}.`,
    `Raters: ${s.raters.join(", ") || "none"}. Cohen's kappa: ${s.kappa === null ? "-" : s.kappa.toFixed(3)} over ${s.kappaItems} findings labelled by both. Open disagreements: ${s.disagreements.length}.`,
    "",
    "| Rule | Findings | Labelled | Useful | Noise | Wrong | Missed | Precision | 95% interval | Recall |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];
  for (const r of s.rules) {
    const ci = r.precision95 ? `${pct(r.precision95[0])} to ${pct(r.precision95[1])}` : "-";
    lines.push(`| ${r.rule} | ${r.findings} | ${r.labelled} | ${r.useful} | ${r.noise} | ${r.wrong} | ${r.missed} | ${pct(r.precision)} | ${ci} | ${pct(r.recall)} |`);
  }
  return lines.join("\n");
}

function args(name) {
  const out = [];
  for (let i = 0; i < process.argv.length; i++) if (process.argv[i] === name) out.push(process.argv[i + 1]);
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [cmd] = process.argv.slice(2);
  const report = JSON.parse(readFileSync(args("--report")[0], "utf8"));
  if (cmd === "template") {
    process.stdout.write(template(report) + "\n");
  } else if (cmd === "score") {
    try {
      const labels = args("--labels").flatMap((p) => parseLabels(readFileSync(p, "utf8"), p));
      const s = score(report, labels);
      process.stdout.write((process.argv.includes("--json") ? JSON.stringify(s, null, 2) : markdown(s)) + "\n");
    } catch (e) {
      console.error(e.message);
      process.exitCode = 3;
    }
  } else {
    console.error("usage: node scripts/evaluate.mjs template|score --report <batch.json> [--labels <file.jsonl>]... [--json]");
    process.exitCode = 3;
  }
}
