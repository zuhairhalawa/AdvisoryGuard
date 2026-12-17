import { describe, expect, it } from "vitest";
// @ts-expect-error: a plain JavaScript script without type declarations
import { cohensKappa, markdown, pairOf, parseLabels, score, template, wilson } from "../scripts/evaluate.mjs";

// Harness test on self-labelled synthetic examples: these labels test the arithmetic, not AdvisoryGuard.
const f = (rule: string, path: string, level = "review", extra: Record<string, unknown> = {}) => ({ code: "c", rule, level, path, message: "m", ...extra });
const report = {
  files: [
    { path: "pairs/001/after.json", findings: [f("AG210", "severity[CVSS_V3]"), f("AG204", "modified", "info")] },
    { path: "pairs/002/after.json", findings: [f("AG243", "aliases[CVE-1]"), f("AG243", "aliases[CVE-2]")] },
    { path: "pairs/003/after.json", findings: [f("AG222", "affected[0].package.name", "review", { before: "Foo", after: "foo " })] },
  ],
};
const jsonl = (rows: object[]): string => rows.map((r) => JSON.stringify(r)).join("\n");
const A = jsonl([
  { pair: "001", rule: "AG210", path: "severity[CVSS_V3]", label: "useful", rater: "A" },
  { pair: "002", rule: "AG243", path: "aliases[CVE-1]", label: "useful", rater: "A" },
  { pair: "002", rule: "AG243", path: "aliases[CVE-2]", label: "noise", rater: "A" },
  { pair: "003", rule: "AG222", path: "affected[0].package.name", label: "noise", rater: "A" },
  { pair: "001", kind: "missed", rule: "AG211", rater: "A", note: "vector change not reported" },
  { pair: "002", kind: "missed", rule: null, rater: "A", note: "no rule covers this" },
  { pair: "009", rule: "AG210", path: "x", label: "useful", rater: "A" },
  { pair: "003", rule: "AG222", path: "p", label: null, rater: "A" },
]);
const B = jsonl([
  { pair: "001", rule: "AG210", path: "severity[CVSS_V3]", label: "useful", rater: "B" },
  { pair: "002", rule: "AG243", path: "aliases[CVE-1]", label: "useful", rater: "B" },
  { pair: "002", rule: "AG243", path: "aliases[CVE-2]", label: "useful", rater: "B" },
  { pair: "003", rule: "AG222", path: "affected[0].package.name", label: "noise", rater: "B" },
]);

describe("evaluation harness (harness test on 4 self-labelled findings)", () => {
  it("agreement, disagreement and per-rule precision and recall", () => {
    const s = score(report, [...parseLabels(A, "A"), ...parseLabels(B, "B")]);
    expect(s.pairs).toBe(3);
    expect(s.reviewFindings).toBe(4);
    expect(s.raters).toEqual(["A", "B"]);
    expect(s.kappa).toBeCloseTo(0.5, 10);
    expect(s.kappaItems).toBe(4);
    expect(s.labelled).toBe(3);
    expect(s.disagreements.map((d: { path: string }) => d.path)).toEqual(["aliases[CVE-2]"]);
    expect(s.unknownLabels).toHaveLength(1);
    expect(s.missedWithoutRule).toBe(1);
    const row = (r: string) => s.rules.find((x: { rule: string }) => x.rule === r);
    expect(row("AG210")).toMatchObject({ findings: 1, labelled: 1, useful: 1, precision: 1, recall: 1 });
    expect(row("AG211")).toMatchObject({ findings: 0, missed: 1, precision: null, recall: 0 });
    expect(row("AG222")).toMatchObject({ labelled: 1, noise: 1, precision: 0 });
    expect(row("AG243")).toMatchObject({ findings: 2, labelled: 1, useful: 1, precision: 1 });
    expect(row("AG204")).toBeUndefined();
  });

  it("an adjudicated label settles a disagreement", () => {
    const adj = jsonl([{ pair: "002", rule: "AG243", path: "aliases[CVE-2]", label: "noise", rater: "adjudicated" }]);
    const s = score(report, [...parseLabels(A), ...parseLabels(B), ...parseLabels(adj)]);
    expect(s.disagreements).toEqual([]);
    expect(s.raters).toEqual(["A", "B"]);
    expect(s.rules.find((x: { rule: string }) => x.rule === "AG243")).toMatchObject({ labelled: 2, useful: 1, noise: 1, precision: 0.5 });
    expect(markdown(s)).toContain("| AG243 | 2 | 2 | 1 | 1 | 0 | 0 | 50.0% | 9.5% to 90.5% | 100.0% |");
  });

  it("one rater: no kappa", () => {
    const s = score(report, parseLabels(A));
    expect(s.kappa).toBeNull();
    expect(markdown(s)).toContain("Cohen's kappa: -");
  });

  it("statistics", () => {
    expect(cohensKappa([])).toBeNull();
    expect(cohensKappa([["useful", "useful"]])).toBeNull();
    expect(cohensKappa([["useful", "useful"], ["noise", "noise"]])).toBe(1);
    expect(wilson(0, 0)).toBeNull();
    const [lo, hi] = wilson(5, 10) as [number, number];
    expect(lo).toBeCloseTo(0.2366, 4);
    expect(hi).toBeCloseTo(0.7634, 4);
  });

  it("template lists review findings, with rule-based pre-labels only", () => {
    const rows = template(report).split("\n").map((l: string) => JSON.parse(l));
    expect(rows).toHaveLength(4);
    expect(rows.every((r: { label: unknown; rater: unknown }) => r.label === null && r.rater === null)).toBe(true);
    expect(rows.filter((r: { prelabel?: unknown }) => r.prelabel)).toEqual([
      expect.objectContaining({ pair: "003", prelabel: { label: "noise", reason: expect.stringContaining("rule-based") } }),
    ]);
    expect(pairOf("x/pairs/017/after.json")).toBe("017");
    expect(pairOf("other.json")).toBe("other.json");
  });

  it("malformed label files name the line", () => {
    expect(() => parseLabels("{", "l.jsonl")).toThrow("l.jsonl line 1: not JSON");
    expect(() => parseLabels('{"pair":"1","label":"useful"}')).toThrow('"pair" and "rater" are required');
    expect(parseLabels('{"pair":"1","label":null,"rater":null}')).toEqual([]);
    expect(() => parseLabels('{"pair":"1","rater":"A","label":"maybe","rule":"AG1","path":"p"}')).toThrow("label must be one of useful, noise, wrong");
    expect(() => parseLabels('{"pair":"1","rater":"A","label":"useful"}')).toThrow('"rule" and "path" are required');
    expect(() => parseLabels('{"pair":"1","rater":"A","kind":"missed","rule":5}')).toThrow("rule id or null");
  });
});
