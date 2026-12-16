import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { diffTexts, validateText } from "../src/core/analyze.js";
import { compareBatch } from "../src/core/batch.js";
import type { BatchItem } from "../src/core/batch.js";
import { cvss3BaseScore, parseCvss } from "../src/core/cvss.js";
import { parseAdvisoryText } from "../src/core/load.js";
import { RULES, allowedCode, findRule } from "../src/core/rules.js";
import type { JsonObject, JsonValue } from "../src/core/types.js";

// Property-based tests. The seed is fixed so that a run is reproducible; a failure prints the counterexample
// and the path to replay it. Set FC_RUNS (more cases) or FC_SEED (other cases) to explore further.
const RUNS = Number(process.env.FC_RUNS ?? 150);
const params = { numRuns: RUNS, seed: Number(process.env.FC_SEED ?? 20261216) };

// ---------------------------------------------------------------- generators

const GHSA = "23456789cfghjmpqrvwx";
const ghsaPart = fc.string({ unit: fc.constantFrom(...GHSA), minLength: 4, maxLength: 4 });
const ghsaId = fc.tuple(ghsaPart, ghsaPart, ghsaPart).map(([a, b, c]) => `GHSA-${a}-${b}-${c}`);
const timestamp = fc
  .date({ min: new Date("2015-01-01T00:00:00Z"), max: new Date("2026-12-01T00:00:00Z"), noInvalidDate: true })
  .map((d) => d.toISOString().replace(/\.\d{3}Z$/, "Z"));
const word = fc.string({ unit: fc.constantFrom(..."abcdefghijklmnopqrstuvwxyz"), minLength: 1, maxLength: 8 });
const semver = fc.tuple(fc.nat(20), fc.nat(20), fc.nat(20)).map(([a, b, c]) => `${a}.${b}.${c}`);

const V3_METRICS: [string, string[]][] = [
  ["AV", ["N", "A", "L", "P"]],
  ["AC", ["L", "H"]],
  ["PR", ["N", "L", "H"]],
  ["UI", ["N", "R"]],
  ["S", ["U", "C"]],
  ["C", ["N", "L", "H"]],
  ["I", ["N", "L", "H"]],
  ["A", ["N", "L", "H"]],
];
const cvss3 = fc
  .tuple(fc.constantFrom("3.0", "3.1"), ...V3_METRICS.map(([, values]) => fc.constantFrom(...values)))
  .map(([v, ...vals]) => `CVSS:${v}/${V3_METRICS.map(([m], i) => `${m}:${vals[i]}`).join("/")}`);

const event = fc.oneof(semver.map((v) => ({ fixed: v })), semver.map((v) => ({ last_affected: v })));
const affected = fc.record({
  package: fc.record({ ecosystem: fc.constantFrom("npm", "PyPI", "Go", "Maven", "crates.io"), name: word }),
  ranges: fc.array(
    fc.record({
      type: fc.constant("ECOSYSTEM"),
      events: fc.tuple(semver, fc.option(event, { nil: undefined })).map(([intro, end]) => (end ? [{ introduced: intro }, end] : [{ introduced: intro }])),
    }),
    { minLength: 1, maxLength: 2 },
  ),
});

/** A valid OSV record in the shape GitHub publishes. */
const advisory: fc.Arbitrary<JsonObject> = fc
  .record({
    id: ghsaId,
    modified: timestamp,
    published: timestamp,
    summary: word,
    details: fc.array(word, { minLength: 1, maxLength: 12 }).map((w) => w.join(" ")),
    aliases: fc.uniqueArray(fc.nat(99999).map((n) => `CVE-2024-${String(n + 10000)}`), { maxLength: 3 }),
    severity: fc.option(cvss3.map((score) => [{ type: "CVSS_V3", score }]), { nil: undefined }),
    affected: fc.array(affected, { minLength: 1, maxLength: 3 }),
    references: fc.uniqueArray(word.map((w) => ({ type: "WEB", url: `https://example.org/${w}` })), { minLength: 1, maxLength: 3, selector: (r) => r.url }),
    database_specific: fc.record({ cwe_ids: fc.uniqueArray(fc.integer({ min: 1, max: 1500 }).map((n) => `CWE-${n}`), { maxLength: 3 }), severity: fc.constantFrom("LOW", "MODERATE", "HIGH", "CRITICAL") }),
  })
  .map((r) => {
    const out: Record<string, unknown> = { schema_version: "1.4.0", ...r };
    if (out.severity === undefined) delete out.severity;
    return JSON.parse(JSON.stringify(out)) as JsonObject;
  });

/** Every path to a value inside a JSON object, as a list of keys and indexes. */
function paths(v: JsonValue, prefix: (string | number)[] = []): (string | number)[][] {
  if (v === null || typeof v !== "object") return [];
  const entries: [string | number, JsonValue][] = Array.isArray(v) ? v.map((x, i) => [i, x]) : Object.entries(v);
  return entries.flatMap(([k, x]) => [[...prefix, k], ...paths(x, [...prefix, k])]);
}

function valueAt(doc: JsonValue, path: (string | number)[]): JsonValue {
  return path.reduce<JsonValue>((v, k) => (v as Record<string | number, JsonValue>)[k] as JsonValue, doc);
}

/** Paths to values that carry information: not an empty array, object or string (removing those loses nothing). */
function dataPaths(doc: JsonObject): (string | number)[][] {
  return paths(doc).filter((p) => {
    const v = valueAt(doc, p);
    return !(v === "" || (Array.isArray(v) && v.length === 0) || (v !== null && typeof v === "object" && Object.keys(v).length === 0));
  });
}

/** A copy without the value at `path` (array items are spliced out). */
function without(doc: JsonObject, path: (string | number)[]): JsonObject {
  const copy = structuredClone(doc) as Record<string | number, unknown>;
  let parent: Record<string | number, unknown> | unknown[] = copy;
  for (const k of path.slice(0, -1)) parent = (parent as Record<string | number, unknown>)[k] as Record<string | number, unknown>;
  const last = path[path.length - 1] as string | number;
  if (Array.isArray(parent)) parent.splice(last as number, 1);
  else Reflect.deleteProperty(parent, last);
  return copy as JsonObject;
}

/** The same object with every object's keys in reverse order. */
function reverseKeys(v: JsonValue): JsonValue {
  if (Array.isArray(v)) return v.map(reverseKeys);
  if (v === null || typeof v !== "object") return v;
  return Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, reverseKeys(x)]));
}

const text = (d: JsonValue): string => JSON.stringify(d, null, 2);

// ---------------------------------------------------------------- properties

describe("properties of diff", () => {
  it("the generator produces valid records", () => {
    fc.assert(
      fc.property(advisory, (a) => {
        const r = validateText(text(a));
        expect(r.findings.filter((f) => f.level === "error")).toEqual([]);
      }),
      params,
    );
  });

  it("a record compared with itself, or with its keys reordered, has no findings", () => {
    fc.assert(
      fc.property(advisory, (a) => {
        for (const other of [a, reverseKeys(a)]) {
          const r = diffTexts(text(a), JSON.stringify(other));
          expect(r.identical).toBe(true);
          expect(r.status).toBe("clean");
          expect(r.findings).toEqual([]);
        }
      }),
      params,
    );
  });

  it("removing any value anywhere is never silent: it needs review or makes the record invalid", () => {
    // The central promise of AdvisoryGuard: no edit can drop data without a review or an error. Empty arrays,
    // objects and strings hold no data, so removing one is not data loss and is left out.
    fc.assert(
      fc.property(
        advisory.chain((a) => fc.tuple(fc.constant(a), fc.constantFrom(...dataPaths(a)))),
        ([a, path]) => {
          const after = without(a, path);
          const r = diffTexts(text(a), text(after));
          expect(r.status === "review" || r.status === "invalid", `removing ${JSON.stringify(path)}`).toBe(true);
        },
      ),
      params,
    );
  });

  it("removing the CVSS vector is always reported as severity-removed", () => {
    fc.assert(
      fc.property(advisory, cvss3, (a, score) => {
        const before = { ...a, severity: [{ type: "CVSS_V3", score }] };
        const after: Record<string, unknown> = { ...before };
        delete after.severity;
        const r = diffTexts(text(before), text(after as JsonObject));
        const f = r.findings.find((x) => x.code === "severity-removed");
        expect(f?.rule).toBe("AG210");
        expect(f?.level).toBe("review");
      }),
      params,
    );
  });

  it("allowing every review rule by id clears the review status, and never hides invalid data", () => {
    const allIds = RULES.map((r) => r.id);
    fc.assert(
      fc.property(
        advisory.chain((a) => fc.tuple(fc.constant(a), fc.constantFrom(...dataPaths(a)))),
        ([a, path]) => {
          const r = diffTexts(text(a), text(without(a, path)), { allow: allIds });
          expect(r.status === "clean" || r.status === "invalid").toBe(true);
          if (r.status === "invalid") expect(r.after.valid).toBe(false);
        },
      ),
      params,
    );
  });

  it("the result is the same on every run (no hidden state)", () => {
    fc.assert(
      fc.property(advisory, advisory, (a, b) => {
        expect(JSON.stringify(diffTexts(text(a), text(b)))).toBe(JSON.stringify(diffTexts(text(a), text(b))));
      }),
      { ...params, numRuns: Math.ceil(RUNS / 3) },
    );
  });
});

describe("robustness", () => {
  it("parsing never throws, whatever the text", () => {
    fc.assert(
      fc.property(fc.oneof(fc.string(), fc.json(), fc.string({ unit: "binary" })), (s) => {
        const j = parseAdvisoryText(s);
        const y = parseAdvisoryText(s, "yaml");
        expect(typeof j.ok).toBe("boolean");
        expect(typeof y.ok).toBe("boolean");
      }),
      { ...params, numRuns: RUNS * 3 },
    );
  });

  it("validation and comparison never throw on arbitrary JSON objects", () => {
    const obj = fc.dictionary(fc.constantFrom("id", "modified", "published", "affected", "severity", "references", "aliases", "withdrawn", "database_specific", "summary", "details", "x"), fc.jsonValue({ maxDepth: 4 }));
    fc.assert(
      fc.property(obj, obj, (a, b) => {
        const r = diffTexts(JSON.stringify(a), JSON.stringify(b));
        expect(["clean", "review", "invalid"]).toContain(r.status);
        for (const f of [...r.findings, ...r.after.findings]) expect(findRule(f.code)?.id).toBe(f.rule);
      }),
      params,
    );
  });

  it("CVSS v3 scores are between 0 and 10 with one decimal, and parsing never throws", () => {
    fc.assert(
      fc.property(cvss3, fc.string(), (v, junk) => {
        const p = parseCvss(v);
        expect(p.ok).toBe(true);
        const score = p.ok ? cvss3BaseScore(p.value) : null;
        expect(score).not.toBeNull();
        expect(score as number).toBeGreaterThanOrEqual(0);
        expect(score as number).toBeLessThanOrEqual(10);
        expect(Math.round((score as number) * 10)).toBeCloseTo((score as number) * 10, 9);
        expect(typeof parseCvss(junk).ok).toBe("boolean");
      }),
      params,
    );
  });
});

describe("YAML and batch", () => {
  it("a record written as YAML reads back as the same data, with no implicit-type warnings", () => {
    fc.assert(
      fc.property(advisory, (a) => {
        const p = parseAdvisoryText(stringify(a), "yaml");
        expect(p.ok).toBe(true);
        if (p.ok) {
          expect(p.data).toEqual(a);
          expect(p.warnings).toEqual([]);
        }
      }),
      params,
    );
  });

  it("the order of the items never changes a batch result", () => {
    fc.assert(
      fc.property(
        fc.array(fc.tuple(advisory, advisory), { minLength: 1, maxLength: 5 }).chain((pairs) => {
          const items: BatchItem[] = pairs.map(([a, b], i) => ({ change: "modified", beforePath: `f${i}.json`, afterPath: `f${i}.json`, readBefore: () => text(a), readAfter: () => text(b) }));
          return fc.tuple(fc.constant(items), fc.shuffledSubarray(items, { minLength: items.length, maxLength: items.length }));
        }),
        ([items, shuffled]) => {
          expect(JSON.stringify(compareBatch(shuffled))).toBe(JSON.stringify(compareBatch(items)));
        },
      ),
      { ...params, numRuns: Math.ceil(RUNS / 3) },
    );
  });

  it("rule ids and codes name the same rule", () => {
    fc.assert(
      fc.property(fc.constantFrom(...RULES), fc.boolean(), (r, lower) => {
        expect(allowedCode(lower ? r.id.toLowerCase() : r.id)).toBe(r.code);
        expect(findRule(r.code)).toBe(r);
      }),
      params,
    );
  });
});
