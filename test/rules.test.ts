import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { EXIT, run } from "../src/cli/main.js";
import type { CliIo } from "../src/cli/main.js";
import { RULES, allowedCode, findRule, ruleMarkdown, rulesIndexMarkdown, withRule } from "../src/core/rules.js";
import { base, diff, edit } from "./helpers.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (p: string): string => readFileSync(ROOT + p, "utf8");

function cli(args: string[]): { code: number; out: string; err: string } {
  let out = "";
  let err = "";
  const io: CliIo = { stdout: { write: (s: string) => ((out += s), true) }, stderr: { write: (s: string) => ((err += s), true) }, env: {} };
  return { code: run(args, io), out, err };
}

/** Every source file that creates findings. */
function sourceFiles(dir = "src"): string[] {
  return readdirSync(ROOT + dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? sourceFiles(`${dir}/${e.name}`) : e.name.endsWith(".ts") ? [`${dir}/${e.name}`] : [],
  );
}

/** Codes written as literals where findings are created, plus the few built from a template. */
function codesInSource(): { literal: Set<string>; templates: number } {
  const literal = new Set<string>();
  let templates = 0;
  for (const f of sourceFiles()) {
    if (f.endsWith("rules.ts")) continue;
    const text = read(f);
    for (const m of text.matchAll(/code: "([a-z0-9-]+)"/g)) literal.add(m[1] as string);
    for (const m of text.matchAll(/err2\(\s*"([a-z0-9-]+)"/g)) literal.add(m[1] as string);
    templates += [...text.matchAll(/code: `/g)].length;
  }
  return { literal, templates };
}

/** The codes the template sites in diff/fields.ts can produce. */
const TEMPLATE_CODES = [
  ...["alias", "related", "upstream"].flatMap((n) => [`${n}-removed`, `${n}-added`]),
  ...["summary", "details"].flatMap((n) => [`${n}-removed`, `${n}-added`, `${n}-changed`]),
];

describe("rule registry", () => {
  it("ids and codes are unique and well formed", () => {
    const ids = RULES.map((r) => r.id);
    const codes = RULES.map((r) => r.code);
    expect(new Set(ids).size).toBe(ids.length);
    expect(new Set(codes).size).toBe(codes.length);
    for (const r of RULES) {
      expect(r.id).toMatch(/^AG[0-9]{3}$/);
      expect(r.code).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
      expect(r.levels.length).toBeGreaterThan(0);
      expect(r.summary.length).toBeGreaterThan(10);
      expect(r.summary).not.toContain("\n");
      expect(r.detail.length).toBeGreaterThan(10);
      const group = { input: "0", validate: "1", diff: "2", batch: "3" }[r.group];
      expect(r.id.charAt(2)).toBe(group);
    }
  });

  it("every code the source can report has a rule, and every rule is reported somewhere", () => {
    const { literal, templates } = codesInSource();
    // Five sites build codes from a template; if this changes, update TEMPLATE_CODES.
    expect(templates).toBe(5);
    const reported = new Set([...literal, ...TEMPLATE_CODES]);
    const registered = new Set(RULES.filter((r) => r.retired === undefined).map((r) => r.code));
    expect([...reported].filter((c) => !registered.has(c)).sort()).toEqual([]);
    expect([...registered].filter((c) => !reported.has(c)).sort()).toEqual([]);
  });

  it("no rule id is ever renamed, reused or removed", () => {
    // test/fixtures/rule-ids.json is append-only. A new rule must be added to it; an existing entry must never
    // change. Retiring a rule keeps its entry and its id. See docs/COMPATIBILITY.md.
    const frozen = JSON.parse(read("test/fixtures/rule-ids.json")) as Record<string, string>;
    for (const [id, code] of Object.entries(frozen)) {
      expect(findRule(id)?.code, `rule ${id} must still exist with code ${code}`).toBe(code);
    }
    for (const r of RULES) expect(frozen[r.id], `${r.id} (${r.code}) is missing from test/fixtures/rule-ids.json`).toBe(r.code);
  });

  it("each rule has its generated documentation page, and the index is current", () => {
    for (const r of RULES) expect(read(`docs/rules/${r.id}.md`)).toBe(ruleMarkdown(r));
    expect(read("docs/rules/README.md")).toBe(rulesIndexMarkdown());
    const pages = readdirSync(ROOT + "docs/rules").filter((n) => n !== "README.md");
    expect(pages.sort()).toEqual(RULES.map((r) => `${r.id}.md`).sort());
  });

  it("looks rules up by code or id, in any case for ids", () => {
    expect(findRule("severity-removed")?.id).toBe("AG210");
    expect(findRule("ag210")?.code).toBe("severity-removed");
    expect(findRule("nope")).toBeUndefined();
    expect(allowedCode("AG210")).toBe("severity-removed");
    expect(allowedCode("severity-removed")).toBe("severity-removed");
    expect(allowedCode("unknown")).toBe("unknown");
  });

  it("withRule leaves unknown codes alone and is idempotent", () => {
    const f = { code: "made-up", level: "info" as const, path: "$", message: "m" };
    expect(withRule(f)).toBe(f);
    const g = withRule({ code: "severity-removed", level: "review", path: "severity", message: "m" });
    expect(Object.keys(g)).toEqual(["code", "rule", "level", "path", "message"]);
    expect(withRule(g)).toEqual(g);
  });

  it("documentation pages describe each kind of level", () => {
    expect(ruleMarkdown(findRule("AG210") as never)).toContain("--allow severity-removed");
    expect(ruleMarkdown(findRule("AG002") as never)).toContain("never hides invalid data");
    expect(ruleMarkdown(findRule("AG204") as never)).toContain("never changes the exit code");
    expect(ruleMarkdown({ ...(findRule("AG204") as never as object), retired: "9.0.0" } as never)).toContain("Retired in | 9.0.0");
  });
});

describe("rule ids in reports", () => {
  it("every finding carries its rule id, in diff and validate results", () => {
    const r = diff(base(), edit((d) => (delete d.severity, (d.id = "GHSA-2222-3333-4444"))));
    expect(r.findings.length).toBeGreaterThan(0);
    for (const f of [...r.findings, ...r.after.findings, ...r.before.findings]) expect(f.rule).toBe(findRule(f.code)?.id);
  });

  it("the text report shows the rule id next to the code", () => {
    const r = cli(["diff", "test/fixtures/regression-before.json", "test/fixtures/regression-after-bug.json"].map((p, i) => (i === 0 ? p : ROOT + p)));
    expect(r.out).toContain("REVIEW  AG210 severity-removed  severity[CVSS_V3]");
  });

  it("--allow accepts rule ids as well as codes", () => {
    const before = ROOT + "test/fixtures/regression-before.json";
    const after = ROOT + "test/fixtures/regression-after-correct.json";
    expect(cli(["diff", before, after]).code).toBe(EXIT.REVIEW);
    expect(cli(["diff", before, after, "--allow", "AG222"]).code).toBe(EXIT.OK);
    expect(cli(["diff", before, after, "--allow", "ag222"]).code).toBe(EXIT.OK);
  });
});

describe("rules command", () => {
  it("lists every rule", () => {
    const r = cli(["rules"]);
    expect(r.code).toBe(EXIT.OK);
    for (const rule of RULES) expect(r.out).toContain(`${rule.id}  ${rule.code}`);
  });

  it("explains one rule by id or code", () => {
    const a = cli(["rules", "AG210"]);
    const b = cli(["rules", "severity-removed"]);
    expect(a.code).toBe(EXIT.OK);
    expect(a.out).toBe(b.out);
    expect(a.out).toContain("A CVSS entry was removed.");
    expect(a.out).toContain("--allow severity-removed");
  });

  it("JSON lists the registry", () => {
    const j = JSON.parse(cli(["rules", "--json"]).out);
    expect(j.rules).toHaveLength(RULES.length);
    expect(j.rules[0]).toEqual({ ...RULES[0] });
    const one = JSON.parse(cli(["rules", "AG001", "--json"]).out);
    expect(one.rules).toEqual([{ ...RULES[0] }]);
  });

  it("an unknown rule is a usage error", () => {
    expect(cli(["rules", "AG999"]).code).toBe(EXIT.USAGE);
    expect(cli(["rules", "a", "b"]).code).toBe(EXIT.USAGE);
  });
});
