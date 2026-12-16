import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { stringify } from "yaml";
import { EXIT, run } from "../src/cli/main.js";
import type { CliIo } from "../src/cli/main.js";
import { diffTexts, validateText } from "../src/core/analyze.js";
import { formatOf, parseAdvisoryText } from "../src/core/load.js";
import { base, edit } from "./helpers.js";

const tmp = mkdtempSync(join(tmpdir(), "advisoryguard-yaml-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

function cli(args: string[]): { code: number; out: string; err: string } {
  let out = "";
  let err = "";
  const io: CliIo = { stdout: { write: (s: string) => ((out += s), true) }, stderr: { write: (s: string) => ((err += s), true) }, env: {} };
  return { code: run(args, io), out, err };
}

const parse = (text: string) => parseAdvisoryText(text, "yaml");
const codes = (text: string): string[] => validateText(text, "yaml").findings.map((f) => f.code);

/** A record in the layout the PyPA advisory database uses (versions quoted only where YAML would change them). */
const PYSEC = `id: PYSEC-2019-217
details: In Pallets Jinja before 2.10.1, str.format_map allows a sandbox escape.
affected:
- package:
    name: jinja2
    ecosystem: PyPI
    purl: pkg:pypi/jinja2
  ranges:
  - type: ECOSYSTEM
    events:
    - introduced: '0'
    - fixed: 2.10.1
  versions:
  - '2.0'
  - 2.0rc1
  - '2.10'
references:
- type: ADVISORY
  url: https://example.org/advisory
aliases:
- CVE-2019-10906
modified: '2021-07-01T00:00:00Z'
published: '2019-04-07T00:00:00Z'
`;

describe("reading YAML", () => {
  it("a PyPA-style record is valid and reads as the same data as its JSON form", () => {
    const r = validateText(PYSEC, "yaml");
    expect(r.valid).toBe(true);
    const asJson = JSON.stringify(parse(PYSEC).ok && (parse(PYSEC) as { data: unknown }).data);
    expect(diffTexts(asJson, PYSEC, { formats: { after: "yaml" } }).identical).toBe(true);
  });

  it("YAML 1.2 core schema: yes/no and timestamps stay strings", () => {
    const p = parse("id: x\nflag: yes\nwhen: 2021-01-01T00:00:00Z\nn: no\n");
    expect(p.ok && p.data).toEqual({ id: "x", flag: "yes", when: "2021-01-01T00:00:00Z", n: "no" });
  });

  it("an unquoted version that YAML reads as a number is reported, and invalid where OSV needs a string", () => {
    const text = PYSEC.replace("  - '2.10'", "  - 2.10");
    const r = validateText(text, "yaml");
    const implicit = r.findings.find((f) => f.code === "yaml-implicit-type");
    expect(implicit).toMatchObject({ rule: "AG008", level: "warning", path: "affected[0].versions[2]" });
    expect(implicit?.message).toContain("Unquoted value 2.10 was read as the number 2.1 (line 16, column 5)");
    expect(r.valid).toBe(false);
  });

  it("numbers, booleans and null spelled as JSON spells them are not reported", () => {
    expect(codes("id: x\nmodified: '2021-01-01T00:00:00Z'\ndatabase_specific:\n  a: 1\n  b: true\n  c: null\n  d: 2.5\n")).not.toContain("yaml-implicit-type");
    for (const v of ["~", "Null", "TRUE", "1.0", "0x10", "1e3", "007"]) {
      expect(codes(`id: x\ndatabase_specific:\n  v: ${v}\n`), v).toContain("yaml-implicit-type");
    }
    expect(codes("id: x\ndatabase_specific:\n  v: '2.10'\n  w: \"1.0\"\n")).not.toContain("yaml-implicit-type");
  });

  it("duplicate keys are reported as for JSON, and the later value wins", () => {
    const p = parse("id: a\nid: b\naffected:\n- package: {name: x, name: y}\n");
    expect(p.ok && p.data.id).toBe("b");
    expect(p.ok && p.duplicateKeys).toEqual([
      { path: "$", key: "id" },
      { path: "$.affected[0].package", key: "name" },
    ]);
    expect(codes("id: a\nid: b\n")).toContain("duplicate-key");
  });

  it("a __proto__ key is an ordinary key", () => {
    const p = parse("id: x\n__proto__: {polluted: true}\n");
    expect(p.ok && Object.keys(p.data)).toEqual(["id", "__proto__"]);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("aliases expand, up to a limit", () => {
    const p = parse("id: x\nbase: &b {name: n}\ncopy: *b\n");
    expect(p.ok && p.data.copy).toEqual({ name: "n" });
    const many = `id: x\na: &a [1]\nb: [${Array.from({ length: 101 }, () => "*a").join(", ")}]\n`;
    const r = parse(many);
    expect(!r.ok && r.finding.message).toContain("more than 100 aliases");
  });

  it("aliases cannot repeat a large node many times", () => {
    // Each alias copies the whole node it names: 100 aliases of 2,000 values would be 200,000 values from 10 kB.
    const node = `[${Array.from({ length: 2000 }, () => "0").join(",")}]`;
    const text = `id: x\na: &a ${node}\nb: [${Array.from({ length: 100 }, () => "*a").join(", ")}]\n`;
    const r = parse(text);
    expect(r.ok).toBe(false);
    expect(!r.ok && r.finding.code).toBe("invalid-yaml");
    expect(!r.ok && r.finding.message).toContain("aliases repeat more than 10000 values");
    // Exactly at the limit: 5 aliases of a node with 1,999 values (plus the node itself) is 10,000.
    const small = `[${Array.from({ length: 1999 }, () => "0").join(",")}]`;
    const ok = parse(`id: x\na: &a ${small}\nb: [${Array.from({ length: 5 }, () => "*a").join(", ")}]\n`);
    expect(ok.ok).toBe(true);
    const over = parse(`id: x\na: &a ${small}\nb: [${Array.from({ length: 5 }, () => "*a").join(", ")}, *a]\n`);
    expect(!over.ok && over.finding.message).toContain("aliases repeat more than 10000 values");
  });

  it("YAML input is limited to 1 MiB, counted in UTF-8 bytes", () => {
    const record = (details: string): string => `id: PYSEC-2026-1\nmodified: '2026-01-01T00:00:00Z'\ndetails: ${details}\n`;
    const room = 1024 * 1024 - Buffer.byteLength(record(""), "utf8");
    expect(parse(record("x".repeat(room))).ok).toBe(true);
    const over = parse(record("x".repeat(room + 1)));
    expect(over.ok).toBe(false);
    expect(!over.ok && over.finding.code).toBe("invalid-yaml");
    expect(!over.ok && over.finding.message).toContain("YAML input is limited to 1 MiB (1048576 bytes); this file has 1048577 bytes");
    // Fewer characters than the limit, but more bytes.
    const wide = parse(record("é".repeat(Math.ceil(room / 2) + 1)));
    expect(!wide.ok && wide.finding.code).toBe("invalid-yaml");
    // The same record as JSON is not limited this way.
    const json = JSON.stringify({ id: "PYSEC-2026-1", modified: "2026-01-01T00:00:00Z", details: "x".repeat(room + 1) });
    expect(parseAdvisoryText(json).ok).toBe(true);
    // From the command line: invalid data, exit 2.
    const file = join(tmp, "too-big.yaml");
    writeFileSync(file, record("x".repeat(room + 1)));
    const cliRun = cli(["validate", file]);
    expect(cliRun.code).toBe(EXIT.INVALID);
    expect(cliRun.out).toContain("AG007 invalid-yaml");
  });

  it("a .yaml or .yml file over 1 MiB whose text is JSON is read as JSON, as 0.4.1 read it", () => {
    // 0.4.1 read every file as JSON, whatever its name. JSON is also YAML, so below 1 MiB the YAML parser reads
    // it; above, JSON.parse does, with the JSON limit, because the YAML limit is there for the YAML parser.
    const record = edit((d) => (d.details = "x".repeat(1024 * 1024)));
    const text = JSON.stringify(record);
    const p = parse(text);
    expect(p.ok && p.data).toEqual(record);
    expect(validateText(text, "yaml").valid).toBe(true);
    const dup = parse(text.replace('"id":', '"id":"GHSA-0000-0000-0000","id":'));
    expect(dup.ok && dup.duplicateKeys).toEqual([{ path: "$", key: "id" }]);
    // Over the limit and not JSON: still refused.
    const yaml = parse(`id: x\ndetails: ${"x".repeat(1024 * 1024)}\n`);
    expect(!yaml.ok && yaml.finding.message).toContain("YAML input is limited to 1 MiB");
    const broken = parse(text.slice(0, -1));
    expect(!broken.ok && broken.finding.message).toContain("YAML input is limited to 1 MiB");
    // From the command line, as in 0.4.1: valid, exit 0.
    const file = join(tmp, "big-json.yml");
    writeFileSync(file, text);
    expect(cli(["validate", file]).code).toBe(EXIT.OK);
  });

  it("rejects YAML without a JSON equivalent", () => {
    const bad: [string, string][] = [
      ["id: x\nb: !!binary aGk=\n", "has no JSON equivalent"],
      ["id: x\nf: !custom z\n", "Unresolved tag"],
      ["id: x\nn: .inf\n", "not a finite number"],
      ["id: x\n? [a, b]\n: c\n", "mapping key is not a plain value"],
      ["id: x\n---\nid: y\n", "multiple documents"],
      ["id: [x\n", "Invalid YAML"],
      ["id: x\nd: !!timestamp 2001-12-14\n", "Invalid YAML"],
    ];
    for (const [text, needle] of bad) {
      const r = parse(text);
      expect(r.ok, text).toBe(false);
      expect(!r.ok && r.finding.code, text).toBe("invalid-yaml");
      expect(!r.ok && r.finding.message, text).toContain(needle);
    }
  });

  it("mapping keys follow the same tag rules as values", () => {
    for (const text of ["id: x\n? !!binary aGk=\n: 1\n", "id: x\ndatabase_specific:\n  !!binary aGk=: 1\n"]) {
      const r = parse(text);
      expect(r.ok, text).toBe(false);
      expect(!r.ok && r.finding.code, text).toBe("invalid-yaml");
      expect(!r.ok && r.finding.message, text).toMatch(/the tag tag:yaml.org,2002:binary has no JSON equivalent \(line [0-9]+, column [0-9]+\)/);
    }
    // Tags the core schema does not know at all are refused by the parser itself.
    const set = parse("id: x\n!!set k: 1\n");
    expect(!set.ok && set.finding.message).toContain("Unresolved tag");
    const tagged = parse("id: x\n!!str k: 1\n!!int 7: 2\n");
    expect(tagged.ok && tagged.data).toEqual({ id: "x", k: 1, "7": 2 });
  });

  it("a key YAML reads as a number, boolean or null is kept as written, and reported when spelled differently", () => {
    const p = parse("id: x\ndatabase_specific:\n  2.10: a\n  0x10: b\n  ~: c\n  1e3: d\n  .inf: e\n  7: f\n  true: g\n  null: h\n  '2.1': i\n");
    expect(p.ok && p.data.database_specific).toEqual({ "2.10": "a", "0x10": "b", "~": "c", "1e3": "d", ".inf": "e", "7": "f", true: "g", null: "h", "2.1": "i" });
    const r = validateText("id: x\ndatabase_specific:\n  2.10: a\n  0x10: b\n  ~: c\n  7: d\n  true: e\n  '2.1': f\n", "yaml");
    const implicit = r.findings.filter((f) => f.code === "yaml-implicit-type");
    expect(implicit.map((f) => f.path)).toEqual(["database_specific.2.10", "database_specific.0x10", "database_specific.~"]);
    const first = implicit.find((f) => f.path === "database_specific.2.10");
    expect(first).toMatchObject({ rule: "AG008", level: "warning" });
    expect(first?.message).toContain("Unquoted key 2.10 is read by YAML as the number 2.1 (line 3, column 3)");
    expect(first?.message).toContain("kept as written");
  });

  it("explicit core tags are accepted", () => {
    const p = parse("id: !!str x\nn: !!int 3\nm: !!map {a: 1}\n");
    expect(p.ok && p.data).toEqual({ id: "x", n: 3, m: { a: 1 } });
  });

  it("empty, scalar and sequence documents", () => {
    expect(codes("")).toEqual(["empty-file"]);
    expect(validateText("", "yaml").findings[0]?.message).toContain("a YAML mapping");
    expect(codes("# only a comment\n")).toEqual(["not-an-object"]);
    expect(codes("- a\n- b\n")).toEqual(["not-an-object"]);
    expect(codes("just text\n")).toEqual(["not-an-object"]);
    expect(validateText("- a\n", "yaml").findings[0]?.message).toContain("a sequence");
  });

  it("deep nesting is refused, not a crash", () => {
    const deep = `id: x\nv: ${"[".repeat(300)}${"]".repeat(300)}\n`;
    expect(codes(deep)).toEqual(["too-deep"]);
    const veryDeep = `id: x\nv: ${"[".repeat(20000)}${"]".repeat(20000)}\n`;
    expect(codes(veryDeep)).toEqual(["too-deep"]);
  });

  it("the format follows the file name", () => {
    expect(formatOf("a/PYSEC-1.yaml")).toBe("yaml");
    expect(formatOf("a/b.YML")).toBe("yaml");
    expect(formatOf("a/b.json")).toBe("json");
    expect(formatOf(null)).toBe("json");
  });
});

describe("YAML on the command line", () => {
  const dir = join(tmp, "cli");
  mkdirSync(dir, { recursive: true });
  const before = join(dir, "before.yaml");
  const after = join(dir, "after.yml");
  const asJson = join(dir, "after.json");
  writeFileSync(before, stringify(base()));
  writeFileSync(after, stringify(edit((d) => delete d.severity)));
  writeFileSync(asJson, JSON.stringify(edit((d) => delete d.severity)));

  it("validate and diff read .yaml and .yml files as YAML", () => {
    expect(cli(["validate", before]).code).toBe(EXIT.OK);
    const r = cli(["diff", before, after, "--json"]);
    expect(r.code).toBe(EXIT.REVIEW);
    expect(JSON.parse(r.out).findings.map((f: { code: string }) => f.code)).toContain("severity-removed");
  });

  it("a YAML record and its JSON form compare as identical", () => {
    const r = cli(["diff", after, asJson]);
    expect(r.code).toBe(EXIT.OK);
    expect(r.out).toContain("identical");
  });

  it("invalid YAML exits 2", () => {
    const broken = join(dir, "broken.yaml");
    writeFileSync(broken, "id: [x\n");
    const r = cli(["validate", broken]);
    expect(r.code).toBe(EXIT.INVALID);
    expect(r.out).toContain("AG007 invalid-yaml");
  });

  it("batch and git-diff include YAML files only with --yaml", () => {
    const b = join(tmp, "snap", "before");
    const a = join(tmp, "snap", "after");
    mkdirSync(join(b, "vulns", "jinja2"), { recursive: true });
    mkdirSync(join(a, "vulns", "jinja2"), { recursive: true });
    writeFileSync(join(b, "vulns", "jinja2", "PYSEC-2019-217.yaml"), PYSEC);
    writeFileSync(join(a, "vulns", "jinja2", "PYSEC-2019-217.yaml"), PYSEC.replace("    - fixed: 2.10.1\n", ""));
    expect(cli(["batch", b, a]).out).toContain("No advisory files differ.");
    const r = cli(["batch", b, a, "--yaml", "--json"]);
    expect(r.code).toBe(EXIT.REVIEW);
    const j = JSON.parse(r.out);
    expect(j.files[0]).toMatchObject({ path: "vulns/jinja2/PYSEC-2019-217.yaml", advisoryId: "PYSEC-2019-217" });
    expect(j.files[0].findings.map((f: { code: string }) => f.code)).toContain("range-event-removed");
  });

  it("the documented example file is valid", () => {
    const example = readFileSync(new URL("../docs/examples/PYSEC-example.yaml", import.meta.url), "utf8");
    expect(validateText(example, "yaml").valid).toBe(true);
  });
});
