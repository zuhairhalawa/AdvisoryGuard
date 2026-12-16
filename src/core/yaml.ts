import { LineCounter, isAlias, isMap, isScalar, isSeq, parseDocument } from "yaml";
import type { Node as YamlNode } from "yaml";
import type { DuplicateKey } from "./load.js";
import type { Finding, JsonObject, JsonValue } from "./types.js";

/**
 * YAML input. OSV records are JSON, but some databases keep them as YAML (the PyPA advisory database stores
 * every record as `vulns/<package>/PYSEC-*.yaml`). The text is read as YAML 1.2 with the core schema, so
 * `yes`/`no` stay strings and timestamps are not turned into dates, and every value must have a JSON
 * equivalent. A plain scalar that YAML reads as a number, boolean or null although its text is spelled
 * differently from that JSON value (`2.10` read as 2.1, `~` read as null) is reported, because that is how an
 * unquoted version string silently changes.
 */

const MAX_DEPTH = 256;
const MAX_ALIASES = 100;
/**
 * The YAML parser builds an object for every node before anything is checked, which needs hundreds of
 * bytes of memory per byte of input in the worst case (an 8 MB flow sequence of zeros took 3.8 GB). Real
 * YAML advisories are small (the largest of the 7,952 PyPA records on 2026-12-16 was 36 kB), so YAML input
 * has its own limit, well below the 25 MB that JSON may have.
 */
export const MAX_YAML_BYTES = 1024 * 1024;
/** Every alias copies the whole node it names, so aliases are also limited by how many values they repeat. */
const MAX_ALIAS_VALUES = 10000;
const CORE_TAGS = new Set(["str", "int", "float", "bool", "null", "map", "seq"].map((t) => `tag:yaml.org,2002:${t}`));

export type YamlParse =
  | { ok: true; data: JsonObject; duplicateKeys: DuplicateKey[]; warnings: Finding[] }
  | { ok: false; finding: Finding };

class YamlProblem extends Error {
  constructor(
    readonly code: "invalid-yaml" | "too-deep",
    message: string,
  ) {
    super(message);
  }
}

function invalid(message: string): Finding {
  return { code: "invalid-yaml", level: "error", path: "$", message: `Invalid YAML: ${message}` };
}

export function parseYamlAdvisory(text: string): YamlParse {
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > MAX_YAML_BYTES) {
    return {
      ok: false,
      finding: {
        code: "invalid-yaml",
        level: "error",
        path: "$",
        message: `YAML input is limited to 1 MiB (${MAX_YAML_BYTES} bytes); this file has ${bytes} bytes. The same record as JSON may be up to 25 MB.`,
      },
    };
  }
  const lines = new LineCounter();
  const at = (offset: number | undefined): string => {
    if (offset === undefined) return "";
    const p = lines.linePos(offset);
    return ` (line ${p.line}, column ${p.col})`;
  };

  let doc;
  try {
    doc = parseDocument(text, {
      version: "1.2",
      schema: "core",
      merge: false,
      uniqueKeys: false,
      prettyErrors: false,
      lineCounter: lines,
      strict: true,
    });
  } catch (e) {
    if (e instanceof RangeError) return { ok: false, finding: tooDeep() };
    throw e;
  }
  const problem = doc.errors[0] ?? doc.warnings[0];
  if (problem !== undefined) {
    // The parser reports its own stack overflow on absurdly deep flow collections.
    if (problem.code === "RESOURCE_EXHAUSTION" && /call stack/i.test(problem.message)) return { ok: false, finding: tooDeep() };
    return { ok: false, finding: invalid(`${problem.message}${at(problem.pos[0])}`) };
  }

  const duplicateKeys: DuplicateKey[] = [];
  const warnings: Finding[] = [];
  let aliases = 0;
  /** How many aliases the node being converted is inside of, and how many values aliases have repeated. */
  let inAlias = 0;
  let repeated = 0;

  const convert = (node: YamlNode | null, path: string, depth: number): JsonValue => {
    if (depth > MAX_DEPTH) throw new YamlProblem("too-deep", "");
    if (node === null) return null;
    const where = at(node.range?.[0]);
    if (isAlias(node)) {
      if (++aliases > MAX_ALIASES) throw new YamlProblem("invalid-yaml", `more than ${MAX_ALIASES} aliases${where}`);
      inAlias++;
      try {
        return convert(node.resolve(doc) ?? null, path, depth + 1);
      } finally {
        inAlias--;
      }
    }
    if (inAlias > 0 && ++repeated > MAX_ALIAS_VALUES) {
      throw new YamlProblem("invalid-yaml", `aliases repeat more than ${MAX_ALIAS_VALUES} values${where}`);
    }
    if (node.tag !== undefined && !CORE_TAGS.has(node.tag)) {
      throw new YamlProblem("invalid-yaml", `the tag ${node.tag} has no JSON equivalent${where}`);
    }
    if (isMap(node)) {
      const out: JsonObject = {};
      const seen = new Set<string>();
      for (const pair of node.items) {
        const keyNode = pair.key as YamlNode | null;
        if (!isScalar(keyNode)) throw new YamlProblem("invalid-yaml", `a mapping key is not a plain value${at(keyNode?.range?.[0] ?? node.range?.[0])}`);
        const keyWhere = at(keyNode.range?.[0]);
        if (keyNode.tag !== undefined && !CORE_TAGS.has(keyNode.tag)) {
          throw new YamlProblem("invalid-yaml", `the tag ${keyNode.tag} has no JSON equivalent${keyWhere}`);
        }
        // JSON keys are text. A key YAML reads as a number, boolean or null (2.10, ~, 0x10) is kept as it is
        // written, not respelled (2.1, null, 16); if YAML would spell it differently, other readers may, so
        // that is reported as for a value.
        const keyValue = keyNode.value;
        const key = typeof keyValue === "string" ? keyValue : String(keyNode.source);
        if (typeof keyValue !== "string" && keyNode.type === "PLAIN" && key !== String(keyValue)) {
          const kind = keyValue === null ? "null" : `the ${typeof keyValue} ${String(keyValue)}`;
          warnings.push({
            code: "yaml-implicit-type",
            level: "warning",
            path: `${path}.${key}`.slice(2),
            message: `Unquoted key ${key} is read by YAML as ${kind}${keyWhere}. It was kept as written; quote it ('${key}') so that every YAML reader sees the same key.`,
          });
        }
        if (seen.has(key)) duplicateKeys.push({ path, key });
        seen.add(key);
        // Later values win, as with JSON.parse; the duplicate is reported.
        Object.defineProperty(out, key, {
          value: convert(pair.value as YamlNode | null, `${path}.${key}`, depth + 1),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return out;
    }
    if (isSeq(node)) return node.items.map((item, i) => convert(item as YamlNode | null, `${path}[${i}]`, depth + 1));
    if (!isScalar(node)) throw new YamlProblem("invalid-yaml", `unsupported node${where}`);
    const value = node.value;
    if (typeof value === "string") return value;
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new YamlProblem("invalid-yaml", `${String(node.source)} is not a finite number and has no JSON equivalent${where}`);
    }
    if (typeof value !== "number" && typeof value !== "boolean" && value !== null) {
      throw new YamlProblem("invalid-yaml", `a value has no JSON equivalent${where}`);
    }
    const json = JSON.stringify(value);
    if (node.type === "PLAIN" && node.source !== json) {
      const kind = value === null ? "null" : typeof value === "number" ? `the number ${json}` : `the boolean ${json}`;
      warnings.push({
        code: "yaml-implicit-type",
        level: "warning",
        path: path === "$" ? "$" : path.slice(2),
        message: `Unquoted value ${String(node.source)} was read as ${kind}${where}. Quote it ('${String(node.source)}') if it is meant as text.`,
      });
    }
    return value;
  };

  let data: JsonValue;
  try {
    data = convert(doc.contents as YamlNode | null, "$", 0);
  } catch (e) {
    if (e instanceof YamlProblem) return { ok: false, finding: e.code === "too-deep" ? tooDeep() : invalid(e.message) };
    if (e instanceof RangeError) return { ok: false, finding: tooDeep() };
    throw e;
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    const kind = Array.isArray(data) ? "a sequence" : data === null ? "empty (null)" : `a ${typeof data}`;
    return {
      ok: false,
      finding: { code: "not-an-object", level: "error", path: "$", message: `Top-level YAML value is ${kind}; an OSV advisory must be a mapping.` },
    };
  }
  return { ok: true, data, duplicateKeys, warnings };
}

function tooDeep(): Finding {
  return { code: "too-deep", level: "error", path: "$", message: `YAML is nested deeper than ${MAX_DEPTH} levels, which is not plausible for an advisory.` };
}
