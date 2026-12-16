import { diffAdvisories } from "./diff/index.js";
import { formatOf, parseAdvisoryText, readAdvisoryFile } from "./load.js";
import type { InputFormat, ParseResult } from "./load.js";
import type { DiffResult, DiffStatus, Finding, Level, ValidationResult } from "./types.js";
import { allowedCode, withRule } from "./rules.js";
import { canonical, getOwn, isString } from "./util.js";
import { validateAdvisory } from "./validate.js";

export interface AnalyzeOptions {
  /** Finding codes or rule ids to acknowledge (suppress from the exit status). */
  allow?: readonly string[];
  /** How to read each side; default JSON. diffFiles picks YAML for .yaml and .yml files. */
  formats?: { before?: InputFormat; after?: InputFormat };
}

/** The set of finding codes an allow list names; entries may be codes or rule ids such as AG210. */
export function allowSet(allow: readonly string[] | undefined): Set<string> {
  return new Set((allow ?? []).map(allowedCode));
}

const LEVEL_ORDER: Record<Level, number> = { error: 0, review: 1, warning: 2, info: 3 };

function validationFromParse(parsed: ParseResult): ValidationResult {
  if (!parsed.ok) return { valid: false, schemaVersion: null, findings: [withRule(parsed.finding)] };
  const r = validateAdvisory(parsed.data, parsed.duplicateKeys);
  const findings = parsed.warnings !== undefined && parsed.warnings.length > 0 ? [...parsed.warnings, ...r.findings] : r.findings;
  return { ...r, findings: findings.map(withRule) };
}

/** Validate advisory text: JSON, or YAML with format "yaml". */
export function validateText(text: string, format: InputFormat = "json"): ValidationResult {
  return validationFromParse(parseAdvisoryText(text, format));
}

/** Validate a file on disk (YAML for .yaml and .yml). Throws AdvisoryIoError when the file cannot be read. */
export function validateFile(path: string): ValidationResult {
  return validateText(readAdvisoryFile(path), formatOf(path));
}

function emptyCounts(): Record<Level, number> {
  return { error: 0, review: 0, warning: 0, info: 0 };
}

export function sortFindings(findings: Finding[]): Finding[] {
  // Stable sort: severity of finding first, then original (deterministic) order.
  return findings
    .map((f, i) => ({ f, i }))
    .sort((x, y) => LEVEL_ORDER[x.f.level] - LEVEL_ORDER[y.f.level] || x.i - y.i)
    .map((x) => x.f);
}

/** Compare two advisory texts. */
export function diffTexts(beforeText: string, afterText: string, options: AnalyzeOptions = {}): DiffResult {
  const pb = parseAdvisoryText(beforeText, options.formats?.before);
  const pa = parseAdvisoryText(afterText, options.formats?.after);
  const before = validationFromParse(pb);
  const after = validationFromParse(pa);

  let findings: Finding[] = [];
  let identical = false;
  if (pb.ok && pa.ok) {
    identical = canonical(pb.data) === canonical(pa.data);
    findings = diffAdvisories(pb.data, pa.data).map(withRule);
  }

  const allow = allowSet(options.allow);
  findings = findings.map((f) => (f.level === "review" && allow.has(f.code) ? { ...f, acknowledged: true } : f));

  const active = (f: Finding): boolean => f.acknowledged !== true;
  const counts = emptyCounts();
  for (const f of findings.filter(active)) counts[f.level]++;
  // Problems that make the edited ("after") advisory invalid are part of the verdict.
  const afterErrors = after.findings.filter((f) => f.level === "error");
  const status: DiffStatus = afterErrors.length > 0 ? "invalid" : counts.review > 0 ? "review" : "clean";

  const idValue = pa.ok ? getOwn(pa.data, "id") : pb.ok ? getOwn(pb.data, "id") : undefined;
  return {
    status,
    identical,
    advisoryId: isString(idValue) ? idValue : null,
    findings: sortFindings(findings),
    before,
    after,
    counts,
    acknowledged: findings.filter((f) => f.acknowledged === true).length,
  };
}

/** Compare two advisory files. Throws AdvisoryIoError when a file cannot be read. */
export function diffFiles(beforePath: string, afterPath: string, options: AnalyzeOptions = {}): DiffResult {
  const formats = { before: formatOf(beforePath), after: formatOf(afterPath), ...options.formats };
  return diffTexts(readAdvisoryFile(beforePath), readAdvisoryFile(afterPath), { ...options, formats });
}
