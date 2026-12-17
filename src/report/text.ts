import { ruleMarkdown } from "../core/rules.js";
import type { Rule } from "../core/rules.js";
import type { BatchFileResult, BatchResult, FileStatus } from "../core/batch.js";
import type { DiffResult, Finding, Level, ValidationResult } from "../core/types.js";
import type { BatchSource } from "./json.js";
import { plural, sanitizeForTerminal } from "../core/util.js";
import type { Style } from "./style.js";

const LABEL: Record<Level, string> = {
  error: "ERROR  ",
  review: "REVIEW ",
  warning: "WARNING",
  info: "INFO   ",
};

function paint(style: Style, level: Level, s: string): string {
  switch (level) {
    case "error":
      return style.red(style.bold(s));
    case "review":
      return style.yellow(style.bold(s));
    case "warning":
      return style.yellow(s);
    default:
      return style.cyan(s);
  }
}

function indent(text: string, pad: string): string {
  return text
    .split("\n")
    .map((l) => pad + l)
    .join("\n");
}

function renderFinding(f: Finding, style: Style): string {
  const tag = f.acknowledged ? "ALLOWED" : LABEL[f.level];
  const id = f.rule === undefined ? "" : `${f.rule} `;
  const head = `${paint(style, f.acknowledged ? "info" : f.level, tag)} ${id}${style.bold(f.code)}  ${style.dim(sanitizeForTerminal(f.path))}`;
  const lines = [head, indent(sanitizeForTerminal(f.message), "  ")];
  if (f.why && !f.acknowledged) lines.push(indent(`${style.dim("Why:")} ${sanitizeForTerminal(f.why)}`, "  "));
  return lines.join("\n");
}

export function renderValidate(file: string, result: ValidationResult, style: Style): string {
  const out: string[] = [];
  out.push(style.bold(`AdvisoryGuard validate  ${sanitizeForTerminal(file)}`));
  if (result.schemaVersion) out.push(style.dim(`OSV schema_version: ${sanitizeForTerminal(result.schemaVersion)}`));
  out.push("");
  for (const f of result.findings) out.push(renderFinding(f, style), "");
  const errors = result.findings.filter((f) => f.level === "error").length;
  const warnings = result.findings.filter((f) => f.level === "warning").length;
  if (result.valid) {
    out.push(
      style.green(style.bold("VALID")) +
        (warnings > 0 ? ` with ${plural(warnings, "warning")}.` : ": no problems found."),
    );
  } else {
    out.push(
      style.red(style.bold("INVALID")) +
        `: ${plural(errors, "error")}${warnings > 0 ? `, ${plural(warnings, "warning")}` : ""}.`,
    );
  }
  return out.join("\n");
}

export function renderDiff(beforeFile: string, afterFile: string, result: DiffResult, style: Style): string {
  const out: string[] = [];
  out.push(style.bold("AdvisoryGuard diff"));
  out.push(`  before: ${sanitizeForTerminal(beforeFile)}`);
  out.push(`  after:  ${sanitizeForTerminal(afterFile)}`);
  if (result.advisoryId) out.push(`  id:     ${sanitizeForTerminal(result.advisoryId)}`);
  out.push("");

  const afterIssues = result.after.findings.filter((f) => f.level === "error" || f.level === "warning");
  if (afterIssues.length > 0) {
    out.push(style.bold(`Validation of ${sanitizeForTerminal(afterFile)}`), "");
    for (const f of afterIssues) out.push(renderFinding(f, style), "");
  }
  const beforeErrors = result.before.findings.filter((f) => f.level === "error");
  if (beforeErrors.length > 0) {
    out.push(
      style.dim(
        `Note: ${sanitizeForTerminal(beforeFile)} itself has ${plural(beforeErrors.length, "validation error")} ` +
          `(run "advisoryguard validate" on it for details). Comparison was still performed where possible.`,
      ),
      "",
    );
  }

  if (result.findings.length === 0 && result.identical) {
    out.push("No differences: the advisories are semantically identical (formatting and ordering are ignored).", "");
  } else if (result.findings.length === 0 && result.before.valid && result.after.valid) {
    out.push("No meaningful differences.", "");
  } else {
    if (result.findings.length > 0) out.push(style.bold("Changes"), "");
    for (const f of result.findings) out.push(renderFinding(f, style), "");
  }

  const c = result.counts;
  const parts: string[] = [];
  if (c.review > 0) parts.push(`${plural(c.review, "change")} need${c.review === 1 ? "s" : ""} review`);
  if (c.info > 0) parts.push(`${c.info} informational`);
  if (result.acknowledged > 0) parts.push(`${result.acknowledged} acknowledged via --allow`);
  const detail = parts.length > 0 ? ` (${parts.join(", ")})` : "";
  if (result.status === "invalid") {
    out.push(style.red(style.bold("INVALID")) + `: the edited advisory is not valid OSV data${detail}.`);
  } else if (result.status === "review") {
    out.push(style.yellow(style.bold("REVIEW REQUIRED")) + detail);
  } else {
    out.push(style.green(style.bold("OK")) + `: no changes require review${detail}.`);
  }
  return out.join("\n");
}

const FILE_LABEL: Record<FileStatus, string> = {
  clean: "OK     ",
  review: "REVIEW ",
  invalid: "INVALID",
  error: "ERROR  ",
};

function paintStatus(style: Style, status: FileStatus, s: string): string {
  switch (status) {
    case "error":
    case "invalid":
      return style.red(style.bold(s));
    case "review":
      return style.yellow(style.bold(s));
    default:
      return style.green(s);
  }
}

function describeSource(source: BatchSource): string[] {
  switch (source.kind) {
    case "git":
      return [
        `  range:  ${sanitizeForTerminal(source.spec)}`,
        `  base:   ${source.base}${source.mergeBase ? " (merge base)" : ""}`,
        `  head:   ${source.head ?? "the index (staged changes)"}`,
      ];
    case "directories":
      return [
        `  before: ${sanitizeForTerminal(source.before)}`,
        `  after:  ${sanitizeForTerminal(source.after)}`,
        `  ${plural(source.unchanged, "advisory file")} with identical bytes on both sides ${source.unchanged === 1 ? "is" : "are"} not listed.`,
      ];
    default:
      return [`  pairs:  ${sanitizeForTerminal(source.list)}`];
  }
}

function renderBatchFile(f: BatchFileResult, style: Style): string {
  const what = f.change === "renamed" ? `moved from ${sanitizeForTerminal(f.beforePath ?? "")}` : f.change;
  const id = f.advisoryId ? `, ${sanitizeForTerminal(f.advisoryId)}` : "";
  const out = [`${paintStatus(style, f.status, FILE_LABEL[f.status])} ${style.bold(sanitizeForTerminal(f.path))}  ${style.dim(`(${what}${id})`)}`];
  if (f.error !== null) out.push(indent(sanitizeForTerminal(f.error), "  "));
  const afterIssues = (f.after?.findings ?? []).filter((x) => x.level === "error" || x.level === "warning");
  for (const x of afterIssues) out.push(indent(`${style.dim("Validation:")} ${renderFinding(x, style)}`, "  "));
  for (const x of f.findings) out.push(indent(renderFinding(x, style), "  "));
  return out.join("\n");
}

export function renderBatch(command: string, source: BatchSource, result: BatchResult, style: Style): string {
  const out: string[] = [style.bold(`AdvisoryGuard ${command}`), ...describeSource(source), ""];
  const s = result.summary;
  if (result.files.length === 0) {
    out.push("No advisory files differ.", "");
  } else {
    for (const f of result.files) out.push(renderBatchFile(f, style), "");
  }
  const changes = (["modified", "renamed", "added", "deleted"] as const)
    .filter((k) => s[k] > 0)
    .map((k) => `${s[k]} ${k === "renamed" ? "moved" : k}`);
  const statuses = (["review", "invalid", "error", "clean"] as const).filter((k) => s[k] > 0).map((k) => `${s[k]} ${k}`);
  if (s.files > 0) out.push(`${plural(s.files, "file")}: ${statuses.join(", ")} (${changes.join(", ")}).`);
  const parts: string[] = [];
  if (s.findings.review > 0) parts.push(`${plural(s.findings.review, "change")} need${s.findings.review === 1 ? "s" : ""} review`);
  if (s.findings.info > 0) parts.push(`${s.findings.info} informational`);
  if (s.acknowledged > 0) parts.push(`${s.acknowledged} acknowledged via --allow`);
  const detail = parts.length > 0 ? ` (${parts.join(", ")})` : "";
  if (result.status === "error") {
    out.push(style.red(style.bold("ERROR")) + `: ${plural(s.error, "file")} could not be read, so the check is incomplete${detail}.`);
  } else if (result.status === "invalid") {
    out.push(style.red(style.bold("INVALID")) + `: ${plural(s.invalid, "edited advisory", "edited advisories")} ${s.invalid === 1 ? "is" : "are"} not valid OSV data${detail}.`);
  } else if (result.status === "review") {
    out.push(style.yellow(style.bold("REVIEW REQUIRED")) + detail);
  } else {
    out.push(style.green(style.bold("OK")) + `: no changes require review${detail}.`);
  }
  return out.join("\n");
}

/** `advisoryguard rules`: one line per rule, or the full page for one rule. */
export function renderRules(rules: readonly Rule[], one: boolean): string {
  if (one && rules[0] !== undefined) return ruleMarkdown(rules[0]).trimEnd();
  const width = Math.max(...rules.map((r) => r.code.length));
  return rules.map((r) => `${r.id}  ${r.code.padEnd(width)}  ${r.levels.join("/").padEnd(14)}  ${r.summary}`).join("\n");
}
