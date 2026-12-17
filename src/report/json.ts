import type { BatchResult } from "../core/batch.js";
import type { Rule } from "../core/rules.js";
import type { DiffResult, ValidationResult } from "../core/types.js";
import { stringifyForTerminal } from "../core/util.js";
import { VERSION } from "../version.js";

/** Version of the JSON output contract (independent of the package version). */
export const OUTPUT_SCHEMA_VERSION = 1;

function countLevels(result: ValidationResult): { errors: number; warnings: number } {
  return {
    errors: result.findings.filter((f) => f.level === "error").length,
    warnings: result.findings.filter((f) => f.level === "warning").length,
  };
}

export function validateToJson(file: string, result: ValidationResult, exitCode: number): string {
  const payload = {
    tool: "advisoryguard",
    toolVersion: VERSION,
    outputSchemaVersion: OUTPUT_SCHEMA_VERSION,
    command: "validate",
    file,
    valid: result.valid,
    schemaVersion: result.schemaVersion,
    summary: countLevels(result),
    findings: result.findings,
    exitCode,
  };
  return stringifyForTerminal(payload);
}

export function diffToJson(beforeFile: string, afterFile: string, result: DiffResult, exitCode: number): string {
  const payload = {
    tool: "advisoryguard",
    toolVersion: VERSION,
    outputSchemaVersion: OUTPUT_SCHEMA_VERSION,
    command: "diff",
    before: beforeFile,
    after: afterFile,
    advisoryId: result.advisoryId,
    status: result.status,
    identical: result.identical,
    summary: { ...result.counts, acknowledged: result.acknowledged },
    findings: result.findings,
    validation: {
      before: { valid: result.before.valid, schemaVersion: result.before.schemaVersion, findings: result.before.findings },
      after: { valid: result.after.valid, schemaVersion: result.after.schemaVersion, findings: result.after.findings },
    },
    exitCode,
  };
  return stringifyForTerminal(payload);
}

/** Where the two sides of a batch comparison came from. */
export type BatchSource =
  | { kind: "git"; spec: string; base: string; head: string | null; mergeBase: boolean }
  | { kind: "directories"; before: string; after: string; unchanged: number }
  | { kind: "pairs"; list: string };

export function batchToJson(command: string, source: BatchSource, result: BatchResult, exitCode: number): string {
  const payload = {
    tool: "advisoryguard",
    toolVersion: VERSION,
    outputSchemaVersion: OUTPUT_SCHEMA_VERSION,
    command,
    source,
    status: result.status,
    summary: result.summary,
    files: result.files.map((f) => ({
      path: f.path,
      beforePath: f.beforePath,
      afterPath: f.afterPath,
      change: f.change,
      status: f.status,
      advisoryId: f.advisoryId,
      identical: f.identical,
      summary: { ...f.counts, acknowledged: f.acknowledged },
      findings: f.findings,
      validation: {
        before: f.before === null ? null : { valid: f.before.valid, schemaVersion: f.before.schemaVersion, findings: f.before.findings },
        after: f.after === null ? null : { valid: f.after.valid, schemaVersion: f.after.schemaVersion, findings: f.after.findings },
      },
      error: f.error,
    })),
    exitCode,
  };
  return stringifyForTerminal(payload);
}

/** `advisoryguard rules --json`. */
export function rulesToJson(rules: readonly Rule[]): string {
  return stringifyForTerminal({ tool: "advisoryguard", toolVersion: VERSION, outputSchemaVersion: OUTPUT_SCHEMA_VERSION, command: "rules", rules });
}
