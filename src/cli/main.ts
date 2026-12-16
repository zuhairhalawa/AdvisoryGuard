import { parseArgs } from "node:util";
import { diffFiles, validateFile } from "../core/analyze.js";
import { compareBatch } from "../core/batch.js";
import type { BatchResult } from "../core/batch.js";
import { GitError, gitBatchItems, parseRange } from "../core/git.js";
import { AdvisoryIoError, readAdvisoryFile } from "../core/load.js";
import { RULES, findRule } from "../core/rules.js";
import { directoryBatchItems, pairsBatchItems } from "../core/snapshot.js";
import { sanitizeForTerminal, stringifyForTerminal } from "../core/util.js";
import { batchToJson, rulesToJson, diffToJson, validateToJson } from "../report/json.js";
import type { BatchSource } from "../report/json.js";
import { createStyle } from "../report/style.js";
import { renderBatch, renderRules, renderDiff, renderValidate } from "../report/text.js";
import { VERSION } from "../version.js";

/** Process exit codes (stable, documented in the README). */
export const EXIT = {
  OK: 0,
  REVIEW: 1,
  INVALID: 2,
  USAGE: 3,
} as const;

export interface CliIo {
  stdout: { write(s: string): unknown; isTTY?: boolean };
  stderr: { write(s: string): unknown };
  env: Record<string, string | undefined>;
}

export const USAGE = `advisoryguard ${VERSION}
Detect accidental data loss and risky metadata changes in OSV / GitHub Security Advisory records
(JSON, or YAML for files ending in .yaml or .yml).

Usage:
  advisoryguard validate <advisory.json> [options]
  advisoryguard diff <before.json> <after.json> [options]
  advisoryguard git-diff <base>..<head> | <base>...<head> | <base> <head> [options] [-- <path>...]
  advisoryguard git-diff --staged [<base>] [options] [-- <path>...]
  advisoryguard batch <before-dir> <after-dir> [options]
  advisoryguard batch --pairs <list-file> [options]
  advisoryguard rules [<rule-id-or-code>] [--json]

Options:
  -f, --format <text|json>   Output format (default: text)
      --json                 Shortcut for --format json
      --allow <codes>        Comma-separated finding codes or rule ids (AG210) to acknowledge as intended
                             (e.g. package-renamed,severity-changed). Repeatable.
      --fail-on <review|invalid>
                             diff and git-diff. "review" (default) exits 1 when changes
                             need review; "invalid" only fails for invalid advisory data.
      --staged               git-diff: compare a revision (default HEAD) with the index.
      --yaml                 git-diff, batch: also compare *.yaml and *.yml files (only *.json by default).
      --pairs <file>         batch: compare the pairs listed in the file, one per line:
                             <before><TAB><after>; "-" for a side that does not exist.
  -C, --repo <dir>           git-diff: the repository to read (default: current directory).
      --no-color             Disable colored output (also honors NO_COLOR)
  -h, --help                 Show this help
  -v, --version              Show version

git-diff reads advisory files (*.json) from git objects; no checkout is needed. "A...B" compares B
with the merge base of A and B, as a pull request does. Paths after "--" limit the files.
batch compares two directory snapshots (files paired by relative path) or a list of pairs.

Exit codes:
  0  valid / no changes requiring review
  1  changes that require review (diff, git-diff, batch)
  2  invalid advisory data (malformed JSON or YAML, or OSV schema violations)
  3  usage error, unreadable input file, or a git problem (batch and git-diff
     still report every file they could read)

AdvisoryGuard is offline: it never makes network requests and never modifies input files.
`;

function usageError(io: CliIo, message: string, json: boolean): number {
  if (json) {
    io.stdout.write(
      stringifyForTerminal({ tool: "advisoryguard", toolVersion: VERSION, error: { kind: "usage", message }, exitCode: EXIT.USAGE }) + "\n",
    );
  } else {
    io.stderr.write(`advisoryguard: ${sanitizeForTerminal(message)}\nRun "advisoryguard --help" for usage.\n`);
  }
  return EXIT.USAGE;
}

function useColor(io: CliIo, noColorFlag: boolean, json: boolean): boolean {
  if (json || noColorFlag) return false;
  if (io.env["NO_COLOR"] !== undefined && io.env["NO_COLOR"] !== "") return false;
  const force = io.env["FORCE_COLOR"];
  if (force !== undefined && force !== "" && force !== "0") return true;
  return io.stdout.isTTY === true;
}

function batchExit(result: BatchResult, failOn: string): number {
  if (result.status === "error") return EXIT.USAGE;
  if (result.status === "invalid") return EXIT.INVALID;
  return result.status === "review" && failOn === "review" ? EXIT.REVIEW : EXIT.OK;
}

export function run(argv: readonly string[], io: CliIo): number {
  let parsed;
  try {
    parsed = parseArgs({
      args: [...argv],
      allowPositionals: true,
      strict: true,
      tokens: true,
      options: {
        format: { type: "string", short: "f" },
        json: { type: "boolean" },
        allow: { type: "string", multiple: true },
        "fail-on": { type: "string" },
        "no-color": { type: "boolean" },
        staged: { type: "boolean" },
        yaml: { type: "boolean" },
        repo: { type: "string", short: "C" },
        pairs: { type: "string" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    });
  } catch (e) {
    const wantsJson = argv.includes("--json") || argv.some((a, i) => (a === "--format" || a === "-f") && argv[i + 1] === "json");
    return usageError(io, (e as Error).message, wantsJson);
  }

  const { values, tokens } = parsed;
  // Arguments after "--" are paths for git-diff; for the other commands they are ordinary file arguments.
  const terminator = tokens.find((t) => t.kind === "option-terminator")?.index ?? Infinity;
  const positionals: string[] = [];
  const afterTerminator: string[] = [];
  for (const t of tokens) {
    if (t.kind === "positional") (t.index < terminator ? positionals : afterTerminator).push(t.value);
  }
  if (values.help) {
    io.stdout.write(USAGE);
    return EXIT.OK;
  }
  if (values.version) {
    io.stdout.write(`${VERSION}\n`);
    return EXIT.OK;
  }

  const format = values.json ? "json" : (values.format ?? "text");
  if (format !== "text" && format !== "json") {
    return usageError(io, `Unknown --format "${format}" (expected "text" or "json").`, false);
  }
  const json = format === "json";

  const failOn = values["fail-on"] ?? "review";
  if (failOn !== "review" && failOn !== "invalid") {
    return usageError(io, `Unknown --fail-on "${failOn}" (expected "review" or "invalid").`, json);
  }

  const allow = (values.allow ?? [])
    .flatMap((s) => s.split(","))
    .map((s) => s.trim())
    .filter((s) => s !== "");

  // 0.4.1 read every argument after "--" as a positional one, so "advisoryguard -- validate f.json" ran
  // validate. When nothing comes before "--", the command and its arguments still come after it, and
  // git-diff then has no path list.
  const commandAfterTerminator = positionals.length === 0;
  const [command, ...rest] = commandAfterTerminator ? afterTerminator : positionals;
  const pathspecs = commandAfterTerminator ? [] : afterTerminator;
  const files = command === "git-diff" ? rest : [...rest, ...pathspecs];
  if (command === undefined) {
    io.stderr.write(USAGE);
    return EXIT.USAGE;
  }
  const style = createStyle(useColor(io, values["no-color"] === true, json));

  try {
    if (command === "rules") {
      if (files.length > 1) return usageError(io, "rules takes at most one rule id or code: advisoryguard rules [AG210]", json);
      const wanted = files[0];
      const rule = wanted === undefined ? undefined : findRule(wanted);
      if (wanted !== undefined && rule === undefined) return usageError(io, `Unknown rule "${wanted}". Run "advisoryguard rules" for the list.`, json);
      const list = rule === undefined ? RULES : [rule];
      io.stdout.write((json ? rulesToJson(list) : renderRules(list, rule !== undefined)) + "\n");
      return EXIT.OK;
    }

    if (command === "validate") {
      if (files.length !== 1 || files[0] === undefined) {
        return usageError(io, "validate expects exactly one file: advisoryguard validate <advisory.json>", json);
      }
      const file = files[0];
      const result = validateFile(file);
      const code = result.valid ? EXIT.OK : EXIT.INVALID;
      io.stdout.write((json ? validateToJson(file, result, code) : renderValidate(file, result, style)) + "\n");
      return code;
    }

    if (command === "diff") {
      if (files.length !== 2 || files[0] === undefined || files[1] === undefined) {
        return usageError(io, "diff expects exactly two files: advisoryguard diff <before.json> <after.json>", json);
      }
      const [beforeFile, afterFile] = [files[0], files[1]];
      const result = diffFiles(beforeFile, afterFile, { allow });
      const code =
        result.status === "invalid" ? EXIT.INVALID : result.status === "review" && failOn === "review" ? EXIT.REVIEW : EXIT.OK;
      io.stdout.write(
        (json ? diffToJson(beforeFile, afterFile, result, code) : renderDiff(beforeFile, afterFile, result, style)) + "\n",
      );
      return code;
    }

    if (command === "git-diff") {
      const options = { yaml: values.yaml === true, ...(values.repo === undefined ? {} : { repo: values.repo }) };
      const range = parseRange(files, values.staged === true, options);
      const result = compareBatch(gitBatchItems(range, pathspecs, options), { allow });
      const source: BatchSource = { kind: "git", spec: range.spec, base: range.base, head: range.head, mergeBase: range.mergeBase };
      const code = batchExit(result, failOn);
      io.stdout.write((json ? batchToJson(command, source, result, code) : renderBatch(command, source, result, style)) + "\n");
      return code;
    }

    if (command === "batch") {
      let source: BatchSource;
      let items;
      if (values.pairs !== undefined) {
        if (files.length !== 0) return usageError(io, "batch --pairs takes no other file arguments: advisoryguard batch --pairs <list-file>", json);
        source = { kind: "pairs", list: values.pairs };
        items = pairsBatchItems(values.pairs, readAdvisoryFile(values.pairs));
      } else {
        if (files.length !== 2 || files[0] === undefined || files[1] === undefined) {
          return usageError(io, "batch expects two directories (advisoryguard batch <before-dir> <after-dir>) or --pairs <list-file>", json);
        }
        const listed = directoryBatchItems(files[0], files[1], values.yaml === true);
        source = { kind: "directories", before: files[0], after: files[1], unchanged: listed.unchanged };
        items = listed.items;
      }
      const result = compareBatch(items, { allow });
      const code = batchExit(result, failOn);
      io.stdout.write((json ? batchToJson(command, source, result, code) : renderBatch(command, source, result, style)) + "\n");
      return code;
    }
  } catch (e) {
    if (e instanceof AdvisoryIoError || e instanceof GitError) return usageError(io, e.message, json);
    throw e;
  }

  return usageError(io, `Unknown command "${command}" (expected "validate", "diff", "git-diff", "batch" or "rules").`, json);
}
