import type { Finding, Level } from "./types.js";

/**
 * The rule registry. Every finding AdvisoryGuard reports has a `code` (a readable name such as
 * `severity-removed`) and a permanent rule id (such as `AG210`). Ids are never renumbered, reused or
 * removed; see docs/COMPATIBILITY.md. A rule that is no longer reported stays here, marked `retired`.
 *
 * Numbering: AG0xx reading the input, AG1xx validating one record, AG2xx comparing two versions of a
 * record, AG3xx comparing sets of files (batch and git modes).
 */

export type RuleGroup = "input" | "validate" | "diff" | "batch";

export interface Rule {
  /** Permanent id: `AG` and three digits. */
  id: string;
  /** The finding code. Permanent as well. */
  code: string;
  group: RuleGroup;
  /** Every level this rule can be reported at; the first is the usual one. */
  levels: readonly Level[];
  /** One line saying what the rule reports. */
  summary: string;
  /** What it means and what to check. */
  detail: string;
  /** The version in which this rule got its id. */
  since: string;
  /** Set when the rule is no longer reported; its id is never reused. */
  retired?: string;
}

const E: Level[] = ["error"];
const W: Level[] = ["warning"];
const R: Level[] = ["review"];
const I: Level[] = ["info"];

function rule(id: string, code: string, group: RuleGroup, levels: Level[], summary: string, detail: string, since = "0.5.0"): Rule {
  return { id, code, group, levels, summary, detail, since };
}

export const RULES: readonly Rule[] = [
  // AG0xx: reading the input
  rule("AG001", "empty-file", "input", E, "The file is empty.", "An advisory must be a JSON object; an empty file usually means a failed download or an editor that did not save."),
  rule("AG002", "invalid-json", "input", E, "The file is not valid JSON.", "The message gives the line and column of the first syntax error. Nothing else is checked until the file parses."),
  rule("AG003", "not-an-object", "input", E, "The top-level JSON value is not an object.", "An OSV record is a single JSON object. Arrays, strings, numbers and null are rejected."),
  rule("AG004", "too-deep", "input", E, "The JSON is nested deeper than 256 levels.", "No real advisory is nested this deeply. The limit protects the tool from inputs built to exhaust the stack."),
  rule("AG005", "duplicate-key", "input", E, "A key appears twice in one JSON object.", "JSON parsers keep only the last value of a duplicated key, so the first value is silently lost. Remove one of the two."),
  rule("AG006", "not-osv-format", "input", E, "The file is a GitHub REST or GraphQL advisory object, not an OSV record.", "AdvisoryGuard reads OSV records: the files under advisories/ in github/advisory-database, or https://api.osv.dev/v1/vulns/<id>."),
  rule("AG007", "invalid-yaml", "input", E, "A .yaml or .yml file is not valid YAML, or uses YAML that has no JSON equivalent.", "YAML input is read as YAML 1.2 with the core schema. Tags other than the core ones (such as !!binary), on values or keys, non-finite numbers, complex mapping keys, more than one document and more than 100 aliases are rejected, because an OSV record must be representable as JSON. Aliases may repeat at most 10,000 values in total, and a YAML file may be at most 1 MiB (JSON may be 25 MB; a larger .yaml or .yml file whose text is JSON is read as JSON), because the YAML parser needs far more memory per byte than JSON.parse."),
  rule("AG008", "yaml-implicit-type", "input", W, "An unquoted YAML value or key was read as a number, boolean or null that is spelled differently.", "In YAML, 2.10 unquoted is the number 2.1 and ~ is null. Versions and other text must be quoted ('2.10'). Where the OSV schema requires a string, the record is also invalid; elsewhere the value is silently changed, which is why this is reported. A mapping key is kept as written, because JSON keys are text, but other YAML readers may respell it, so it is reported too."),

  // AG1xx: validating one record
  rule("AG101", "invalid-schema-version", "validate", E, "schema_version is not a semantic version.", 'schema_version must look like "1.6.0".'),
  rule("AG102", "unsupported-schema-version", "validate", E, "schema_version names an OSV major version other than 1.", "AdvisoryGuard validates OSV 1.x only."),
  rule("AG103", "newer-schema-version", "validate", W, "schema_version is newer than the bundled OSV schema.", "The record was validated against the bundled schema, which may reject things a newer schema allows."),
  rule("AG110", "missing-required-field", "validate", E, "A field the OSV schema requires is missing.", "For example id or modified at the top level, or events in a range."),
  rule("AG111", "invalid-type", "validate", E, "A field has the wrong JSON type.", "For example a number where the schema expects a string, or database_specific.cwe_ids that is not an array."),
  rule("AG112", "invalid-value", "validate", E, "A field has a value the OSV schema does not allow.", "For example a range type or reference type that is not in the schema's list, or a value that does not match its pattern."),
  rule("AG113", "empty-array", "validate", E, "An array that must have at least one item is empty.", "For example events in a range."),
  rule("AG114", "schema-violation", "validate", E, "The record breaks the OSV schema in a way no more specific rule describes.", "The message repeats the schema validator's own description."),
  rule("AG115", "unknown-top-level-field", "validate", E, "A top-level field is not part of the OSV schema.", "The schema sets additionalProperties to false at the top level. Custom data belongs under database_specific."),
  rule("AG116", "invalid-id-prefix", "validate", E, "The id does not start with a database prefix registered in the OSV schema.", "Registered prefixes include GHSA-, CVE-, PYSEC- and others; x_ marks a custom id."),
  rule("AG117", "invalid-identifier-characters", "validate", E, "An identifier contains characters the OSV schema does not permit.", "Since OSV schema 1.9.3, id, aliases, related and upstream may contain only letters, digits and :, _, . and -."),
  rule("AG118", "unknown-ecosystem", "validate", E, "The package ecosystem is not one the OSV schema lists.", "Ecosystem names are case-sensitive; the message suggests the right spelling when only the case differs."),
  rule("AG119", "invalid-event", "validate", E, "A range event is malformed.", "Each event must contain exactly one of introduced, fixed, last_affected or limit, with a string value."),
  rule("AG120", "range-missing-introduced", "validate", E, 'A range has no "introduced" event.', 'Use {"introduced": "0"} to mean "from the first version".'),
  rule("AG121", "range-fixed-and-last-affected", "validate", E, 'A range has both "fixed" and "last_affected" events.', "The OSV schema forbids combining the two in one range."),
  rule("AG122", "git-range-missing-repo", "validate", E, 'A GIT range has no "repo".', "GIT ranges are commit ranges in a repository, so the repository URL is required."),
  rule("AG123", "invalid-git-commit", "validate", E, "A GIT range event is not a full commit hash.", 'GIT range events must be full-length lower-case commit hashes, or "0".'),
  rule("AG124", "severity-at-both-levels", "validate", E, "affected[].severity is set although the record has a top-level severity.", "The OSV schema allows severity at only one of the two levels."),
  rule("AG125", "invalid-cvss-vector", "validate", E, "A CVSS vector is not valid for its type.", "Besides the schema's pattern, AdvisoryGuard checks that every mandatory base metric is present once with an allowed value."),
  rule("AG126", "invalid-timestamp", "validate", E, "A timestamp is not an RFC 3339 UTC time, or not a real date.", "2026-02-31T00:00:00Z matches the schema's pattern but is not a date."),
  rule("AG140", "invalid-ghsa-id", "validate", W, "A GHSA id does not have the GHSA-xxxx-xxxx-xxxx form.", "GHSA ids use three groups of four characters from a restricted alphabet."),
  rule("AG141", "withdrawn-before-published", "validate", W, "withdrawn is earlier than published.", "A record cannot be withdrawn before it was published; one of the two dates is probably wrong."),
  rule("AG142", "duplicate-entry", "validate", W, "A list repeats the same value.", "For example the same alias or CWE id twice."),
  rule("AG143", "alias-is-id", "validate", W, "aliases contains the record's own id.", "An alias names the same vulnerability in another database, so the record's own id does not belong there."),
  rule("AG144", "duplicate-severity-type", "validate", W, "A severity list has more than one entry of the same type.", "Consumers usually expect at most one CVSS_V3 and one CVSS_V4 entry."),
  rule("AG145", "affected-no-package", "validate", W, "An affected entry has no package.", "Without a package (or a GIT range) the entry does not say what is affected."),
  rule("AG146", "affected-no-versions", "validate", W, "An affected entry lists neither ranges nor versions.", "No version is then marked as affected."),
  rule("AG147", "empty-value", "validate", W, "A range event has an empty value.", "An empty version matches nothing, so the event has no effect."),
  rule("AG148", "non-semver-version", "validate", W, "A version in a SEMVER range is not a semantic version.", "SEMVER ranges are compared by semantic-version rules, which cannot order this value."),
  rule("AG149", "version-leading-zero", "validate", W, "A version in an npm package or SEMVER range has a leading zero.", "Semantic versions cannot have leading zeros, so the value may match no published release."),
  rule("AG150", "invalid-url", "validate", W, "A reference URL is not an absolute URL.", "Genuine records sometimes contain scheme-less URLs, so this is a warning, not an error."),
  rule("AG151", "unsafe-url-scheme", "validate", W, "A reference URL uses the javascript:, vbscript: or data: scheme.", "These schemes do not belong in advisory references."),
  rule("AG152", "duplicate-reference", "validate", W, "The same reference URL is listed more than once.", "Usually harmless, but often a sign of a copy-and-paste edit."),
  rule("AG153", "invalid-cwe-id", "validate", E, "A database_specific.cwe_ids entry is not a CWE id.", 'CWE ids have the form "CWE-79".'),
  rule("AG154", "invalid-github-severity", "validate", W, "database_specific.severity on a GHSA record is not one of GitHub's labels.", "GitHub uses LOW, MODERATE, HIGH and CRITICAL (or null). Checked only on records with a GHSA id: other databases, such as Bitnami's, use their own labels in this field."),
  rule("AG160", "no-severity", "validate", W, "The record has no CVSS severity.", "Many valid records have none, but if this one had a vector before an edit, make sure it was not dropped."),
  rule("AG161", "no-affected", "validate", W, "The record lists no affected packages.", "Only withdrawn records normally have none."),
  rule("AG162", "no-references", "validate", W, "The record lists no references.", "References document where the information comes from and where the fix is."),

  // AG2xx: comparing two versions of one record
  rule("AG201", "id-changed", "diff", R, "The advisory id changed.", "The id is the record's primary key; a new id makes it a different advisory for every consumer."),
  rule("AG202", "modified-removed", "diff", R, "The modified timestamp was removed.", "modified is required, and consumers use it to notice updates."),
  rule("AG203", "modified-regressed", "diff", R, "The modified timestamp moved backwards.", "Consumers that keep the newest version may ignore an update with an older timestamp."),
  rule("AG204", "modified-updated", "diff", I, "The modified timestamp moved forward.", "Expected for any edit."),
  rule("AG205", "published-added", "diff", I, "A missing published date was set.", "Setting a date that was absent loses nothing."),
  rule("AG206", "published-changed", "diff", R, "The published date changed or was removed.", "The publication date normally never changes; tools use it for reporting and de-duplication."),
  rule("AG207", "advisory-withdrawn", "diff", R, "The advisory is now marked as withdrawn.", "Withdrawing tells consumers the advisory was a mistake and stops alerts for it."),
  rule("AG208", "withdrawal-reverted", "diff", R, "The withdrawn marker was removed.", "The advisory is active again, so alerts for it start again."),
  rule("AG209", "withdrawn-changed", "diff", I, "The date of an existing withdrawal changed.", "The advisory stays withdrawn."),
  rule("AG210", "severity-removed", "diff", R, "A CVSS entry was removed.", "Scanners and Dependabot rate the advisory from its CVSS entries. Editing an unrelated field should never delete one."),
  rule("AG211", "severity-changed", "diff", R, "A CVSS vector changed.", "The message lists the metrics that changed and, for CVSS v3, the base scores before and after. Re-scoring can be right, but it changes how urgently consumers treat the advisory."),
  rule("AG212", "severity-added", "diff", I, "A CVSS entry was added.", "Adding a vector loses nothing."),
  rule("AG213", "github-severity-removed", "diff", R, "GitHub's severity label was removed.", "GitHub shows this label on the advisory page and in alerts."),
  rule("AG214", "github-severity-changed", "diff", R, "GitHub's severity label changed.", "The label drives how alerts are prioritised; check that it still agrees with the CVSS vectors."),
  rule("AG215", "github-severity-added", "diff", I, "GitHub's severity label was set.", "Setting a label that was absent loses nothing."),
  rule("AG220", "package-removed", "diff", R, "An affected package, or the package of an affected entry, was removed.", "Users of the package stop being warned."),
  rule("AG221", "package-added", "diff", R, "An affected package was added.", "The advisory now applies to more software; check that the package and ecosystem exist."),
  rule("AG222", "package-renamed", "diff", R, "A package name changed.", "Correcting a typo is normal. Check that the new name exists in the registry and that severity, ranges and references were not touched by the same edit."),
  rule("AG223", "package-ecosystem-changed", "diff", R, "A package's ecosystem changed.", "The advisory now targets a different package registry."),
  rule("AG224", "package-purl-changed", "diff", R, "A package's purl was added, removed or changed.", "The purl should stay consistent with the package name."),
  rule("AG225", "range-removed", "diff", R, "A whole version range was removed.", "Every version the range covered stops being flagged."),
  rule("AG226", "range-added", "diff", R, "A version range was added.", "More versions may be marked as vulnerable."),
  rule("AG227", "range-event-removed", "diff", R, "An event was removed from a range.", "Removing the only fixed or last_affected event makes the range open-ended; removing one of several changes which versions the range covers."),
  rule("AG228", "range-event-added", "diff", R, "An event was added to a range.", "A new introduced event starts an interval; a new end may mark later versions as unaffected."),
  rule("AG229", "range-event-changed", "diff", R, "A range event's value changed.", "Versions between the old and new value may change status."),
  rule("AG230", "range-bound-converted", "diff", R, "last_affected was replaced by fixed, or the reverse.", "last_affected is an inclusive end and fixed an exclusive one, so the affected versions may change, or may not, depending on what the package released."),
  rule("AG231", "known-range-converted", "diff", R, "database_specific.last_known_affected_version_range was replaced by a range end.", "Tools that read only range events now see an end they did not see before. The finding says whether the note and the new end name the same version, comparing strings only."),
  rule("AG232", "known-range-removed", "diff", R, "database_specific.last_known_affected_version_range was removed while the ranges still end.", "The finding says whether the range end also changed. Confirm that the note recorded nothing the end does not say."),
  rule("AG233", "version-spelling-changed", "diff", R, "A range event changed only in leading zeros.", "Tools may read the two spellings as different versions; confirm the spelling that was published."),
  rule("AG234", "versions-removed", "diff", R, "Explicitly listed affected versions were removed.", "Those versions stop being flagged unless a range covers them."),
  rule("AG235", "versions-added", "diff", R, "Explicitly listed affected versions were added.", "Those versions are now flagged as vulnerable."),
  rule("AG236", "sibling-package-unchanged", "diff", R, "A range end changed for one package but not for another that had the same version data.", "Packages in one advisory often share a fix and then need the same change. If they really differ, allow the rule."),
  rule("AG239", "reference-url-corrected", "diff", I, "A reference URL was corrected to another spelling of the same address.", "For example a scheme added, http changed to https, a misspelt scheme fixed, or surrounding punctuation, a leading www. or a trailing slash removed. The finding shows both spellings. A change that makes a URL worse (https to http, a scheme removed, punctuation added) or points somewhere else is still reference-removed and reference-added.", "0.5.0"),
  rule("AG240", "reference-removed", "diff", R, "A reference was removed.", "References document the advisory's sources and fixes; deleting one loses provenance."),
  rule("AG241", "reference-added", "diff", I, "A reference was added.", "Adding a reference loses nothing."),
  rule("AG242", "reference-type-changed", "diff", I, "A reference's type changed.", "The URL stays; only its label changed."),
  rule("AG243", "alias-removed", "diff", R, "An alias was removed.", "Aliases such as CVE ids link the record to other databases; removing one breaks cross-referencing."),
  rule("AG244", "alias-added", "diff", I, "An alias was added.", "Adding an alias loses nothing."),
  rule("AG245", "related-removed", "diff", R, "A related id was removed.", "The link to the related advisory is lost."),
  rule("AG246", "related-added", "diff", I, "A related id was added.", "Adding a related id loses nothing."),
  rule("AG247", "upstream-removed", "diff", R, "An upstream id was removed.", "The record of where the vulnerability originated is lost."),
  rule("AG248", "upstream-added", "diff", I, "An upstream id was added.", "Adding an upstream id loses nothing."),
  rule("AG249", "cwe-removed", "diff", R, "A CWE id was removed from database_specific.cwe_ids.", "Reclassifying can be right, but CWE ids are also easy to lose by accident."),
  rule("AG250", "cwe-added", "diff", I, "A CWE id was added.", "Adding a CWE id loses nothing."),
  rule("AG255", "summary-removed", "diff", R, "The summary was removed or emptied.", "Users read the summary to understand the vulnerability."),
  rule("AG256", "summary-added", "diff", I, "A summary was added.", "Adding text loses nothing."),
  rule("AG257", "summary-changed", "diff", I, "The summary wording changed.", "Wording edits are expected."),
  rule("AG258", "details-removed", "diff", R, "The details text was removed or emptied.", "Users read the details to understand the vulnerability and how to respond."),
  rule("AG259", "details-added", "diff", I, "Details text was added.", "Adding text loses nothing."),
  rule("AG260", "details-changed", "diff", I, "The details wording changed.", "Wording edits are expected."),
  rule("AG261", "details-shortened", "diff", R, "The details text lost more than half of its length.", "A large drop can mean content was truncated or pasted over by accident. Heuristic: only texts of at least 200 characters are checked."),
  rule("AG270", "field-removed", "diff", R, "A field with no dedicated rule was removed.", "The generic comparison makes sure no removed value goes unnoticed anywhere in the record."),
  rule("AG271", "field-added", "diff", I, "A field with no dedicated rule was added.", "Adding a value loses nothing."),
  rule("AG272", "field-changed", "diff", ["info", "review"], "A field with no dedicated rule changed value.", "Reported for review when the field name suggests it affects severity, affected versions or fixes (it contains severity, cwe, cve, fix, patch, affect, version, range, vulnerab, exploit, score or cvss); otherwise informational."),
  rule("AG273", "list-item-removed", "diff", R, "An item was removed from a list with no dedicated rule.", "Lists are compared as unordered collections; a missing item is reported."),
  rule("AG274", "list-item-added", "diff", I, "An item was added to a list with no dedicated rule.", "Adding an item loses nothing."),
  rule("AG275", "pairing-limit", "diff", R, "A list was too long to match its items within the work limit.", "Changed items may then be reported as removed and added. The comparison is incomplete, so this needs review of its own."),

  // AG3xx: comparing sets of files
  rule("AG301", "advisory-file-deleted", "batch", R, "An advisory file was deleted.", "Consumers that mirror the database stop seeing the record, and nothing tells them it was retracted. Marking a wrong advisory as withdrawn keeps that signal."),
  rule("AG302", "advisory-file-added", "batch", I, "A new advisory file was added.", "It is validated; there is no earlier version to compare."),
  rule("AG303", "advisory-file-moved", "batch", I, "An advisory file moved to another path.", "Files with the same name that were deleted on one side and added on the other are compared as one record, as when GitHub moves an advisory from unreviewed/ to github-reviewed/."),
];

const BY_CODE = new Map(RULES.map((r) => [r.code, r] as const));
const BY_ID = new Map(RULES.map((r) => [r.id, r] as const));

/** The rule for a finding code or a rule id (case-insensitive for ids). */
export function findRule(codeOrId: string): Rule | undefined {
  return BY_CODE.get(codeOrId) ?? BY_ID.get(codeOrId.toUpperCase());
}

/** The finding code an `--allow` entry names: entries may be codes or rule ids. */
export function allowedCode(entry: string): string {
  return BY_ID.get(entry.toUpperCase())?.code ?? entry;
}

/** The finding with its rule id, placed after the code so that reports read naturally. */
export function withRule(f: Finding): Finding {
  const { code, ...rest } = f;
  const id = BY_CODE.get(code)?.id;
  return id === undefined ? f : { code, rule: id, ...rest };
}

const LEVEL_WORD: Record<Level, string> = { error: "error", review: "review", warning: "warning", info: "info" };

/** The documentation page for a rule (docs/rules/<id>.md), generated so that it cannot drift from the registry. */
export function ruleMarkdown(r: Rule): string {
  const lines = [
    `# ${r.id} ${r.code}`,
    "",
    r.summary,
    "",
    "| | |",
    "| --- | --- |",
    `| Rule id | \`${r.id}\` |`,
    `| Finding code | \`${r.code}\` |`,
    `| Level | ${r.levels.map((l) => LEVEL_WORD[l]).join(" or ")} |`,
    `| Reported by | ${r.group === "input" ? "every command that reads a file" : r.group === "validate" ? "`validate`, and for both sides of every comparison" : r.group === "diff" ? "`diff`, `batch` and `git-diff`" : "`batch` and `git-diff`"} |`,
    `| Id assigned in | ${r.since} |`,
    ...(r.retired ? [`| Retired in | ${r.retired} (the id is never reused) |`] : []),
    "",
    "## What it means",
    "",
    r.detail,
    "",
  ];
  if (r.levels.includes("review")) {
    lines.push(
      "## When the change is intended",
      "",
      `Acknowledge it with \`--allow ${r.code}\` (or \`--allow ${r.id}\`). The finding is still listed, marked as allowed, but no longer makes the run exit 1.`,
      "",
    );
  } else if (r.levels.includes("error")) {
    lines.push("## Effect", "", "The record is invalid: `validate` exits 2, and a comparison whose edited side has this error exits 2. `--allow` never hides invalid data.", "");
  } else {
    lines.push("## Effect", "", "Informational or a warning only: it never changes the exit code.", "");
  }
  lines.push("See [all rules](README.md) and the [compatibility policy](../COMPATIBILITY.md).", "");
  return lines.join("\n");
}

/** The index page, docs/rules/README.md. */
export function rulesIndexMarkdown(): string {
  const groups: { group: RuleGroup; title: string }[] = [
    { group: "input", title: "Reading the input (AG0xx)" },
    { group: "validate", title: "Validating one record (AG1xx)" },
    { group: "diff", title: "Comparing two versions of a record (AG2xx)" },
    { group: "batch", title: "Comparing sets of files (AG3xx)" },
  ];
  const lines = [
    "# Rules",
    "",
    "Every finding has a permanent rule id and a finding code. Both appear in the text and JSON output, and",
    "`--allow` accepts either. Ids are never renumbered, reused or removed: see the",
    "[compatibility policy](../COMPATIBILITY.md). `advisoryguard rules` prints this list, and",
    "`advisoryguard rules <id or code>` prints one rule.",
    "",
    "This page and the rule pages are generated from `src/core/rules.ts` by `npm run docs:rules`; a test fails if",
    "they differ.",
    "",
  ];
  for (const g of groups) {
    const rs = RULES.filter((r) => r.group === g.group);
    if (rs.length === 0) continue;
    lines.push(`## ${g.title}`, "", "| Id | Code | Level | Summary |", "| --- | --- | --- | --- |");
    for (const r of rs) lines.push(`| [${r.id}](${r.id}.md) | \`${r.code}\` | ${r.levels.join(", ")} | ${r.summary.split("|").join("\\|")} |`);
    lines.push("");
  }
  return lines.join("\n");
}
