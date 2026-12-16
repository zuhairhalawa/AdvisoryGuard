// The GitHub workflow, action and hook files are YAML that only GitHub or pre-commit reads. A syntax error in
// one shows up only after a push, as a run with no jobs, so every such file is parsed here.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseDocument } from "yaml";

const root = join(import.meta.dirname, "..");
const workflows = readdirSync(join(root, ".github", "workflows"))
  .filter((f) => /\.ya?ml$/.test(f))
  .map((f) => join(".github", "workflows", f));
const files = [...workflows, "action.yml", ".pre-commit-hooks.yaml", join(".github", "dependabot.yml")];

describe("repository YAML files", () => {
  it("finds the workflows", () => {
    expect(workflows.length).toBeGreaterThanOrEqual(4);
  });

  it.each(files)("%s parses without errors or warnings", (file) => {
    const doc = parseDocument(readFileSync(join(root, file), "utf8"), { prettyErrors: false });
    expect(doc.errors.map((e) => e.message)).toEqual([]);
    expect(doc.warnings.map((e) => e.message)).toEqual([]);
    expect(typeof doc.toJS()).toBe("object");
  });
});
