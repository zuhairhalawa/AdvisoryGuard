// Writes docs/rules/<id>.md and docs/rules/README.md from the rule registry in src/core/rules.ts.
// Run with `npm run docs:rules` (it builds first). test/rules.test.ts fails when the pages are out of date.
import { mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const { RULES, ruleMarkdown, rulesIndexMarkdown } = await import(new URL("../dist/core/rules.js", import.meta.url).href);

const dir = `${root}docs/rules`;
mkdirSync(dir, { recursive: true });
const keep = new Set(["README.md", ...RULES.map((r) => `${r.id}.md`)]);
for (const name of readdirSync(dir)) if (!keep.has(name)) rmSync(`${dir}/${name}`);
for (const r of RULES) writeFileSync(`${dir}/${r.id}.md`, ruleMarkdown(r));
writeFileSync(`${dir}/README.md`, rulesIndexMarkdown());
console.log(`Wrote ${RULES.length} rule pages and the index to docs/rules/.`);
