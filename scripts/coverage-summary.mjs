import { readFileSync } from "node:fs";

// Prints the totals of the last `npm run coverage` as a Markdown table (used for the CI run summary).
const file = new URL("../coverage/coverage-summary.json", import.meta.url);
const total = JSON.parse(readFileSync(file, "utf8")).total;
const row = (key) => `| ${key} | ${total[key].pct}% | ${total[key].covered}/${total[key].total} |`;

console.log(
  [
    "### Coverage of src/",
    "",
    "| Metric | Covered | Count |",
    "| --- | --- | --- |",
    row("statements"),
    row("branches"),
    row("functions"),
    row("lines"),
  ].join("\n"),
);
