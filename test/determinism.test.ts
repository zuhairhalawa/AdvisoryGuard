import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { run } from "../src/cli/main.js";
import type { CliIo } from "../src/cli/main.js";
import { VERSION } from "../src/version.js";

// Output is a pure function of the input bytes and the AdvisoryGuard version: no clock, no locale, no time
// zone, no randomness, no directory-listing order. The golden files pin the exact bytes; regenerate them
// after an intended output change with `UPDATE_GOLDEN=1 npx vitest run test/determinism.test.ts` and review the
// diff. The tool version is replaced by <VERSION> so that a release does not change them.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const GOLDEN = `${ROOT}test/golden/`;

function cli(args: string[], env: Record<string, string | undefined> = {}): { code: number; out: string } {
  let out = "";
  const io: CliIo = { stdout: { write: (s: string) => ((out += s), true) }, stderr: { write: (s: string) => ((out += s), true) }, env };
  return { code: run(args, io), out };
}

const FX = "test/fixtures";
const CASES: { name: string; args: string[]; code: number }[] = [
  { name: "validate-real.json", args: ["validate", `${FX}/real/GHSA-6hwc-9h8r-3vmf.json`, "--json"], code: 0 },
  { name: "validate-after-bug.txt", args: ["validate", `${FX}/regression-after-bug.json`, "--no-color"], code: 0 },
  { name: "diff-bug.json", args: ["diff", `${FX}/regression-before.json`, `${FX}/regression-after-bug.json`, "--json"], code: 1 },
  { name: "diff-bug.txt", args: ["diff", `${FX}/regression-before.json`, `${FX}/regression-after-bug.json`, "--no-color"], code: 1 },
  {
    name: "diff-correct-allowed.json",
    args: ["diff", `${FX}/regression-before.json`, `${FX}/regression-after-correct.json`, "--json", "--allow", "AG222"],
    code: 0,
  },
  { name: "batch-snapshots.json", args: ["batch", `${FX}/batch/before`, `${FX}/batch/after`, "--json"], code: 1 },
  { name: "batch-snapshots.txt", args: ["batch", `${FX}/batch/before`, `${FX}/batch/after`, "--no-color"], code: 1 },
];

const normalise = (s: string): string => s.split(`"toolVersion": "${VERSION}"`).join('"toolVersion": "<VERSION>"');

describe("golden output", () => {
  for (const c of CASES) {
    it(`${c.name} matches byte for byte`, () => {
      const r = cli(c.args);
      expect(r.code).toBe(c.code);
      const got = normalise(r.out);
      if (process.env.UPDATE_GOLDEN === "1") {
        mkdirSync(GOLDEN, { recursive: true });
        writeFileSync(GOLDEN + c.name, got);
      }
      expect(got).toBe(readFileSync(GOLDEN + c.name, "utf8"));
    });
  }

  it("every golden file belongs to a case", () => {
    expect(readdirSync(GOLDEN).sort()).toEqual(CASES.map((c) => c.name).sort());
  });
});

describe("output does not depend on the environment", () => {
  const zones = ["UTC", "Pacific/Kiritimati", "America/St_Johns", "Asia/Kathmandu"];

  it("the same bytes in every time zone and on every run", () => {
    const saved = process.env.TZ;
    try {
      for (const c of CASES) {
        const outputs = new Set<string>();
        for (const tz of zones) {
          process.env.TZ = tz;
          outputs.add(cli(c.args).out);
          outputs.add(cli(c.args).out);
        }
        expect(outputs.size, c.name).toBe(1);
      }
    } finally {
      if (saved === undefined) delete process.env.TZ;
      else process.env.TZ = saved;
    }
  });

  it("JSON ignores colour and locale settings", () => {
    const c = CASES.find((x) => x.name === "diff-bug.json") as (typeof CASES)[number];
    const plain = cli(c.args).out;
    for (const env of [{ FORCE_COLOR: "3" }, { NO_COLOR: "1" }, { LANG: "tr_TR.UTF-8", LC_ALL: "tr_TR.UTF-8" }, { TERM: "xterm-256color" }]) {
      expect(cli(c.args, env).out).toBe(plain);
    }
  });

  it("the source uses no clock, locale, randomness or environment-dependent API", () => {
    // Time zones and locales change Date and Intl output; randomness and the clock change from run to run.
    const banned = [/localeCompare/, /toLocale\w*String/, /\bIntl\./, /Math\.random/, /Date\.now/, /new Date\(\)/, /performance\.now/, /\bos\.EOL\b/];
    const files = (dir: string): string[] =>
      readdirSync(ROOT + dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(`${dir}/${e.name}`) : e.name.endsWith(".ts") ? [`${dir}/${e.name}`] : []));
    const hits: string[] = [];
    for (const f of files("src")) {
      const text = readFileSync(ROOT + f, "utf8");
      for (const b of banned) if (b.test(text)) hits.push(`${f}: ${b.source}`);
    }
    expect(hits).toEqual([]);
  });
});
