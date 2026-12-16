import { mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import type * as fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { MAX_FILE_BYTES, readAdvisoryFile } from "../src/core/load.js";

// Every stat in this file reports a size of 2 bytes, as if the file had been replaced, or had grown,
// after AdvisoryGuard checked it. The size limit must still hold for the bytes actually read.
vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof fs>();
  const small = (st: fs.Stats): fs.Stats =>
    Object.assign(Object.create(Object.getPrototypeOf(st) as object) as fs.Stats, st, { size: 2 });
  return {
    ...real,
    statSync: (p: fs.PathLike) => small(real.statSync(p)),
    fstatSync: (fd: number) => small(real.fstatSync(fd)),
  };
});

const tmp = mkdtempSync(join(tmpdir(), "advisoryguard-race-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

describe("readAdvisoryFile when the file changes after the check", () => {
  it("still refuses more than the size limit", () => {
    const big = join(tmp, "grown.json");
    writeFileSync(big, "");
    // Sparse on most file systems, so nothing large is written to disk.
    truncateSync(big, MAX_FILE_BYTES + 1);
    expect(() => readAdvisoryFile(big)).toThrow(/File too large/);
  });

  it("reads a small file normally", () => {
    const f = join(tmp, "small.json");
    writeFileSync(f, "{}");
    expect(readAdvisoryFile(f)).toBe("{}");
  });
});
