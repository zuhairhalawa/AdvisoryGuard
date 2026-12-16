import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 60000,
    coverage: {
      // Used by `npm run coverage` only; `npm test` does not measure coverage.
      provider: "v8",
      include: ["src/**/*.ts"],
      reporter: ["text", "json-summary"],
      reportsDirectory: "coverage",
      // A floor just below the values measured for 0.4.0 (statements 95.30, branches 87.62,
      // functions 100, lines 97.13), so that a change which lowers coverage fails. These are
      // not targets: raise them when coverage rises, and never lower them to make a change pass.
      thresholds: {
        statements: 95,
        branches: 87,
        functions: 100,
        lines: 96,
      },
    },
  },
});
