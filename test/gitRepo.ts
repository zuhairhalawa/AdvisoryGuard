// Throwaway git repositories for the git-mode tests. Every commit uses fixed names and dates, and the
// user's and the system's git configuration are ignored, so commit ids are the same on every machine.
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export interface TestRepo {
  dir: string;
  env: Record<string, string | undefined>;
  git(...args: string[]): string;
  write(path: string, content: unknown): void;
  remove(path: string): void;
  commit(message: string, date?: number): string;
  cleanup(): void;
}

let clock = 0;

export function createRepo(objectFormat: "sha1" | "sha256" = "sha1"): TestRepo {
  const dir = mkdtempSync(join(tmpdir(), "advisoryguard-git-"));
  const emptyConfig = join(dir, "..", `${dir.split(/[\\/]/).pop() ?? "x"}.gitconfig`);
  writeFileSync(emptyConfig, "");
  const env: Record<string, string | undefined> = {
    ...process.env,
    GIT_CONFIG_GLOBAL: emptyConfig,
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "Test",
    GIT_AUTHOR_EMAIL: "test@example.test",
    GIT_COMMITTER_NAME: "Test",
    GIT_COMMITTER_EMAIL: "test@example.test",
  };
  const git = (...args: string[]): string =>
    execFileSync("git", args, { cwd: dir, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  git("init", "-q", "-b", "main", ...(objectFormat === "sha1" ? [] : [`--object-format=${objectFormat}`]));
  git("config", "commit.gpgsign", "false");
  git("config", "core.autocrlf", "false");
  return {
    dir,
    env,
    git,
    write(path, content) {
      const full = join(dir, path);
      mkdirSync(dirname(full), { recursive: true });
      writeFileSync(full, typeof content === "string" ? content : JSON.stringify(content, null, 2) + "\n");
    },
    remove(path) {
      rmSync(join(dir, path));
    },
    commit(message, date) {
      const when = `${1767225600 + (date ?? ++clock) * 60} +0000`;
      git("add", "-A");
      execFileSync("git", ["commit", "-q", "--allow-empty", "-m", message], {
        cwd: dir,
        env: { ...env, GIT_AUTHOR_DATE: when, GIT_COMMITTER_DATE: when },
        stdio: ["ignore", "pipe", "pipe"],
      });
      return git("rev-parse", "HEAD");
    },
    cleanup() {
      rmSync(dir, { recursive: true, force: true });
      rmSync(emptyConfig, { force: true });
    },
  };
}
