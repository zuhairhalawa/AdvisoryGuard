#!/usr/bin/env bash
# Runs AdvisoryGuard for the composite action in ../action.yml. Inputs arrive as AG_* environment
# variables, never as text pasted into this script, so that no input can change what is executed.
set -euo pipefail

fail() {
  echo "::error title=AdvisoryGuard::$1"
  exit 3
}

: "${GITHUB_ACTION_PATH:?This script is meant to run inside the AdvisoryGuard GitHub Action.}"
: "${RUNNER_TEMP:?RUNNER_TEMP is not set.}"
: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set.}"

command="${AG_COMMAND:-}"
fail_on="${AG_FAIL_ON:-review}"
allow="${AG_ALLOW:-}"
version="${AG_VERSION:-}"
tarball="${AG_CLI_TARBALL:-}"

# --- Check the inputs ------------------------------------------------------------------------------
# Paths for git-diff go last, after "--", so that no option can be read as a path or a path as an option.
pathspecs=()
case "$command" in
  validate)
    [ -n "${AG_FILE:-}" ] || fail "The validate command needs the 'file' input."
    files=("$AG_FILE")
    ;;
  diff)
    [ -n "${AG_BEFORE:-}" ] && [ -n "${AG_AFTER:-}" ] || fail "The diff command needs the 'before' and 'after' inputs."
    files=("$AG_BEFORE" "$AG_AFTER")
    ;;
  git-diff)
    base="${AG_BASE:-}"
    head="${AG_HEAD:-HEAD}"
    [ -n "$base" ] || fail "The git-diff command needs the 'base' input."
    # Revisions are passed as one argument each; the CLI refuses any that starts with "-".
    [[ "$base$head" != *$'\n'* ]] || fail "The 'base' and 'head' inputs must be single revisions."
    files=("$base...$head")
    case "${AG_YAML:-false}" in
      true) files+=(--yaml) ;;
      false) ;;
      *) fail "The 'yaml' input must be true or false." ;;
    esac
    while IFS= read -r line; do
      if [ -n "$line" ]; then pathspecs+=("$line"); fi
    done <<< "${AG_PATHS:-}"
    ;;
  *) fail "The 'command' input must be validate, diff or git-diff." ;;
esac
case "$fail_on" in
  review | invalid) ;;
  *) fail "The 'fail-on' input must be review or invalid." ;;
esac
if [ -n "$allow" ] && ! [[ "$allow" =~ ^[A-Za-z0-9-]+(,[A-Za-z0-9-]+)*$ ]]; then
  fail "The 'allow' input must be a comma-separated list of finding codes or rule ids, such as package-renamed,AG211."
fi

node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 20 ? 0 : 1)' 2> /dev/null ||
  fail "AdvisoryGuard needs Node.js 20 or later on the runner. Add actions/setup-node before this step."

# --- Install the CLI -------------------------------------------------------------------------------
work="$RUNNER_TEMP/advisoryguard-action"
rm -rf "$work"
mkdir -p "$work"

if [ -n "$tarball" ]; then
  # For testing unreleased code, such as this repository's own CI. Nothing is downloaded for the
  # tarball itself, so there is no registry signature to check for it.
  [ -f "$tarball" ] || fail "The 'cli-tarball' input does not name an existing file."
  # Node resolves the path the way npm will read it, including on Windows runners.
  tarball="$(node -p 'require("node:path").resolve(process.argv[1])' "$tarball")"
  spec="$tarball"
  echo "Installing AdvisoryGuard from $tarball"
else
  if [ -z "$version" ]; then
    # The version of this action's own release, so that @v0.4.0 runs advisoryguard@0.4.0.
    version="$(node -p 'require(process.argv[1]).version' "$GITHUB_ACTION_PATH/package.json")"
  fi
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] ||
    fail "The 'version' input must be an exact version such as 0.4.0."
  spec="advisoryguard@$version"
  echo "Installing $spec from the npm registry"
fi

(
  cd "$work"
  npm install --ignore-scripts --no-audit --no-fund --loglevel=error "$spec" > install.log 2>&1 || {
    cat install.log
    exit 1
  }
  if [ -z "$tarball" ]; then
    # Checks the registry signatures of every installed package, and the provenance attestations of
    # those that have one.
    npm audit signatures
  fi
) || fail "Installing AdvisoryGuard failed. See the log above."

cli="$work/node_modules/advisoryguard/dist/cli/bin.js"
echo "advisoryguard $(node "$cli" --version)"

args=("$command" "${files[@]}")
[ -n "$allow" ] && args+=(--allow "$allow")
[ "$command" != validate ] && args+=(--fail-on "$fail_on")

# --- Run -------------------------------------------------------------------------------------------
# Each run writes into a new folder of its own, so that a later AdvisoryGuard step in the same job
# cannot replace the report that an earlier step's `report` output points to.
out="$(node -p 'require("node:fs").mkdtempSync(require("node:path").join(process.argv[1], "advisoryguard-report-"))' "$RUNNER_TEMP")"
report="$out/advisoryguard-report.json"
text="$out/advisoryguard-report.txt"

set +e
tail=()
if [ "${#pathspecs[@]}" -gt 0 ]; then tail=(-- "${pathspecs[@]}"); fi
node "$cli" "${args[@]}" --json ${tail[@]+"${tail[@]}"} > "$report"
code=$?
node "$cli" "${args[@]}" --no-color ${tail[@]+"${tail[@]}"} > "$text" 2>&1
set -e

# Advisory text is untrusted. While it is printed, the runner must not read any line of it as a
# workflow command, so command processing is paused with a token nobody can guess.
token="advisoryguard-$(node -p 'require("node:crypto").randomBytes(16).toString("hex")')"
echo "::stop-commands::$token"
cat "$text"
echo "::$token::"

# diff reports carry a status; validate reports carry valid; usage and file errors carry error.
status="$(node -e '
  try {
    const r = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
    let s = "error";
    if (r.error === undefined && typeof r.status === "string") s = r.status;
    else if (r.error === undefined && typeof r.valid === "boolean") s = r.valid ? "clean" : "invalid";
    process.stdout.write(["clean", "review", "invalid"].includes(s) ? s : "error");
  } catch {
    process.stdout.write("error");
  }
' "$report")"

{
  echo "exit-code=$code"
  echo "status=$status"
  echo "report=$report"
} >> "$GITHUB_OUTPUT"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  # The ${...} below are JavaScript template literals, not shell expansions.
  # shellcheck disable=SC2016
  node -e '
    const fs = require("node:fs");
    const [textPath, cmd, status, code] = process.argv.slice(1);
    const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    const out = [
      `### AdvisoryGuard ${cmd}: ${status} (exit code ${code})`,
      "",
      "<pre>",
      esc(fs.readFileSync(textPath, "utf8")).trimEnd(),
      "</pre>",
      "",
    ];
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, out.join("\n"));
  ' "$text" "$command" "$status" "$code"
fi

exit "$code"
