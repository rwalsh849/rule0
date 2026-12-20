#!/usr/bin/env sh
# Configure the current Git repository to use rule0's portable pre-commit / pre-push hooks.
# Refuses to clobber an existing core.hooksPath unless --force is supplied.
set -eu

FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force)
      FORCE=1
      ;;
    -h|--help)
      echo "Usage: sh install_hooks.sh [--force]"
      echo "  Sets local core.hooksPath (repo-relative when inside the repo) to rule0's portable Git hooks."
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $arg (expected --force or --help)" >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
REPO_ROOT="$(CDPATH= cd -- "$(git rev-parse --show-toplevel)" && pwd -P)"

case "$SCRIPT_DIR" in
  "$REPO_ROOT"/*)
    HOOKS_PATH="${SCRIPT_DIR#"$REPO_ROOT"/}"
    ;;
  *)
    HOOKS_PATH="$SCRIPT_DIR"
    ;;
esac

EXISTING="$(git -C "$REPO_ROOT" config --local --get core.hooksPath || true)"
if [ -n "$EXISTING" ] && [ "$EXISTING" != "$HOOKS_PATH" ] && [ "$FORCE" -ne 1 ]; then
  echo "ERROR: core.hooksPath is already set to '$EXISTING' (refusing to overwrite)." >&2
  echo "  - If you use pre-commit, husky, or lefthook, invoke 'python3 .rule0/rule0/guard.py --repo-root . --check --check-diff' from that manager instead." >&2
  echo "  - To replace core.hooksPath with '$HOOKS_PATH', re-run with --force." >&2
  exit 1
fi

if [ -z "$EXISTING" ] && [ "$FORCE" -ne 1 ]; then
  GIT_COMMON_DIR="$(git -C "$REPO_ROOT" rev-parse --git-common-dir)"
  case "$GIT_COMMON_DIR" in
    /*) HOOKS_DIR="$GIT_COMMON_DIR/hooks" ;;
    *) HOOKS_DIR="$REPO_ROOT/$GIT_COMMON_DIR/hooks" ;;
  esac
  if [ -d "$HOOKS_DIR" ]; then
    EXISTING_HOOKS=""
    for hook in "$HOOKS_DIR"/*; do
      [ -e "$hook" ] || [ -L "$hook" ] || continue
      base="$(basename -- "$hook")"
      case "$base" in
        *.sample) continue ;;
      esac
      if [ -f "$hook" ] || [ -L "$hook" ]; then
        if [ -n "$EXISTING_HOOKS" ]; then
          EXISTING_HOOKS="$EXISTING_HOOKS, $base"
        else
          EXISTING_HOOKS="$base"
        fi
      fi
    done
    if [ -n "$EXISTING_HOOKS" ]; then
      echo "ERROR: Existing hook(s) found in '$HOOKS_DIR': $EXISTING_HOOKS (setting core.hooksPath would disable them)." >&2
      echo "  - If you use Python pre-commit or custom .git/hooks scripts, invoke 'python3 .rule0/rule0/guard.py --repo-root . --check --check-diff' from that manager instead." >&2
      echo "  - To override with '$HOOKS_PATH', re-run with --force." >&2
      exit 1
    fi
  fi
fi

chmod +x "$SCRIPT_DIR/pre-commit" "$SCRIPT_DIR/pre-push"
git -C "$REPO_ROOT" config --local core.hooksPath "$HOOKS_PATH"
echo "Configured core.hooksPath -> $HOOKS_PATH for $REPO_ROOT"
