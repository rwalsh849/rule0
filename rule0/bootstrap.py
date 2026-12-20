"""Harness-agnostic `SessionStart` worktree bootstrap & status emitter (pure stdlib).

Runs once at the start of a session in a Git worktree:
  1. Safely aligns a clean, freshly created linked worktree (and optionally a clean primary `main`
     checkout with zero unique `+` commits) onto `origin/main` without losing local work.
  2. Reads optional `.env.local` keys declared in `.agents/rule0.json` (`worktree.env_summary_keys`).
  3. Emits a concise JSON payload containing `injectSteps` (compatible with Antigravity `SessionStart`)
     plus a plain `summary` string for other harnesses or CLI inspection.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Tuple

if __package__ in (None, ""):
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0.config import ProjectConfig, load_config
from rule0.worktree import resolve_primary_repo_root


def _run_git(cwd: Path, args: List[str], timeout: float = 10.0) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
        return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, "", str(exc)


def _resolve_workspace_dir(payload: Mapping[str, Any]) -> Path:
    ws_paths = payload.get("workspacePaths")
    if isinstance(ws_paths, list):
        for raw in ws_paths:
            if isinstance(raw, str) and raw.strip():
                cand = Path(raw.strip())
                if cand.exists():
                    return cand.resolve()
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip() and Path(cwd.strip()).exists():
        return Path(cwd.strip()).resolve()
    return Path.cwd().resolve()


def _has_dirty_tracked_changes(repo_dir: Path) -> bool:
    rc, out, _ = _run_git(repo_dir, ["status", "--porcelain", "--untracked-files=no"])
    return (rc != 0) or bool(out.strip())


def _has_unique_unmerged_commits(
    repo_dir: Path,
    upstream_ref: str = "origin/main",
    head_ref: str = "HEAD",
) -> Optional[bool]:
    rc, out, _ = _run_git(repo_dir, ["cherry", upstream_ref, head_ref])
    if rc != 0:
        return None
    if not out:
        return False
    return any(line.strip().startswith("+") for line in out.splitlines())


def sync_primary_main_checkout(main_repo: Path) -> str:
    """Fast-forward/align a clean primary checkout on `main` when it has zero unique `+` commits."""
    if not main_repo.is_dir() or not (main_repo / ".git").exists():
        return "absent"
    rc_br, branch, _ = _run_git(main_repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    if rc_br != 0 or branch != "main":
        return "skipped_non_main"
    if _has_dirty_tracked_changes(main_repo):
        return "skipped_dirty"
    if _has_unique_unmerged_commits(main_repo, "origin/main", "main") is not False:
        return "skipped_local_commits"
    rc_rst, _, _ = _run_git(main_repo, ["reset", "--hard", "origin/main"])
    return "synced" if rc_rst == 0 else "reset_failed"


def sync_fresh_worktree_to_origin_main(wt_dir: Path, *, main_repo: Optional[Path] = None, fetch: bool = True) -> str:
    """Sync a clean, freshly created linked worktree onto `origin/main`."""
    eff_main = main_repo if main_repo is not None else resolve_primary_repo_root(wt_dir)
    if fetch:
        _run_git(wt_dir, ["fetch", "origin", "--quiet"], timeout=12.0)
    sync_primary_main_checkout(eff_main)

    rc_om, om_sha, _ = _run_git(wt_dir, ["rev-parse", "--short", "origin/main"])
    if rc_om != 0 or not om_sha:
        return "offline_no_origin_main"
    if _has_dirty_tracked_changes(wt_dir):
        return "skipped_dirty"

    has_unique = _has_unique_unmerged_commits(wt_dir, "origin/main", "HEAD")
    if has_unique is False:
        rc_rst, _, _ = _run_git(wt_dir, ["reset", "--hard", "origin/main"])
        return f"synced_to_{om_sha}" if rc_rst == 0 else "reset_failed"
    if has_unique is True:
        rc_reb, _, _ = _run_git(wt_dir, ["rebase", "origin/main"], timeout=15.0)
        if rc_reb == 0:
            return f"rebased_onto_{om_sha}"
        _run_git(wt_dir, ["rebase", "--abort"])
        return "rebase_conflict_aborted"
    return "unchanged"


def _read_env_local(env_file: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not env_file.is_file():
        return out
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def bootstrap_worktree_session(
    payload: Mapping[str, Any],
    *,
    main_repo: Optional[Path] = None,
    config: Optional[ProjectConfig] = None,
    fetch: bool = True,
) -> Dict[str, Any]:
    """Run fail-safe session bootstrap and return `{injectSteps: [...], summary: ...}`."""
    wt_dir = _resolve_workspace_dir(payload)
    if not (wt_dir / ".git").exists():
        return {}
    cfg = config if config is not None else load_config(wt_dir)
    wcfg = cfg.worktree
    eff_main = main_repo if main_repo is not None else resolve_primary_repo_root(wt_dir)
    env_file = wt_dir / ".env.local"
    is_primary = eff_main.exists() and os.path.normcase(str(wt_dir.resolve())) == os.path.normcase(str(eff_main.resolve()))

    git_action = "existing"
    init_action = "existing_env" if env_file.is_file() else "not_initialized"
    if not env_file.is_file() and not is_primary:
        git_action = sync_fresh_worktree_to_origin_main(wt_dir, main_repo=eff_main, fetch=fetch)
        init_action = "deferred_on_demand"
    elif is_primary:
        if fetch:
            _run_git(wt_dir, ["fetch", "origin", "--quiet"], timeout=10.0)
        git_action = sync_primary_main_checkout(wt_dir)

    _, head_sha, _ = _run_git(wt_dir, ["rev-parse", "--short", "HEAD"])
    _, branch_name, _ = _run_git(wt_dir, ["rev-parse", "--abbrev-ref", "HEAD"])
    env_map = _read_env_local(env_file) if env_file.is_file() else {}
    env_parts = [f"{k}={env_map.get(k, '-')}" for k in wcfg.env_summary_keys]
    env_suffix = f" | {' '.join(env_parts)}" if env_parts else ""

    msg = (
        f"[Workspace Ready] repo={cfg.repo_name} | path={wt_dir.as_posix()} | "
        f"branch={branch_name or '-'}@{head_sha or '-'} (git={git_action}, sandbox={init_action}){env_suffix}"
    )
    if init_action == "deferred_on_demand":
        hint = wcfg.bootstrap_hint_windows if os.name == "nt" else wcfg.bootstrap_hint_posix
        if hint:
            msg += f" | [On-Demand Sandbox] {hint}"
    if wcfg.remote_sandbox_env_marker and wcfg.remote_sandbox_escalation_note:
        if os.environ.get(wcfg.remote_sandbox_env_marker, "").strip():
            msg += f"\n{wcfg.remote_sandbox_escalation_note}"

    return {"injectSteps": [{"systemMessage": {"systemMessage": msg}}], "summary": msg}


def main() -> int:
    if sys.version_info < (3, 12):
        hook_py = Path(__file__).resolve().with_name("hook_python.py")
        spec = importlib.util.spec_from_file_location("rule0_hook_python", hook_py)
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load {hook_py}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.ensure_hook_python_312(__file__)

    raw = sys.stdin.read() if not sys.stdin.isatty() else ""
    payload: Dict[str, Any] = json.loads(raw) if raw.strip() else {}
    result = bootstrap_worktree_session(payload)
    sys.stdout.write(json.dumps(result) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
