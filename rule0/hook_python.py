"""Self-contained Python >= 3.12 re-exec helper for lifecycle & git hooks.

Must remain syntactically valid under Python 3.9+ (e.g. macOS `/usr/bin/python3`)
so hooks launched via `/bin/sh` or `cmd /c` can probe configured virtualenvs and
Homebrew/system Python 3.12+ interpreters and re-exec via `os.execv` while
preserving the `stdin` JSON payload pipe.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import List, Optional, Sequence

MIN_HOOK_PYTHON = (3, 12)
_REEXEC_ENV_FLAG = "_RULE0_HOOK_REEXEC"
_DEFAULT_VENV_CANDIDATES = (".venv", ".local_env/venv", "backend/.venv")


def _resolve_primary_repo_for_hook(repo_root: Path) -> Optional[Path]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3.0,
        )
        if proc.returncode == 0:
            raw = (proc.stdout or "").strip()
            if raw:
                common_dir = Path(raw)
                if not common_dir.is_absolute():
                    common_dir = (repo_root / common_dir).resolve()
                return common_dir.parent
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _load_configured_venvs(repo_root: Path) -> List[str]:
    for rel in (".agents/rule0.json", ".rule0.json"):
        cfg_path = repo_root / rel
        if not cfg_path.is_file():
            continue
        try:
            doc = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"WARNING: failed parsing {cfg_path} while probing venv_candidates: {exc}\n")
            break
        if isinstance(doc, dict) and isinstance(doc.get("venv_candidates"), list):
            out = [str(item).strip() for item in doc["venv_candidates"] if isinstance(item, str) and item.strip()]
            if out:
                return out
    return list(_DEFAULT_VENV_CANDIDATES)


def candidate_python_paths(
    repo_root: Path,
    venv_candidates: Optional[Sequence[str]] = None,
) -> List[Path]:
    """Return ordered candidate Python executables for a repo and its primary worktree."""
    venvs = list(venv_candidates) if venv_candidates is not None else _load_configured_venvs(repo_root)
    rel_exe = Path("Scripts/python.exe") if os.name == "nt" else Path("bin/python")
    candidates: List[Path] = []
    seen = set()

    def _add(p: Path) -> None:
        key = str(p)
        if key not in seen:
            seen.add(key)
            candidates.append(p)

    primary_root = _resolve_primary_repo_for_hook(repo_root)
    for raw_venv in venvs:
        venv_rel = Path(raw_venv)
        _add((venv_rel / rel_exe) if venv_rel.is_absolute() else (repo_root / venv_rel / rel_exe))
        if primary_root is not None and primary_root != repo_root and not venv_rel.is_absolute():
            _add(primary_root / venv_rel / rel_exe)

    if os.name != "nt":
        for sys_cand in (
            Path("/opt/homebrew/bin/python3.13"),
            Path("/opt/homebrew/bin/python3.12"),
            Path("/opt/homebrew/bin/python3"),
            Path("/usr/local/bin/python3.12"),
            Path("/usr/local/bin/python3"),
        ):
            _add(sys_cand)
    return candidates


def is_python_312_plus(exe_path: Path) -> bool:
    """Return True when ``exe_path`` is an executable Python >= 3.12 binary."""
    if not exe_path.is_file() or not os.access(str(exe_path), os.X_OK):
        return False
    try:
        proc = subprocess.run(
            [str(exe_path), "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3.0,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def resolve_hook_repo_root(
    script_file: str,
    repo_root: Optional[Path] = None,
    argv: Optional[Sequence[str]] = None,
) -> Path:
    """Resolve the consumer repository root even when invoked from a `.rule0/` submodule."""
    if repo_root is not None:
        return Path(repo_root).resolve()

    cli_args = list(sys.argv[1:]) if argv is None else list(argv)
    for idx, arg in enumerate(cli_args):
        if arg == "--repo-root" and idx + 1 < len(cli_args):
            cand = Path(cli_args[idx + 1])
            if cand.is_dir():
                return cand.resolve()
        elif arg.startswith("--repo-root="):
            cand = Path(arg.split("=", 1)[1])
            if cand.is_dir():
                return cand.resolve()

    pkg_root = Path(script_file).resolve().parent.parent
    if pkg_root.name == ".rule0" and pkg_root.parent.is_dir():
        parent = pkg_root.parent
        if (
            (parent / ".git").exists()
            or (parent / ".agents" / "rule0.json").is_file()
            or (parent / ".rule0.json").is_file()
        ):
            return parent.resolve()

    cwd = Path.cwd().resolve()
    if (cwd / ".agents" / "rule0.json").is_file() or (cwd / ".rule0.json").is_file():
        return cwd

    return pkg_root


def ensure_hook_python_312(
    script_file: str,
    repo_root: Optional[Path] = None,
    venv_candidates: Optional[Sequence[str]] = None,
) -> None:
    """Re-exec under Python >= 3.12 if running under an older interpreter, else fail closed."""
    if sys.version_info >= MIN_HOOK_PYTHON:
        return

    resolved_root = resolve_hook_repo_root(script_file, repo_root=repo_root)
    if os.environ.get(_REEXEC_ENV_FLAG) != "1":
        for cand in candidate_python_paths(resolved_root, venv_candidates=venv_candidates):
            if is_python_312_plus(cand):
                os.environ[_REEXEC_ENV_FLAG] = "1"
                os.execv(str(cand), [str(cand), *sys.argv])

    sys.stderr.write(
        "ERROR: rule0 hooks require Python >= 3.12 "
        f"(checked repo root {resolved_root}); "
        f"current interpreter is {sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]} "
        f"({sys.executable}).\n"
    )
    sys.exit(2)
