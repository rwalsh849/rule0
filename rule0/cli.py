"""Unified top-level `rule0` CLI entrypoint and Option A asset materializer (pure stdlib).

Provides:
  - `rule0 --help` / `rule0 --version`
  - `rule0 verify` single-command token-lean Level 1/2/3 verification (`VERIFY [OK]` / `VERIFY [FAIL]`)
  - `rule0 upgrade-notes` and `rule0 sync --show-upgrade-notes` surgical `### Upgrade Notes` extraction
  - Zero-duplication subcommand dispatch to all `rule0` CLIs (`guard`/`check`, `stats`, `assurance-brief`,
    `test-audit`, `review-pack`/`pr-receipt`, `queue`, `train`, `worktree`, `bootstrap`, `quota-audit`)
  - `rule0 init --level 1|2|3` and `rule0 sync` implementing Option A materialized,
    version-stamped `.agents/rule0/` assets loaded via `importlib.resources.files("rule0")`
    (falling back cleanly to a source/submodule checkout).
"""

from __future__ import annotations

import argparse
import importlib.resources
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

if __package__ in (None, ""):
    _THIS_DIR = str(Path(__file__).resolve().parent)
    _THIS_ROOT = str(Path(__file__).resolve().parent.parent)
    # Remove script directory so modules like `rule0/queue.py` cannot shadow stdlib `queue`.
    sys.path[:] = [p for p in sys.path if p and str(Path(p).resolve()) != _THIS_DIR]
    if _THIS_ROOT not in sys.path:
        sys.path.insert(0, _THIS_ROOT)

from rule0 import __version__
from rule0._cli_verify import (
    extract_upgrade_notes,
    read_recorded_repo_version,
    resolve_changelog_path,
    run_git,
    run_upgrade_notes_cli,
    run_verify,
)
from rule0.config import (
    ConfigError,
    ProjectConfig,
    Rule0Config,
    load_config,
)


_REQUIRED_ASSET_DIRS: Tuple[str, ...] = (
    "standards",
    "skills",
    "enforcement/git-hooks",
    "examples",
)
_SKIP_ASSET_DIRS = frozenset({"__pycache__", ".git", ".pytest_cache"})
_SKIP_ASSET_FILES = frozenset({".DS_Store"})
_SKIP_ASSET_SUFFIXES = frozenset({".pyc", ".pyo"})

ASSETS_RELDIR = ".agents/rule0"
CONFIG_RELPATH = ".agents/rule0.json"
VERSION_RELPATH = ".agents/rule0/VERSION"
MANIFEST_RELPATH = ".agents/rule0/MANIFEST.json"
MANAGED_HOOK_MARKER = "# rule0-managed-hook:"
MANAGED_ADAPTER_MARKER = "rule0-managed-adapter:"

SUPPORTED_HARNESSES: Tuple[str, ...] = ("claude", "cursor", "codex", "antigravity")
CLAUDE_SETTINGS_RELPATH = ".claude/settings.json"
CURSOR_RULE_RELPATH = ".cursor/rules/rule0.mdc"
CODEX_AGENTS_RELPATH = "AGENTS.md"
ANTIGRAVITY_RULE_RELPATH = ".agents/rules/rule0.md"
CLAUDE_GUARD_HOOK_COMMAND = "rule0 guard --repo-root ."

LEVEL_ASSETS: Dict[int, Dict[str, Tuple[str, ...]]] = {
    1: {
        "standards": ("RULE0.md",),
        "skills": ("rule0-diff-audit",),
    },
    2: {
        "standards": (
            "RULE0.md",
            "LOOKING_FOR_TROUBLE.md",
            "GITHUB_WORKFLOW.md",
            "RELEASE_AND_DEPLOY.md",
        ),
        "skills": (
            "rule0-diff-audit",
            "looking-for-trouble",
            "process-drift-audit",
            "session-shutdown-check",
        ),
    },
}

_EXTRACTED_SDID_SUBCOMMANDS: frozenset[str] = frozenset({"spec", "ledger", "split-audit"})
_SDID_REPO_URL = "https://github.com/rwalsh849/rule0-sdid"

_DELEGATED_DESCRIPTIONS: Tuple[Tuple[str, str], ...] = (
    ("guard", "Run Rule 0 AST/diff guard, baseline report, advise, or lifecycle hooks"),
    ("check", "Alias for `rule0 guard` (defaults to --check when no guard action flag is given)"),
    ("stats", "Show read-only local friction telemetry report (DEC-010)"),
    ("scorecard", "Compute read-only single-repo engineering goodness scorecard (FSA, 3d/7d/14d survival, lead time, canaries)"),
    ("test-audit", "Audit unit-test timing budgets, JUnit XML reports, and static anti-patterns"),
    ("review-pack", "Assemble or verify commit-bound PR review receipts (DEC-012)"),
    ("pr-receipt", "Alias for `rule0 review-pack` (commit-bound PR review receipt & risk routing)"),
    ("queue", "Coordinate multi-worker issue queue with file-overlap and DAG locking"),
    ("train", "Run rolling `--no-ff` integration train sweeps and promotion gates"),
    ("worktree", "Audit and safely clean merged Git worktrees"),
    ("bootstrap", "Run `SessionStart` worktree status and opt-in safe sync"),
    ("quota-audit", "Audit Antigravity transcript token quota, context size, and prompt-cache efficiency"),
)
_DELEGATED_NAMES: frozenset[str] = frozenset(name for name, _ in _DELEGATED_DESCRIPTIONS)

_GUARD_ACTION_FLAGS: frozenset[str] = frozenset(
    {
        "-h",
        "--help",
        "--check",
        "--check-diff",
        "--check-issue-claim",
        "--stamp-diff",
        "--list-swallowers",
        "--list-data-swallowers",
        "--check-bundle",
        "--baseline-report",
        "--advise",
        "--friction-report",
        "--check-session-budget",
    }
)


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, path)


def resolve_bundled_assets_root() -> Path:
    """Resolve packaged Option A assets via `importlib.resources`, falling back to a source checkout.

    Fails closed with `FileNotFoundError` if required asset directories are absent in both locations.
    """
    pkg_root = importlib.resources.files("rule0")
    bundled = pkg_root.joinpath("_bundled_assets")
    if bundled.is_dir():
        bundled_path = Path(str(bundled)).resolve()
        if all((bundled_path / rel).is_dir() for rel in _REQUIRED_ASSET_DIRS):
            return bundled_path

    checkout_root = Path(__file__).resolve().parent.parent
    if all((checkout_root / rel).is_dir() for rel in _REQUIRED_ASSET_DIRS):
        return checkout_root

    missing = [rel for rel in _REQUIRED_ASSET_DIRS if not (checkout_root / rel).is_dir()]
    raise FileNotFoundError(
        f"Bundled rule0 assets not found in package (_bundled_assets) or source checkout "
        f"({checkout_root}); missing: {', '.join(missing)}"
    )


def _resolve_level_assets(assets_root: Path, level: int) -> Tuple[List[str], List[str]]:
    """Return `(standards_filenames, skill_dir_names)` for adoption level 1, 2, or 3."""
    if level not in (1, 2, 3):
        raise ValueError(f"Unsupported adoption level {level!r}; expected 1, 2, or 3.")

    standards_dir = assets_root / "standards"
    skills_dir = assets_root / "skills"
    if not standards_dir.is_dir() or not skills_dir.is_dir():
        raise FileNotFoundError(
            f"Bundled assets root {assets_root} is missing 'standards/' or 'skills/'."
        )

    if level in LEVEL_ASSETS:
        spec_entry = LEVEL_ASSETS[level]
        standards = list(spec_entry["standards"])
        skills = list(spec_entry["skills"])
        for std_name in standards:
            if not (standards_dir / std_name).is_file():
                raise FileNotFoundError(
                    f"Required Level {level} standard missing from bundled assets: standards/{std_name}"
                )
        for skill_name in skills:
            if not (skills_dir / skill_name).is_dir():
                raise FileNotFoundError(
                    f"Required Level {level} skill missing from bundled assets: skills/{skill_name}"
                )
        return standards, skills

    standards = sorted(p.name for p in standards_dir.glob("*.md") if p.is_file())
    skills = sorted(
        p.name
        for p in skills_dir.iterdir()
        if p.is_dir() and not p.name.startswith(".") and p.name not in _SKIP_ASSET_DIRS
    )
    if not standards or not skills:
        raise FileNotFoundError(
            f"Level 3 bundled assets under {assets_root} contained empty standards or skills."
        )
    return standards, skills


def materialize_assets(
    repo_root: Path,
    *,
    level: int,
    assets_root: Optional[Path] = None,
    harnesses: Sequence[str] = (),
) -> Dict[str, Any]:
    """Materialize the chosen level's `standards/` and `skills/` into `.agents/rule0/` with version stamp."""
    root = Path(repo_root).resolve()
    src_root = assets_root.resolve() if assets_root is not None else resolve_bundled_assets_root()
    standards, skills = _resolve_level_assets(src_root, level)

    dest_root = root / ASSETS_RELDIR
    dest_standards = dest_root / "standards"
    dest_skills = dest_root / "skills"
    dest_enforcement = dest_root / "enforcement"
    dest_root.mkdir(parents=True, exist_ok=True)

    # Replace only materialized standards/, skills/, and enforcement/ subtrees so downgrades/syncs leave no stale files.
    for managed_sub in (dest_standards, dest_skills, dest_enforcement):
        if managed_sub.exists():
            shutil.rmtree(managed_sub)
    dest_standards.mkdir(parents=True, exist_ok=True)
    dest_skills.mkdir(parents=True, exist_ok=True)

    materialized_files: List[str] = []

    for std_name in standards:
        src_file = src_root / "standards" / std_name
        dst_file = dest_standards / std_name
        shutil.copy2(src_file, dst_file)
        materialized_files.append(f"standards/{std_name}")

    for skill_name in skills:
        src_skill_dir = src_root / "skills" / skill_name
        for cur_root, dirnames, filenames in os.walk(src_skill_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_ASSET_DIRS)
            cur_path = Path(cur_root)
            for fname in sorted(filenames):
                if fname in _SKIP_ASSET_FILES or Path(fname).suffix.lower() in _SKIP_ASSET_SUFFIXES:
                    continue
                src_file = cur_path / fname
                rel_inside_skill = src_file.relative_to(src_skill_dir).as_posix()
                dst_file = dest_skills / skill_name / rel_inside_skill
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dst_file)
                materialized_files.append(f"skills/{skill_name}/{rel_inside_skill}")

    src_gha_dir = src_root / "enforcement" / "github-actions"
    if level == 3 and src_gha_dir.is_dir():
        dest_gha_dir = dest_enforcement / "github-actions"
        dest_gha_dir.mkdir(parents=True, exist_ok=True)
        for src_file in sorted(src_gha_dir.glob("*.yml")):
            if not src_file.is_file():
                continue
            dst_file = dest_gha_dir / src_file.name
            shutil.copy2(src_file, dst_file)
            materialized_files.append(f"enforcement/github-actions/{src_file.name}")

    materialized_files = sorted(materialized_files)
    _atomic_write_text(root / VERSION_RELPATH, f"{__version__}\n")

    manifest: Dict[str, Any] = {
        "schema_version": "1.0",
        "version": __version__,
        "level": level,
        "harnesses": list(harnesses),
        "files": materialized_files,
    }
    _atomic_write_text(root / MANIFEST_RELPATH, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def _has_antigravity_marker(repo_root: Path) -> bool:
    if (repo_root / ".gemini").is_dir():
        return True
    agents_dir = repo_root / ".agents"
    if not agents_dir.is_dir():
        return False
    try:
        entries = {p.name for p in agents_dir.iterdir()}
    except OSError:
        return False
    if not entries:
        return True
    return bool(entries - {"rule0", "rule0.json"})


def _detect_present_harnesses(repo_root: Path) -> List[str]:
    detected: List[str] = []
    if (repo_root / ".claude").is_dir():
        detected.append("claude")
    if (repo_root / ".cursor").is_dir():
        detected.append("cursor")
    if (repo_root / "AGENTS.md").is_file() or (repo_root / "CODEX.md").is_file():
        detected.append("codex")
    if _has_antigravity_marker(repo_root):
        detected.append("antigravity")
    return detected


def detect_harnesses(repo_root: Path) -> List[str]:
    """Auto-detect coding-agent harnesses present in `repo_root`, defaulting to `['codex']`."""
    present = _detect_present_harnesses(Path(repo_root).resolve())
    return present if present else ["codex"]


def _parse_harness_arg(
    raw_values: Optional[Sequence[str]],
    repo_root: Path,
    *,
    default_none: bool,
) -> Tuple[Optional[List[str]], Optional[str]]:
    if not raw_values:
        return ([], None) if default_none else (None, None)

    tokens: List[str] = []
    for raw_item in raw_values:
        parts = raw_item.split(",")
        for part in parts:
            cleaned = part.strip().lower()
            if not cleaned:
                return (
                    None,
                    "Empty value in --harness; expected 'auto', 'none', or a comma-separated list of "
                    f"{', '.join(SUPPORTED_HARNESSES)}.",
                )
            tokens.append(cleaned)

    valid_all = set(SUPPORTED_HARNESSES) | {"auto", "none"}
    invalid = sorted({tok for tok in tokens if tok not in valid_all})
    if invalid:
        return (
            None,
            f"Unsupported --harness value(s): {', '.join(invalid)}. "
            f"Expected 'auto', 'none', or one or more of: {', '.join(SUPPORTED_HARNESSES)}.",
        )

    if "none" in tokens:
        if len(set(tokens)) > 1:
            return None, "Cannot combine --harness none with other harness values."
        return [], None

    chosen: set[str] = set()
    explicit = [tok for tok in tokens if tok != "auto"]
    if "auto" in tokens:
        present = _detect_present_harnesses(repo_root)
        chosen.update(present)
        if not present and not explicit:
            chosen.add("codex")
    chosen.update(explicit)

    ordered = [h for h in SUPPORTED_HARNESSES if h in chosen]
    return ordered, None


def _is_rule0_managed_adapter_file(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return MANAGED_ADAPTER_MARKER in content


def _is_claude_rule0_hook_item(item: Any) -> bool:
    if not isinstance(item, dict) or item.get("type") != "command":
        return False
    cmd = item.get("command")
    return isinstance(cmd, str) and ("rule0 guard" in cmd or "rule0-guard" in cmd)


def _is_claude_rule0_hook_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    hooks = entry.get("hooks")
    return isinstance(hooks, list) and any(_is_claude_rule0_hook_item(item) for item in hooks)


def _build_claude_hook_entries(*, include_pre_edit: bool = False) -> Dict[str, List[Dict[str, Any]]]:
    cmd_hook = [{"type": "command", "command": CLAUDE_GUARD_HOOK_COMMAND}]
    pre_entries: List[Dict[str, Any]] = [{"matcher": "Bash", "hooks": list(cmd_hook)}]
    if include_pre_edit:
        pre_entries.append({"matcher": "Edit|Write|MultiEdit|NotebookEdit", "hooks": list(cmd_hook)})
    return {"PreToolUse": pre_entries, "Stop": [{"hooks": list(cmd_hook)}]}


def _parse_and_validate_claude_settings(settings_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not settings_path.exists() and not settings_path.is_symlink():
        return {}, None
    try:
        raw_text = settings_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        err_msg = f"Failed reading {CLAUDE_SETTINGS_RELPATH}: {exc}"
        return None, err_msg
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        err_msg = f"Invalid JSON in {CLAUDE_SETTINGS_RELPATH}: {exc}"
        return None, err_msg
    if not isinstance(data, dict):
        return None, f"{CLAUDE_SETTINGS_RELPATH} must contain a JSON object."
    if "hooks" in data:
        hooks_obj = data["hooks"]
        if not isinstance(hooks_obj, dict):
            return None, f"{CLAUDE_SETTINGS_RELPATH} field 'hooks' must be a JSON object."
        for event_name in ("PreToolUse", "Stop"):
            if event_name in hooks_obj and not isinstance(hooks_obj[event_name], list):
                return None, f"{CLAUDE_SETTINGS_RELPATH} field 'hooks.{event_name}' must be a JSON array."
    return data, None


def _merge_claude_settings(existing: Dict[str, Any], *, include_pre_edit: bool = False) -> Dict[str, Any]:
    merged: Dict[str, Any] = dict(existing)
    existing_hooks = existing.get("hooks")
    hooks_obj: Dict[str, Any] = dict(existing_hooks) if isinstance(existing_hooks, dict) else {}
    desired_entries = _build_claude_hook_entries(include_pre_edit=include_pre_edit)

    for event_name, desired_list in desired_entries.items():
        current_list = list(hooks_obj.get(event_name, []))
        new_list: List[Any] = []
        replaced = False
        for entry in current_list:
            if _is_claude_rule0_hook_entry(entry):
                other_items = [item for item in entry["hooks"] if not _is_claude_rule0_hook_item(item)]
                if other_items:
                    new_list.append({**entry, "hooks": other_items})
                if not replaced:
                    new_list.extend(desired_list)
                    replaced = True
            else:
                new_list.append(entry)
        if not replaced:
            new_list.extend(desired_list)
        hooks_obj[event_name] = new_list

    merged["hooks"] = hooks_obj
    return merged


def _render_cursor_rule_mdc(level: int) -> str:
    lines = [
        "---",
        "description: Rule 0 mechanical guardrails and Thin-Router pointers for AI coding agents",
        "alwaysApply: true",
        "---",
        f"<!-- {MANAGED_ADAPTER_MARKER} v1 -->",
        "# Rule 0 Guardrails",
        "",
        "- Follow `.agents/rule0/standards/RULE0.md` (zero hacks, fail-closed defaults, zero shims).",
        "- Before committing, follow `.agents/rule0/skills/rule0-diff-audit/SKILL.md` and run `rule0 verify --repo-root .` (1-line token-lean check; wraps `rule0 guard --check` and `rule0 guard --check-diff`).",
    ]
    if level >= 2:
        lines.append(
            "- Run proactive audits using `.agents/rule0/standards/LOOKING_FOR_TROUBLE.md` (and install optional `sdid` from https://github.com/rwalsh849/rule0-sdid if using `spec/` or experiment ledgers)."
        )
    if level >= 3:
        lines.append(
            "- For parallel multi-worker work, follow `.agents/rule0/standards/WORK_QUEUE_AND_TRAIN.md`."
        )
    lines.append("- Never merge to `main`, cut release tags, or deploy without explicit human approval.")
    return "\n".join(lines) + "\n"


def _render_codex_agents_md(repo_name: str, level: int) -> str:
    lines = [
        f"<!-- {MANAGED_ADAPTER_MARKER} v1 -->",
        f"# Agent Guide ({repo_name})",
        "",
        "Keep this file a **thin router** (`< 8 KB` target, `24 KB` hard cap): 1-line stop-rules + 1-line `<trigger> -> <pointer>` rows. Detailed standards live in `.agents/rule0/`.",
        "",
        "## Hard Stop-Rules (Always On)",
        "1. **Rule 0:** Two-line Pre-Edit Contract, fail-closed defaults, zero shims -> `.agents/rule0/standards/RULE0.md`",
        "2. **Human Gate:** Never merge to `main`, cut release tags, or deploy without explicit approval.",
        "3. **Audit Footer:** End implementation/audit responses with `### ✅` or `### ⚠️ Warnings & Audit Summary`.",
        "",
        "## Routing Table (Read On Demand)",
        "| When doing... | Read |",
        "| :--- | :--- |",
        "| Pre-commit / diff review | `.agents/rule0/skills/rule0-diff-audit/SKILL.md` |",
    ]
    if level >= 2:
        lines.append("| Proactive audit | `.agents/rule0/skills/looking-for-trouble/SKILL.md` |")
        lines.append("| Pre-close shutdown check | `.agents/rule0/skills/session-shutdown-check/SKILL.md` |")
    if level >= 3:
        lines.append("| Upgrading `rule0` | `.agents/rule0/skills/upgrade-rule0/SKILL.md` |")
        lines.append("| Multi-worker queue & train | `.agents/rule0/standards/WORK_QUEUE_AND_TRAIN.md` |")
    lines.extend(
        [
            "",
            "## Verify",
            "- `rule0 verify --repo-root .` *(1-line token-lean check; wraps `rule0 guard --repo-root . --check --check-diff` + any installed plugins such as `sdid`)*",
        ]
    )
    if level >= 2:
        lines.append("- `sdid spec --repo-root . --check --check-index-fresh` *(optional: install `sdid` from https://github.com/rwalsh849/rule0-sdid when `spec/` is present)*")
    return "\n".join(lines) + "\n"


def _render_antigravity_rule_md(level: int) -> str:
    lines = [
        f"<!-- {MANAGED_ADAPTER_MARKER} v1 -->",
        "# Rule 0 Operational Guardrails",
        "",
        "Materialized standards and Open Agent Skills live in `.agents/rule0/`.",
        "",
        "## Always-On Rules",
        "1. **Rule 0:** Zero hacks, fail-closed defaults, zero shims -> `.agents/rule0/standards/RULE0.md`",
        "2. **Pre-Commit Diff Audit:** Follow `.agents/rule0/skills/rule0-diff-audit/SKILL.md` and run `rule0 verify --repo-root .` (1-line token-lean check).",
    ]
    if level >= 2:
        lines.append(
            "3. **Proactive Audits & Reviews:** Follow `.agents/rule0/standards/LOOKING_FOR_TROUBLE.md` and `.agents/rule0/skills/looking-for-trouble/SKILL.md` (optional SDID specs & ledgers: https://github.com/rwalsh849/rule0-sdid)."
        )
    if level >= 3:
        lines.append(
            "4. **Parallel Queue & Train:** Follow `.agents/rule0/standards/WORK_QUEUE_AND_TRAIN.md`."
        )
    lines.append("- **Human Gate:** Never merge to `main`, cut release tags, or deploy without explicit approval.")
    return "\n".join(lines) + "\n"


def _harness_file_targets(harnesses: Sequence[str]) -> List[Tuple[str, str]]:
    mapping = {
        "cursor": CURSOR_RULE_RELPATH,
        "codex": CODEX_AGENTS_RELPATH,
        "antigravity": ANTIGRAVITY_RULE_RELPATH,
    }
    return [(h, mapping[h]) for h in harnesses if h in mapping]


def _check_harnesses_preflight(
    repo_root: Path,
    *,
    harnesses: Sequence[str],
    mode: str,
    force: bool,
) -> Optional[str]:
    if "claude" in harnesses:
        _, claude_err = _parse_and_validate_claude_settings(repo_root / CLAUDE_SETTINGS_RELPATH)
        if claude_err is not None:
            return claude_err

    if mode == "init" and not force:
        conflicts: List[str] = []
        for _harness, relpath in _harness_file_targets(harnesses):
            target = repo_root / relpath
            if (target.exists() or target.is_symlink()) and not _is_rule0_managed_adapter_file(target):
                conflicts.append(relpath)
        if conflicts:
            joined = ", ".join(conflicts)
            return (
                f"Refusing to clobber existing non-rule0 harness file(s): {joined}. "
                "Re-run with --force to overwrite or wire the Thin-Router snippet manually."
            )
    return None


def _apply_harnesses(
    repo_root: Path,
    *,
    harnesses: Sequence[str],
    level: int,
    mode: str,
    force: bool,
) -> Tuple[List[str], List[str]]:
    written: List[str] = []
    notes: List[str] = []

    if "claude" in harnesses:
        from rule0._guard_assets import is_pre_edit_context_enforced

        settings_path = repo_root / CLAUDE_SETTINGS_RELPATH
        existing, err = _parse_and_validate_claude_settings(settings_path)
        if err is not None or existing is None:
            raise ValueError(err or f"Failed parsing {CLAUDE_SETTINGS_RELPATH}")
        include_pre_edit = is_pre_edit_context_enforced(load_config(repo_root))
        merged = _merge_claude_settings(existing, include_pre_edit=include_pre_edit)
        _atomic_write_text(settings_path, json.dumps(merged, indent=2) + "\n")
        written.append(CLAUDE_SETTINGS_RELPATH)

    for harness, relpath in _harness_file_targets(harnesses):
        target = repo_root / relpath
        exists = target.exists() or target.is_symlink()
        if exists and not _is_rule0_managed_adapter_file(target):
            if mode == "sync" and not force:
                notes.append(f"Preserved existing non-rule0 {relpath}; skipped overwrite.")
                continue
        if harness == "cursor":
            content = _render_cursor_rule_mdc(level)
        elif harness == "codex":
            content = _render_codex_agents_md(repo_root.name, level)
        elif harness == "antigravity":
            content = _render_antigravity_rule_md(level)
        else:
            raise ValueError(f"Unsupported file harness emitter: {harness!r}")
        _atomic_write_text(target, content)
        written.append(relpath)

    return written, notes




def _resolve_git_hooks_dir(repo_root: Path) -> Tuple[Optional[Path], Optional[str]]:
    """Return `(hooks_dir, core_hooks_path)` if `repo_root` is a Git repo, else `(None, None)`."""
    if not (repo_root / ".git").exists():
        return None, None
    rc_top, _, _ = run_git(repo_root, ["rev-parse", "--git-common-dir"])
    if rc_top != 0:
        return None, None
    rc_cfg, existing_hooks_path, _ = run_git(repo_root, ["config", "--local", "--get", "core.hooksPath"])
    core_hooks_path = existing_hooks_path if rc_cfg == 0 and existing_hooks_path else None
    rc_dir, common_dir_raw, _ = run_git(repo_root, ["rev-parse", "--git-common-dir"])
    if rc_dir != 0 or not common_dir_raw:
        return None, core_hooks_path
    common_dir = Path(common_dir_raw)
    if not common_dir.is_absolute():
        common_dir = (repo_root / common_dir).resolve()
    return common_dir / "hooks", core_hooks_path


def _is_rule0_managed_hook(hook_path: Path) -> bool:
    if hook_path.is_symlink() or not hook_path.is_file():
        return False
    try:
        content = hook_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return MANAGED_HOOK_MARKER in content


def _render_managed_hook(hook_name: str) -> str:
    if hook_name == "pre-commit":
        guard_args = '--repo-root "$REPO_ROOT" --check --check-diff --staged'
    elif hook_name == "pre-push":
        guard_args = '--repo-root "$REPO_ROOT" --check --no-cache --check-diff --check-issue-claim --pre-push-stdin'
    else:
        raise ValueError(f"Unsupported managed hook name: {hook_name}")
    return (
        "#!/usr/bin/env sh\n"
        f"{MANAGED_HOOK_MARKER} v4\n"
        "# Installed by `rule0 init` and refreshed by `rule0 sync`.\n"
        "set -eu\n\n"
        'REPO_ROOT="$(git rev-parse --show-toplevel)"\n'
        'REPO_ROOT_PHYS="$(CDPATH= cd -- "$REPO_ROOT" 2>/dev/null && pwd -P || printf \'%s\' "$REPO_ROOT")"\n'
        'COMMON_ROOT=""\n'
        'COMMON_DIR="$(git -C "$REPO_ROOT" rev-parse --git-common-dir 2>/dev/null || true)"\n'
        'if [ -n "$COMMON_DIR" ]; then\n'
        '  case "$COMMON_DIR" in\n'
        "    /*|[A-Za-z]:/*|[A-Za-z]:\\\\*)\n"
        '      COMMON_GIT_ABS="$COMMON_DIR"\n'
        "      ;;\n"
        "    *)\n"
        '      COMMON_GIT_ABS="$REPO_ROOT/$COMMON_DIR"\n'
        "      ;;\n"
        "  esac\n"
        '  if [ -d "$COMMON_GIT_ABS" ]; then\n'
        '    COMMON_CAND="$(CDPATH= cd -- "$COMMON_GIT_ABS/.." 2>/dev/null && pwd -P || true)"\n'
        '    if [ -n "$COMMON_CAND" ] && [ "$COMMON_CAND" != "$REPO_ROOT" ] && [ "$COMMON_CAND" != "$REPO_ROOT_PHYS" ]; then\n'
        '      COMMON_ROOT="$COMMON_CAND"\n'
        "    fi\n"
        "  fi\n"
        "fi\n\n"
        "if command -v rule0 >/dev/null 2>&1; then\n"
        f"  exec rule0 guard {guard_args}\n"
        "fi\n\n"
        "for cand in \\\n"
        '  "$REPO_ROOT/.venv/bin/rule0" \\\n'
        '  "$REPO_ROOT/.venv/Scripts/rule0.exe" \\\n'
        '  "$REPO_ROOT/.local_env/venv/bin/rule0" \\\n'
        '  "$REPO_ROOT/.local_env/venv/Scripts/rule0.exe" \\\n'
        '  "$REPO_ROOT/backend/.venv/bin/rule0" \\\n'
        '  "$REPO_ROOT/backend/.venv/Scripts/rule0.exe" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/bin/rule0}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/Scripts/rule0.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/bin/rule0}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/Scripts/rule0.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/bin/rule0}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/Scripts/rule0.exe}" \\\n'
        '  "${HOME:+$HOME/.local/bin/rule0}" \\\n'
        '  "/opt/homebrew/bin/rule0" \\\n'
        '  "/usr/local/bin/rule0"\n'
        "do\n"
        '  if [ -n "$cand" ] && [ -f "$cand" ] && [ -x "$cand" ]; then\n'
        f'    exec "$cand" guard {guard_args}\n'
        "  fi\n"
        "done\n\n"
        "for py_cand in \\\n"
        '  "$REPO_ROOT/.venv/bin/python" \\\n'
        '  "$REPO_ROOT/.venv/Scripts/python.exe" \\\n'
        '  "$REPO_ROOT/.local_env/venv/bin/python" \\\n'
        '  "$REPO_ROOT/.local_env/venv/Scripts/python.exe" \\\n'
        '  "$REPO_ROOT/backend/.venv/bin/python" \\\n'
        '  "$REPO_ROOT/backend/.venv/Scripts/python.exe" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/bin/python}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.venv/Scripts/python.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/bin/python}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/.local_env/venv/Scripts/python.exe}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/bin/python}" \\\n'
        '  "${COMMON_ROOT:+$COMMON_ROOT/backend/.venv/Scripts/python.exe}" \\\n'
        '  "/opt/homebrew/bin/python3" \\\n'
        '  "/usr/local/bin/python3"\n'
        "do\n"
        '  if [ -n "$py_cand" ] && [ -f "$py_cand" ] && [ -x "$py_cand" ]; then\n'
        f'    exec "$py_cand" -m rule0.cli guard {guard_args}\n'
        "  fi\n"
        "done\n\n"
        'PY_BIN="python3"\n'
        'if ! command -v "$PY_BIN" >/dev/null 2>&1; then\n'
        '  PY_BIN="python"\n'
        "fi\n"
        f'exec "$PY_BIN" -m rule0.cli guard {guard_args}\n'
    )


def _check_hooks_preflight(repo_root: Path, *, mode: str) -> Tuple[Optional[Path], List[str], Optional[str]]:
    """Inspect `.git/hooks/` and `core.hooksPath` before writing hooks.

    Returns `(hooks_dir, notes, error_message)`.
    In `init` mode, existing non-rule0 hooks or non-submodule `core.hooksPath` fail closed.
    In `sync` mode, only already-managed hooks are refreshed; custom hooks are left untouched.
    """
    hooks_dir, core_hooks_path = _resolve_git_hooks_dir(repo_root)
    notes: List[str] = []
    if hooks_dir is None:
        notes.append("Not a Git repository; skipped Git hook setup.")
        return None, notes, None

    if core_hooks_path is not None:
        norm = core_hooks_path.replace("\\", "/")
        if norm.startswith(".rule0/") or "/.rule0/" in norm:
            notes.append(f"Preserved existing submodule core.hooksPath ({core_hooks_path}).")
            return None, notes, None
        if mode == "sync":
            notes.append(f"Preserved custom core.hooksPath ({core_hooks_path}); skipped hook overwrite.")
            return None, notes, None
        return (
            None,
            notes,
            f"Refusing to clobber existing core.hooksPath ({core_hooks_path!r}). "
            "Re-run with --skip-hooks and invoke 'rule0 guard --repo-root . --check --check-diff' "
            "from your existing hook manager or .pre-commit-config.yaml.",
        )

    if mode == "init":
        conflicts: List[str] = []
        for hook_name in ("pre-commit", "pre-push"):
            cand = hooks_dir / hook_name
            if (cand.exists() or cand.is_symlink()) and not _is_rule0_managed_hook(cand):
                conflicts.append(hook_name)
        if conflicts:
            joined = ", ".join(conflicts)
            return (
                None,
                notes,
                f"Refusing to clobber existing non-rule0 Git hook(s) in {hooks_dir}: {joined}. "
                "Re-run with --skip-hooks and wire 'rule0 guard --repo-root . --check --check-diff' "
                "into your existing hook or .pre-commit-config.yaml.",
            )

    return hooks_dir, notes, None


def _write_managed_hooks(hooks_dir: Path, *, only_existing_managed: bool) -> List[str]:
    hooks_dir.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    for hook_name in ("pre-commit", "pre-push"):
        hook_path = hooks_dir / hook_name
        exists = hook_path.exists() or hook_path.is_symlink()
        if only_existing_managed:
            if not _is_rule0_managed_hook(hook_path):
                continue
        elif exists and not _is_rule0_managed_hook(hook_path):
            continue
        _atomic_write_text(hook_path, _render_managed_hook(hook_name))
        cur_mode = hook_path.stat().st_mode
        hook_path.chmod(cur_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        written.append(hook_name)
    return written


def _discover_starter_scan_dirs(repo_root: Path) -> Tuple[List[str], List[str]]:
    """Discover clean repo-local `scan_dirs` and `strict_src_dirs` for starter `.agents/rule0.json`."""
    from rule0 import guard

    if (repo_root / "backend" / "app").is_dir():
        scan_dirs = [d for d in ("backend/app", "backend/pipeline", "scripts") if (repo_root / d).is_dir()]
        return scan_dirs, ["backend/app"]

    if (repo_root / "src").is_dir():
        scan_dirs = [d for d in ("src", "scripts") if (repo_root / d).is_dir()]
        return scan_dirs, ["src"]

    probe = guard.build_brownfield_baseline_report(
        repo_root,
        config=ProjectConfig(
            repo_name=repo_root.name,
            rule0=Rule0Config(scan_dirs=(), strict_src_dirs=()),
        ),
    )
    suggested = [str(d) for d in (probe.get("suggested_scan_dirs") or ()) if isinstance(d, str) and d.strip()]
    if suggested:
        if "." in suggested and any(d not in (".", "scripts") for d in suggested):
            suggested = [d for d in suggested if d != "."]
        strict_dirs = [d for d in suggested if d != "scripts"] or [suggested[0]]
        return suggested, strict_dirs
    if (repo_root / "scripts").is_dir():
        return ["scripts"], ["scripts"]
    return ["src", "scripts"], ["src"]


def _detect_repo_default_branch(repo_root: Path) -> str:
    """Detect `repo_root`'s actual default branch name, falling back to `'main'` only when undetected."""
    if not (repo_root / ".git").exists():
        return "main"
    rc_sym, sym_ref, _ = run_git(repo_root, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"])
    if rc_sym == 0 and sym_ref:
        clean_sym = sym_ref.removeprefix("origin/").strip()
        if clean_sym and clean_sym != "HEAD":
            return clean_sym

    for ref_prefix in ("refs/remotes/origin", "refs/heads"):
        for cand in ("main", "master", "trunk", "develop"):
            rc_ref, _, _ = run_git(repo_root, ["show-ref", "--verify", "--quiet", f"{ref_prefix}/{cand}"])
            if rc_ref == 0:
                return cand

    rc_head, head_branch, _ = run_git(repo_root, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    if rc_head == 0 and head_branch:
        clean_hb = head_branch.strip()
        ephemeral_prefixes = (
            "feat/", "fix/", "chore/", "docs/", "refactor/", "test/", "ci/", "build/", "hotfix/", "bugfix/", "integrate/",
        )
        if clean_hb and clean_hb != "HEAD" and not clean_hb.startswith(ephemeral_prefixes):
            return clean_hb
    return "main"


def _build_starter_config_dict(
    repo_root: Path,
    *,
    level: int,
    scan_dirs: Sequence[str],
    strict_src_dirs: Sequence[str],
    baseline_report: Dict[str, Any],
) -> Dict[str, Any]:
    rule0_section: Dict[str, Any] = {
        "scan_dirs": list(scan_dirs),
        "strict_src_dirs": list(strict_src_dirs),
        "enforce_dependabot_gate": False,
    }
    suggested_caps = baseline_report.get("suggested_ratchet_caps")
    if isinstance(suggested_caps, dict) and suggested_caps:
        rule0_section["ratchet_caps"] = {str(k): int(v) for k, v in sorted(suggested_caps.items())}
        suggested_clean = baseline_report.get("suggested_locked_clean_paths")
        if isinstance(suggested_clean, list) and suggested_clean:
            rule0_section["locked_clean_paths"] = [str(p) for p in suggested_clean]

    cfg_dict: Dict[str, Any] = {
        "schema_version": "1.0",
        "repo_name": repo_root.name,
        "rule0": rule0_section,
    }
    if level >= 2:
        cfg_dict["spec"] = {"spec_dir": "spec"}
        cfg_dict["ledger"] = {
            "default_ledger_relpath": "experiments/ledger.jsonl",
            "default_markdown_relpath": "experiments/LEDGER.md",
            "provenance_watch_paths": list(scan_dirs),
        }
    if level >= 3:
        cfg_dict["queue"] = {
            "integration_branch": "integrate/train",
            "drift_cap_prs": 10,
        }
        cfg_dict["train"] = {
            "base_branch": "integrate/train",
            "drift_cap_prs": 10,
            "compileall_targets": list(scan_dirs),
        }
        cfg_dict["worktree"] = {
            "protected_branches": [_detect_repo_default_branch(repo_root)],
        }
    return cfg_dict


def _run_init(args: argparse.Namespace) -> int:
    from rule0 import guard

    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    if not root.is_dir():
        print(f"ERROR: Target repository root does not exist: {root}", file=sys.stderr)
        return 2

    selected_harnesses, harness_parse_err = _parse_harness_arg(args.harness, root, default_none=True)
    if harness_parse_err is not None or selected_harnesses is None:
        print(f"ERROR: {harness_parse_err}", file=sys.stderr)
        return 1

    cfg_path = root / CONFIG_RELPATH
    if cfg_path.exists() and not args.force:
        print(
            f"ERROR: {CONFIG_RELPATH} already exists in {root}; "
            "re-run with --force to overwrite or run 'rule0 sync' to refresh materialized assets.",
            file=sys.stderr,
        )
        return 1

    hooks_dir: Optional[Path] = None
    hook_notes: List[str] = []
    if not args.skip_hooks:
        hooks_dir, hook_notes, hook_err = _check_hooks_preflight(root, mode="init")
        if hook_err is not None:
            print(f"ERROR: {hook_err}", file=sys.stderr)
            return 1

    harness_err = _check_harnesses_preflight(
        root,
        harnesses=selected_harnesses,
        mode="init",
        force=args.force,
    )
    if harness_err is not None:
        print(f"ERROR: {harness_err}", file=sys.stderr)
        return 1

    try:
        assets_root = resolve_bundled_assets_root()
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    scan_dirs, strict_src_dirs = _discover_starter_scan_dirs(root)
    probe_cfg = ProjectConfig(
        repo_name=root.name,
        rule0=Rule0Config(
            scan_dirs=tuple(scan_dirs),
            strict_src_dirs=tuple(strict_src_dirs),
            enforce_dependabot_gate=False,
        ),
    )
    baseline_report = guard.build_brownfield_baseline_report(root, config=probe_cfg)
    starter_dict = _build_starter_config_dict(
        root,
        level=args.level,
        scan_dirs=scan_dirs,
        strict_src_dirs=strict_src_dirs,
        baseline_report=baseline_report,
    )

    _atomic_write_text(cfg_path, json.dumps(starter_dict, indent=2) + "\n")
    try:
        load_config(root, config_path=cfg_path, require_config=True)
    except ConfigError as exc:
        print(f"ERROR: Generated {CONFIG_RELPATH} failed validation: {exc}", file=sys.stderr)
        return 1

    try:
        manifest = materialize_assets(
            root,
            level=args.level,
            assets_root=assets_root,
            harnesses=selected_harnesses,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"ERROR: Failed materializing assets: {exc}", file=sys.stderr)
        return 1

    installed_hooks: List[str] = []
    if hooks_dir is not None:
        installed_hooks = _write_managed_hooks(hooks_dir, only_existing_managed=False)

    harness_files: List[str] = []
    harness_notes: List[str] = []
    if selected_harnesses:
        try:
            harness_files, harness_notes = _apply_harnesses(
                root,
                harnesses=selected_harnesses,
                level=args.level,
                mode="init",
                force=args.force,
            )
        except (ValueError, OSError) as exc:
            print(f"ERROR: Failed writing harness adapters: {exc}", file=sys.stderr)
            return 1

    summary: Dict[str, Any] = {
        "repo_root": str(root),
        "version": __version__,
        "level": args.level,
        "config_path": CONFIG_RELPATH,
        "assets_dir": ASSETS_RELDIR,
        "materialized_files": manifest["files"],
        "harnesses": selected_harnesses,
        "harness_files": harness_files,
        "harness_notes": harness_notes,
        "installed_hooks": installed_hooks,
        "hook_notes": hook_notes,
        "baseline_summary": {
            "total_files_scanned": baseline_report["total_files_scanned"],
            "clean_file_count": baseline_report["clean_file_count"],
            "dirty_file_count": baseline_report["dirty_file_count"],
            "suggested_ratchet_caps": baseline_report["suggested_ratchet_caps"],
        },
    }
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"Initialized rule0 {__version__} (Level {args.level}) in {root}: "
            f"wrote {CONFIG_RELPATH} and materialized {len(manifest['files'])} file(s) into {ASSETS_RELDIR}/"
        )
        print(
            f"Baseline: {baseline_report['total_files_scanned']} file(s) scanned "
            f"({baseline_report['clean_file_count']} clean, {baseline_report['dirty_file_count']} with debt)"
        )
        if harness_files:
            print(f"Installed harness adapters ({', '.join(selected_harnesses)}): {', '.join(harness_files)}")
        if installed_hooks:
            print(f"Installed Git hooks: {', '.join(installed_hooks)}")
        for note in [*harness_notes, *hook_notes]:
            print(f"NOTE: {note}")
    return 0


def _read_manifest_state(
    manifest_path: Path,
    explicit_level: Optional[int],
) -> Tuple[Optional[int], List[str], Optional[str]]:
    if manifest_path.is_file():
        try:
            raw_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            err_msg = f"Failed reading/parsing {MANIFEST_RELPATH}: {exc}"
            return None, [], err_msg
        if not isinstance(raw_data, dict):
            return None, [], f"{MANIFEST_RELPATH} must contain a JSON object."
        recorded_level = raw_data.get("level")
        if (
            not isinstance(recorded_level, int)
            or isinstance(recorded_level, bool)
            or recorded_level not in (1, 2, 3)
        ):
            return (
                None,
                [],
                f"{MANIFEST_RELPATH} has invalid 'level' ({recorded_level!r}); expected 1, 2, or 3.",
            )
        recorded_harnesses_raw = raw_data.get("harnesses", [])
        if not isinstance(recorded_harnesses_raw, list) or any(
            not isinstance(h, str) or h not in SUPPORTED_HARNESSES for h in recorded_harnesses_raw
        ):
            return (
                None,
                [],
                f"{MANIFEST_RELPATH} has invalid 'harnesses' ({recorded_harnesses_raw!r}); "
                f"expected list of {', '.join(SUPPORTED_HARNESSES)}.",
            )
        recorded_harnesses = [h for h in SUPPORTED_HARNESSES if h in recorded_harnesses_raw]
        return (explicit_level if explicit_level is not None else recorded_level), recorded_harnesses, None

    if explicit_level is not None:
        return explicit_level, [], None
    return (
        None,
        [],
        f"Missing {MANIFEST_RELPATH}; run 'rule0 init --level 1|2|3' first or pass '--level 1|2|3' explicitly.",
    )




def _run_verify(args: argparse.Namespace) -> int:
    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    if not root.is_dir():
        print(f"ERROR: Target repository root does not exist: {root}", file=sys.stderr)
        return 2
    if args.staged and args.base_ref:
        print("ERROR: --staged and --base-ref are mutually exclusive.", file=sys.stderr)
        return 2
    if args.quiet and args.verbose:
        print("ERROR: --quiet and --verbose are mutually exclusive.", file=sys.stderr)
        return 2

    cfg_path = Path(args.config) if args.config else None
    try:
        result = run_verify(
            root,
            config_path=cfg_path,
            base_ref=args.base_ref,
            staged=bool(args.staged),
            with_tests=bool(args.with_tests),
            use_cache=not bool(args.no_cache),
            capture_test_output=not bool(args.verbose),
        )
    except ConfigError as exc:
        msg = f"[ConfigError] {exc}"
        fail_line = "VERIFY [FAIL]: config=error"
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "repo_root": str(root),
                        "summary": fail_line,
                        "guard": None,
                        "diff": None,
                        "spec": None,
                        "tests": None,
                        "violations": [msg],
                    },
                    indent=2,
                    allow_nan=False,
                )
            )
        else:
            print(fail_line)
            print(f"- {msg}")
        return 1

    if result.get("drift_warning"):
        print(f"WARNING: {result['drift_warning']}", file=sys.stderr)

    json_out = {k: v for k, v in result.items() if k != "drift_warning"}
    if args.json:
        print(json.dumps(json_out, indent=2, allow_nan=False))
        return 0 if result["ok"] else 1

    print(result["summary"])
    if not result["ok"]:
        for violation in result["violations"]:
            print(f"- {violation}")

    tests_block = result["tests"]
    top_slowest = tests_block["top_slowest"]
    budget_failed = bool(tests_block["budget_violations"])
    if top_slowest and (args.verbose or (budget_failed and not args.quiet)):
        print(
            f"Top {len(top_slowest)} slowest ({tests_block['top_n_share_pct']:.1f}% of test time):"
        )
        for row in top_slowest:
            print(f"  {row['duration_seconds']:6.3f}s ({row['share_pct']:4.1f}%)  {row['test_id']}")

    return 0 if result["ok"] else 1


def _run_sync(args: argparse.Namespace) -> int:
    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    if not root.is_dir():
        print(f"ERROR: Target repository root does not exist: {root}", file=sys.stderr)
        return 2

    prior_version = read_recorded_repo_version(root)

    level, recorded_harnesses, level_err = _read_manifest_state(root / MANIFEST_RELPATH, args.level)
    if level_err is not None or level is None:
        print(f"ERROR: {level_err}", file=sys.stderr)
        return 1

    explicit_harnesses, harness_parse_err = _parse_harness_arg(args.harness, root, default_none=False)
    if harness_parse_err is not None:
        print(f"ERROR: {harness_parse_err}", file=sys.stderr)
        return 1
    effective_harnesses = recorded_harnesses if explicit_harnesses is None else explicit_harnesses

    harness_err = _check_harnesses_preflight(
        root,
        harnesses=effective_harnesses,
        mode="sync",
        force=False,
    )
    if harness_err is not None:
        print(f"ERROR: {harness_err}", file=sys.stderr)
        return 1

    upgrade_notes_result: Optional[Dict[str, Any]] = None
    if args.show_upgrade_notes:
        try:
            changelog_path = resolve_changelog_path(root, args.changelog_path, bundled_assets_root_fn=resolve_bundled_assets_root)
            eff_from = (
                args.from_version
                if args.from_version
                else (prior_version if prior_version and prior_version != __version__ else None)
            )
            upgrade_notes_result = extract_upgrade_notes(
                changelog_path,
                from_version=eff_from,
                to_version=None,
            )
        except (FileNotFoundError, ValueError, OSError) as exc:
            print(f"ERROR: Failed extracting upgrade notes: {exc}", file=sys.stderr)
            return 1

    try:
        assets_root = resolve_bundled_assets_root()
        if args.dry_run:
            standards, skills = _resolve_level_assets(assets_root, level)
            preview_files = [f"standards/{s}" for s in standards] + [
                f"skills/{sk}/SKILL.md" for sk in skills
            ]
            manifest = {"files": sorted(preview_files)}
        else:
            manifest = materialize_assets(
                root,
                level=level,
                assets_root=assets_root,
                harnesses=effective_harnesses,
            )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"ERROR: Failed syncing assets: {exc}", file=sys.stderr)
        return 1

    refreshed_hooks: List[str] = []
    hook_notes: List[str] = []
    if not args.skip_hooks:
        hooks_dir, hook_notes, hook_err = _check_hooks_preflight(root, mode="sync")
        if hook_err is not None:
            print(f"ERROR: {hook_err}", file=sys.stderr)
            return 1
        if hooks_dir is not None and not args.dry_run:
            refreshed_hooks = _write_managed_hooks(hooks_dir, only_existing_managed=True)

    harness_files: List[str] = []
    harness_notes: List[str] = []
    if effective_harnesses and not args.dry_run:
        try:
            harness_files, harness_notes = _apply_harnesses(
                root,
                harnesses=effective_harnesses,
                level=level,
                mode="sync",
                force=False,
            )
        except (ValueError, OSError) as exc:
            print(f"ERROR: Failed syncing harness adapters: {exc}", file=sys.stderr)
            return 1

    summary: Dict[str, Any] = {
        "repo_root": str(root),
        "version": __version__,
        "prior_version": prior_version,
        "dry_run": bool(args.dry_run),
        "level": level,
        "assets_dir": ASSETS_RELDIR,
        "materialized_files": manifest["files"],
        "harnesses": effective_harnesses,
        "harness_files": harness_files,
        "harness_notes": harness_notes,
        "refreshed_hooks": refreshed_hooks,
        "hook_notes": hook_notes,
    }
    if upgrade_notes_result is not None:
        summary["upgrade_notes"] = upgrade_notes_result

    if args.json:
        print(json.dumps(summary, indent=2, allow_nan=False))
    else:
        verb = "Would sync" if args.dry_run else "Synced"
        print(
            f"{verb} rule0 {__version__} (Level {level}) in {root}: "
            f"{'previewed' if args.dry_run else 'refreshed'} {len(manifest['files'])} file(s) in {ASSETS_RELDIR}/"
        )
        if harness_files:
            print(f"Refreshed harness adapters ({', '.join(effective_harnesses)}): {', '.join(harness_files)}")
        if refreshed_hooks:
            print(f"Refreshed rule0-managed Git hooks: {', '.join(refreshed_hooks)}")
        for note in [*harness_notes, *hook_notes]:
            print(f"NOTE: {note}")
        if upgrade_notes_result is not None:
            print(f"\n{upgrade_notes_result['markdown']}")
    return 0


def _resolve_quota_audit_path() -> Path:
    rel = Path("adapters") / "antigravity" / "quota_audit.py"
    pkg_cand = importlib.resources.files("rule0").joinpath("_bundled_assets", *rel.parts)
    if pkg_cand.is_file():
        return Path(str(pkg_cand)).resolve()
    checkout_cand = Path(__file__).resolve().parent.parent / rel
    if checkout_cand.is_file():
        return checkout_cand.resolve()
    raise FileNotFoundError(
        "Antigravity quota_audit.py not found in packaged _bundled_assets or source checkout."
    )


def _dispatch_delegated(command: str, rest: Sequence[str]) -> int:
    argv_list = list(rest)
    if command == "guard":
        from rule0 import guard

        return guard.main(argv_list)
    if command == "check":
        from rule0 import guard

        has_action = any(tok in _GUARD_ACTION_FLAGS for tok in argv_list)
        eff_argv = argv_list if has_action else ["--check", *argv_list]
        return guard.main(eff_argv)
    if command == "stats":
        from rule0 import guard

        return guard.stats_main(argv_list)
    if command == "scorecard":
        from rule0 import scorecard

        return scorecard.main(argv_list)
    if command == "test-audit":
        from rule0 import test_audit

        return test_audit.main(argv_list)
    if command in ("review-pack", "pr-receipt"):
        from rule0 import review_pack

        return review_pack.main(argv_list)
    if command == "queue":
        from rule0 import queue

        return queue.main(argv_list)
    if command == "train":
        from rule0 import train

        return train.main(argv_list)
    if command == "worktree":
        from rule0 import worktree

        return worktree.main(argv_list)
    if command == "bootstrap":
        from rule0 import bootstrap

        return bootstrap.main(argv_list)
    if command == "quota-audit":
        try:
            script_path = _resolve_quota_audit_path()
            mod_name = "rule0_antigravity_quota_audit"
            mod = sys.modules.get(mod_name)
            if mod is None or getattr(mod, "__file__", None) != str(script_path):
                spec_obj = importlib.util.spec_from_file_location(mod_name, script_path)
                if spec_obj is None or spec_obj.loader is None:
                    raise ImportError(f"Unable to load quota_audit module from {script_path}")
                mod = importlib.util.module_from_spec(spec_obj)
                sys.modules[mod_name] = mod
                spec_obj.loader.exec_module(mod)
        except (FileNotFoundError, ImportError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        return int(mod.main(argv_list))
    raise ValueError(f"Unknown delegated subcommand: {command!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rule0",
        description="Unified pure-stdlib Rule 0 mechanical guardrails, test audit, PR review pack, and SDLC CLI.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"rule0 {__version__}",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<subcommand>")

    init_parser = subparsers.add_parser(
        "init",
        help="Initialize `.agents/rule0.json`, Option A `.agents/rule0/` assets, and Git hooks",
    )
    init_parser.add_argument("--repo-root", type=str, default=None, help="Target repository root (default: cwd)")
    init_parser.add_argument(
        "--level",
        type=int,
        choices=(1, 2, 3),
        default=1,
        help="Incremental adoption level to materialize (1, 2, or 3; default: 1)",
    )
    init_parser.add_argument(
        "--harness",
        action="append",
        default=None,
        metavar="HARNESS",
        help=(
            "Native harness adapter(s) to generate: auto, none, or comma-separated/repeatable "
            "values from {claude,cursor,codex,antigravity} (default: none)"
        ),
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing `.agents/rule0.json` and non-rule0 harness adapter files",
    )
    init_parser.add_argument(
        "--skip-hooks",
        action="store_true",
        help="Skip installing Git hooks in `.git/hooks/`",
    )
    init_parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")

    sync_parser = subparsers.add_parser(
        "sync",
        help="Refresh version-stamped `.agents/rule0/` assets, harness adapters, and managed Git hooks after upgrading `rule0`",
    )
    sync_parser.add_argument("--repo-root", type=str, default=None, help="Target repository root (default: cwd)")
    sync_parser.add_argument(
        "--level",
        type=int,
        choices=(1, 2, 3),
        default=None,
        help="Optional override adoption level (defaults to `.agents/rule0/MANIFEST.json`)",
    )
    sync_parser.add_argument(
        "--harness",
        action="append",
        default=None,
        metavar="HARNESS",
        help=(
            "Optional override harness adapter(s): auto, none, or comma-separated/repeatable "
            "values from {claude,cursor,codex,antigravity} (defaults to `.agents/rule0/MANIFEST.json`)"
        ),
    )
    sync_parser.add_argument("--skip-hooks", action="store_true", help="Skip refreshing rule0-managed Git hooks")
    sync_parser.add_argument(
        "--show-upgrade-notes", action="store_true", help="Stream CHANGELOG.md and print only intermediate `### Upgrade Notes` sections"
    )
    sync_parser.add_argument(
        "--from-version", type=str, default=None, metavar="X.Y.Z",
        help="Prior SemVer version for `--show-upgrade-notes` (defaults to prior `.agents/rule0/VERSION`)",
    )
    sync_parser.add_argument(
        "--changelog-path", type=str, default=None, metavar="PATH", help="Optional explicit CHANGELOG.md path for `--show-upgrade-notes`"
    )
    sync_parser.add_argument(
        "--dry-run", action="store_true", help="Preview sync targets (and optional `--show-upgrade-notes`) without writing files"
    )
    sync_parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")

    verify_parser = subparsers.add_parser(
        "verify", help="Run token-lean 1-line Level 1/2/3 verification (guard, diff, spec, and test-audit)"
    )
    verify_parser.add_argument("--repo-root", type=str, default=None, help="Target repository root (default: cwd)")
    verify_parser.add_argument("--config", type=str, default=None, help="Explicit path to `.agents/rule0.json`")
    verify_parser.add_argument(
        "--base-ref", type=str, default=None, help="Explicit Git base ref for diff/spec checks (mutually exclusive with --staged)"
    )
    verify_parser.add_argument("--staged", action="store_true", help="Audit staged index diff (`git diff --cached`) instead of working-tree diff")
    verify_parser.add_argument("--with-tests", action="store_true", help="Also run timed `unittest` / JUnit suites and enforce configured timing budgets")
    verify_parser.add_argument("--quiet", action="store_true", help="Concise 1-line green output (`VERIFY [OK]: ...`) and violation-only failure lines")
    verify_parser.add_argument("--verbose", action="store_true", help="Include Top-N slowest test breakdown on `--with-tests` runs without suppressing test stdout")
    verify_parser.add_argument("--no-cache", action="store_true", help="Bypass `rule0_ast_cache.json` for a cold structural AST sweep")
    verify_parser.add_argument("--json", action="store_true", help="Emit deterministic JSON verification summary")

    notes_parser = subparsers.add_parser(
        "upgrade-notes", help="Extract only `### Upgrade Notes` sections from CHANGELOG.md across `<from>..<to>`"
    )
    notes_parser.add_argument("--repo-root", type=str, default=None, help="Target repository root (default: cwd)")
    notes_parser.add_argument(
        "--from-version", type=str, default=None, metavar="X.Y.Z",
        help="Exclusive lower-bound SemVer (defaults to recorded `.agents/rule0/VERSION` or latest entry only)",
    )
    notes_parser.add_argument(
        "--to-version", type=str, default=None, metavar="X.Y.Z", help="Inclusive upper-bound SemVer (defaults to latest release in CHANGELOG.md)"
    )
    notes_parser.add_argument("--changelog-path", type=str, default=None, metavar="PATH", help="Optional explicit path to CHANGELOG.md")
    notes_parser.add_argument("--json", action="store_true", help="Emit deterministic JSON upgrade-notes payload")

    ab_parser = subparsers.add_parser(
        "assurance-brief",
        help="Export a strict allowlist-projected, IP-safe Engineering Assurance Brief (+ installed plugin briefs)",
    )
    ab_parser.add_argument("--repo-root", type=str, default=None, help="Target repository root (default: cwd)")
    ab_parser.add_argument(
        "--redaction-level",
        choices=("public", "partner", "auditor"),
        default="public",
        help="Strict allowlist redaction tier: public (default), partner, or auditor",
    )
    ab_parser.add_argument("--format", choices=("md", "json"), default="md", help="Output format: md (default) or json")
    ab_parser.add_argument("--output", type=str, default=None, metavar="PATH", help="Write brief to PATH instead of stdout")
    ab_parser.add_argument("--allow-dirty", action="store_true", help="Allow generating an uncertified brief on a dirty tree")
    ab_parser.add_argument(
        "--forbid-terms-file",
        type=str,
        default=None,
        metavar="PATH",
        help="Fail closed if any confidential term listed in PATH appears in the rendered brief",
    )
    ab_parser.add_argument("--json", action="store_true", help="Emit deterministic JSON payload")

    for sub_name, sub_help in _DELEGATED_DESCRIPTIONS:
        sub_p = subparsers.add_parser(sub_name, add_help=False, help=sub_help)
        sub_p.add_argument("args", nargs=argparse.REMAINDER)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not raw_argv:
        parser.print_help()
        return 0
    if raw_argv[0] in _EXTRACTED_SDID_SUBCOMMANDS:
        moved_cmd = raw_argv[0]
        print(
            f"ERROR: `rule0 {moved_cmd}` moved to the standalone `rule0-sdid` package ({_SDID_REPO_URL}) in rule0 v1.0.0.\n"  # rule0-version-exempt
            'Install `rule0-sdid` (`pip install "rule0[sdid]"` or `pip install rule0-sdid`, or attach `.sdid` submodule with '
            f'`rule0.plugin_modules: [".sdid/sdid/rule0_plugin.py"]`) and run `sdid {moved_cmd} ...` instead.\n'
            "See CHANGELOG.md (`## 1.0.0` -> `### Upgrade Notes`) for complete migration instructions.",
            file=sys.stderr,
        )
        return 2
    if raw_argv[0] in _DELEGATED_NAMES:
        return _dispatch_delegated(raw_argv[0], raw_argv[1:])

    args = parser.parse_args(raw_argv)
    if args.command == "init":
        return _run_init(args)
    if args.command == "sync":
        return _run_sync(args)
    if args.command == "verify":
        return _run_verify(args)
    if args.command == "upgrade-notes":
        return run_upgrade_notes_cli(args, bundled_assets_root_fn=resolve_bundled_assets_root)
    if args.command == "assurance-brief":
        from rule0._cli_assurance import run_assurance_brief_cli

        return run_assurance_brief_cli(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
