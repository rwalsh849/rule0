"""Unified top-level `rule0` CLI entrypoint and Option A asset materializer (pure stdlib).

Provides:
  - `rule0 --help` / `rule0 --version`
  - `rule0 verify` single-command token-lean Level 1/2/3 verification (`VERIFY [OK]` / `VERIFY [FAIL]`)
  - `rule0 upgrade-notes` and `rule0 sync --show-upgrade-notes` surgical `### Upgrade Notes` extraction
  - Zero-duplication subcommand dispatch to core `rule0` CLIs (`guard`/`check`, `stats`,
    `scorecard`, `test-audit`, `review-pack`/`pr-receipt`) with clear migration errors for
    companion CLIs moved to `rule0-sdid` and `rule0-poweruser`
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
ANTIGRAVITY_HOOKS_RELPATH = ".agents/hooks.json"
ANTIGRAVITY_SKILLS_RELPATH = ".agents/skills.json"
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
_EXTRACTED_POWERUSER_SUBCOMMANDS: frozenset[str] = frozenset(
    {"queue", "train", "worktree", "bootstrap", "quota-audit"}
)
_POWERUSER_REPO_URL = "https://github.com/rwalsh849/rule0-poweruser"

_DELEGATED_DESCRIPTIONS: Tuple[Tuple[str, str], ...] = (
    ("guard", "Run Rule 0 AST/diff guard, baseline report, advise, or lifecycle hooks"),
    ("check", "Alias for `rule0 guard` (defaults to --check when no guard action flag is given)"),
    ("stats", "Show read-only local friction telemetry report (DEC-010)"),
    ("scorecard", "Compute read-only single-repo engineering goodness scorecard (FSA, 3d/7d/14d survival, lead time, canaries)"),
    ("record-incident", "Append a validated S5 production-escape / deploy-rollback record to scorecard.incident_log_path"),
    ("test-audit", "Audit unit-test timing budgets, JUnit XML reports, and static anti-patterns"),
    ("review-pack", "Assemble or verify commit-bound PR review receipts (DEC-012)"),
    ("pr-receipt", "Alias for `rule0 review-pack` (commit-bound PR review receipt & risk routing)"),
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



from rule0._cli_harnesses import (
    apply_harnesses as _apply_harnesses,
    check_harnesses_preflight as _check_harnesses_preflight,
    check_hooks_preflight as _check_hooks_preflight,
    detect_harnesses as detect_harnesses,
    is_rule0_managed_hook as _is_rule0_managed_hook,
    parse_harness_arg as _parse_harness_arg,
    render_managed_hook as _render_managed_hook,  # noqa: F401
    write_managed_hooks as _write_managed_hooks,
)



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
        }
        cfg_dict["train"] = {
            "base_branch": "integrate/train",
        }
        cfg_dict["worktree"] = {
            "protected_branches": [_detect_repo_default_branch(repo_root)],
        }
        cfg_dict["plugins"] = {
            "poweruser": {
                "queue": {"drift_cap_prs": 10},
                "train": {
                    "drift_cap_prs": 10,
                    "compileall_targets": list(scan_dirs),
                },
            }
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
    if args.staged and args.mutate_diff:
        print("ERROR: --staged and --mutate-diff are mutually exclusive (mutation testing diffs against a Git base ref).", file=sys.stderr)
        return 2
    if not args.mutate_diff and (
        args.min_mutation_score is not None or args.max_mutants is not None or args.mutation_test_cmd is not None
    ):
        print("ERROR: --min-mutation-score, --max-mutants, and --mutation-test-cmd require --mutate-diff.", file=sys.stderr)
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
            mutate_diff=bool(args.mutate_diff),
            min_mutation_score=args.min_mutation_score,
            max_mutants=args.max_mutants,
            mutation_test_cmd=args.mutation_test_cmd,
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
    if args.install_hooks and args.skip_hooks:
        print("ERROR: --install-hooks and --skip-hooks are mutually exclusive.", file=sys.stderr)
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

    hooks_dir: Optional[Path] = None
    hook_notes: List[str] = []
    if not args.skip_hooks:
        preflight_mode = "init" if args.install_hooks else "sync"
        hooks_dir, hook_notes, hook_err = _check_hooks_preflight(root, mode=preflight_mode)
        if hook_err is not None:
            print(f"ERROR: {hook_err}", file=sys.stderr)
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

    installed_hooks: List[str] = []
    refreshed_hooks: List[str] = []
    if hooks_dir is not None:
        existing_managed = {
            hook_name
            for hook_name in ("pre-commit", "pre-push")
            if _is_rule0_managed_hook(hooks_dir / hook_name)
        }
        if args.dry_run:
            if args.install_hooks:
                installed_hooks = [
                    hook_name for hook_name in ("pre-commit", "pre-push") if hook_name not in existing_managed
                ]
                refreshed_hooks = [
                    hook_name for hook_name in ("pre-commit", "pre-push") if hook_name in existing_managed
                ]
        else:
            written_hooks = _write_managed_hooks(hooks_dir, only_existing_managed=not args.install_hooks)
            if args.install_hooks:
                installed_hooks = [hook_name for hook_name in written_hooks if hook_name not in existing_managed]
                refreshed_hooks = [hook_name for hook_name in written_hooks if hook_name in existing_managed]
            else:
                refreshed_hooks = written_hooks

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
        "installed_hooks": installed_hooks,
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
        if installed_hooks:
            install_verb = "Would install" if args.dry_run else "Installed"
            print(f"{install_verb} rule0-managed Git hooks: {', '.join(installed_hooks)}")
        if refreshed_hooks:
            refresh_verb = "Would refresh" if args.dry_run else "Refreshed"
            print(f"{refresh_verb} rule0-managed Git hooks: {', '.join(refreshed_hooks)}")
        for note in [*harness_notes, *hook_notes]:
            print(f"NOTE: {note}")
        if upgrade_notes_result is not None:
            print(f"\n{upgrade_notes_result['markdown']}")
    return 0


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
    if command == "record-incident":
        from rule0 import scorecard

        if any(tok in ("-h", "--help") for tok in argv_list):
            return scorecard.main(argv_list)
        return scorecard.main(["--record-incident", *argv_list])
    if command == "test-audit":
        from rule0 import test_audit

        return test_audit.main(argv_list)
    if command in ("review-pack", "pr-receipt"):
        from rule0 import review_pack

        return review_pack.main(argv_list)
    raise ValueError(f"Unknown delegated subcommand: {command!r}")


def _run_select_tests(args: argparse.Namespace) -> int:
    from rule0._guard_test_selection import select_affected_test_files
    from rule0.guard import resolve_diff_base_ref

    root = Path(args.repo_root).resolve() if args.repo_root else Path.cwd().resolve()
    if not root.is_dir():
        print(f"ERROR: Target repository root does not exist: {root}", file=sys.stderr)
        return 2
    try:
        cfg = load_config(root, config_path=Path(args.config) if args.config else None)
    except (ConfigError, FileNotFoundError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    raw_base = str(args.base_ref).strip() if args.base_ref else None
    if not raw_base:
        try:
            raw_base = resolve_diff_base_ref(root, default_branch=cfg.worktree.default_branch)
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        if not raw_base:
            print("ERROR: Unable to resolve default base ref; pass --base-ref <ref>.", file=sys.stderr)
            return 2

    eff_test_dirs = tuple(args.test_dir) if args.test_dir else None
    try:
        report = select_affected_test_files(
            root,
            base_ref=raw_base,
            test_dirs=eff_test_dirs,
            pattern=args.pattern,
            config=cfg,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    if args.paths_only:
        for tf_rel in report["selected_test_files"]:
            print(tf_rel)
        return 0

    fb_note = (
        f" [FALLBACK FULL SUITE: {report['fallback_reason']}]"
        if report["fallback_full_suite"]
        else ""
    )
    print(
        f"AFFECTED TESTS: {len(report['selected_test_files'])}/{report['total_test_files']} "
        f"test file(s) selected against {report['base_ref']}{fb_note}"
    )
    reasons_map = report.get("selection_reasons") or {}
    for tf_rel in report["selected_test_files"]:
        tf_reasons = reasons_map.get(tf_rel) or ()
        suffix = f" ({', '.join(tf_reasons)})" if tf_reasons else ""
        print(f"  - {tf_rel}{suffix}")
    return 0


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
        help="Incremental adoption level to materialize (1, 2, or 3; Level 3 pairs with companion `rule0-poweruser`; default: 1)",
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
    sync_parser.add_argument(
        "--install-hooks",
        action="store_true",
        help="Install missing rule0-managed Git hooks (`pre-commit`, `pre-push`) with fail-closed preflight without touching `.agents/rule0.json`",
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
    verify_parser.add_argument("--mutate-diff", action="store_true", help="Run diff-scoped AST micro-mutation testing on changed strict_src_dirs lines")
    verify_parser.add_argument("--min-mutation-score", type=float, default=None, help="Fail --mutate-diff when kill ratio is strictly below threshold (0.0..1.0)")
    verify_parser.add_argument("--max-mutants", type=int, default=None, help="Maximum diff-scoped mutants to evaluate with --mutate-diff")
    verify_parser.add_argument("--mutation-test-cmd", type=str, default=None, help="Explicit test command for --mutate-diff")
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

    st_parser = subparsers.add_parser(
        "select-tests",
        help="Select affected test files for a Git diff (Python AST reverse-imports + non-Python config/asset refs)",
    )
    st_parser.add_argument("--repo-root", type=str, default=None, help="Target repository root (default: cwd)")
    st_parser.add_argument("--config", type=str, default=None, help="Explicit path to `.agents/rule0.json`")
    st_parser.add_argument(
        "--base-ref",
        type=str,
        default=None,
        help="Git base ref to diff against (defaults to configured default branch or HEAD)",
    )
    st_parser.add_argument(
        "--test-dir",
        action="append",
        default=None,
        metavar="DIR",
        help="Test directory to scan (repeatable; defaults to `test_audit.test_dirs`)",
    )
    st_parser.add_argument(
        "--pattern",
        type=str,
        default=None,
        help="Test filename glob pattern (defaults to `test_audit.unittest_pattern`)",
    )
    st_parser.add_argument(
        "--paths-only",
        action="store_true",
        help="Print only selected test file paths (one per line) for scripting / pytest invocations",
    )
    st_parser.add_argument("--json", action="store_true", help="Emit deterministic JSON payload")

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
    if raw_argv[0] in _EXTRACTED_POWERUSER_SUBCOMMANDS:
        moved_cmd = raw_argv[0]
        print(
            f"ERROR: `rule0 {moved_cmd}` moved to the standalone `rule0-poweruser` package ({_POWERUSER_REPO_URL}).\n"
            'Install `rule0-poweruser` (`pip install "rule0[poweruser]"` or `pip install rule0-poweruser`) '
            f"and run `poweruser {moved_cmd} ...` instead.",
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
    if args.command == "select-tests":
        return _run_select_tests(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
