"""IP-Safe Engineering Assurance Brief (`rule0 assurance-brief`, `DEC-022`, `#231`).

Pure Python standard library (`0s` startup). Emits strict allowlist-projected engineering
guardrail, test-hygiene, and air-gap assurance telemetry — zero source code, zero file paths
or `rule0-ok` comments at `public`/`partner` tiers — and composes optional `Rule0Plugin`
sections (such as `rule0-sdid`'s Requirements Assurance Brief) via `Rule0Plugin.on_assurance_brief()`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0 import __version__ as RULE0_VERSION
from rule0._guard_advise import collect_ast_category_findings
from rule0.config import ProjectConfig, load_config
from rule0.guard import audit_repo_rule0_invariants
from rule0.plugins import run_plugin_assurance_brief
from rule0.test_audit import audit_test_files_static

ASSURANCE_SCHEMA_VERSION = "1.0"
VALID_REDACTION_LEVELS: Tuple[str, ...] = ("public", "partner", "auditor")
VALID_ASSURANCE_FORMATS: Tuple[str, ...] = ("md", "json")


def _load_forbid_terms(root: Path, terms_file: Optional[Path | str]) -> List[str]:
    if terms_file is None or not str(terms_file).strip():
        return []
    raw_p = Path(terms_file)
    path = raw_p.resolve() if raw_p.is_absolute() else (root / raw_p).resolve()
    if not path.is_file():
        raise ValueError(f"[AssuranceLeakGuard] --forbid-terms-file does not exist: {terms_file!r}")
    terms: List[str] = []
    seen: Set[str] = set()
    for ln in path.read_text(encoding="utf-8").splitlines():
        clean = ln.strip()
        if not clean or clean.startswith("#"):
            continue
        if clean.lower() not in seen:
            seen.add(clean.lower())
            terms.append(clean)
    return terms


def _git_working_tree_status(root: Path) -> Tuple[bool, bool, Optional[str]]:
    """Return `(is_git_repo, is_dirty, commit_sha)` without leaking paths."""
    if not (root / ".git").exists():
        return False, False, None
    try:
        st = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        dirty = bool(st.stdout.strip()) if st.returncode == 0 else False
    except (OSError, subprocess.SubprocessError):
        dirty = False
    commit_sha: Optional[str] = None
    try:
        rev = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
        if rev.returncode == 0 and re.match(r"^[0-9a-f]{40}$", rev.stdout.strip().lower()):
            commit_sha = rev.stdout.strip().lower()
    except (OSError, subprocess.SubprocessError):
        commit_sha = None
    return True, dirty, commit_sha


def _has_git_hooks(root: Path) -> bool:
    configured_hooks = False
    try:
        hp = subprocess.run(
            ["git", "-C", str(root), "config", "--get", "core.hooksPath"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        configured_hooks = hp.returncode == 0 and bool(hp.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        configured_hooks = False
    if configured_hooks:
        return True
    hooks_dir = root / ".git" / "hooks"
    return (hooks_dir / "pre-commit").is_file() or (hooks_dir / "pre-push").is_file()


def audit_engineering_brief_for_leaks(
    rendered_texts: Sequence[str],
    *,
    repo_root: Path,
    scanned_relpaths: Sequence[str],
    forbid_terms: Sequence[str] = (),
) -> List[str]:
    """Fail closed with `[AssuranceLeakGuard]` if repo paths, filenames, or forbidden terms leak."""
    needles: List[Tuple[str, str]] = [("repo_root_path", str(repo_root.resolve()))]
    for term in forbid_terms:
        needles.append(("forbid_term", term))
    for rel in scanned_relpaths:
        clean = str(rel or "").strip()
        if clean:
            needles.append(("source_path", clean))

    violations: List[str] = []
    seen: Set[Tuple[str, str]] = set()
    for text in rendered_texts:
        low = text.lower()
        for category, needle in needles:
            low_n = needle.lower()
            if not low_n:
                continue
            if low_n in low and (category, low_n) not in seen:
                seen.add((category, low_n))
                preview = needle if len(needle) <= 40 else (needle[:37] + "...")
                violations.append(
                    f"[AssuranceLeakGuard] Blocked IP leak ({category}): prohibited token {preview!r} detected in rendered brief"
                )
    return violations


def build_engineering_assurance_brief(
    repo_root: Path,
    *,
    redaction_level: str = "public",
    allow_dirty: bool = False,
    forbid_terms: Sequence[str] = (),
    config: Optional[ProjectConfig] = None,
) -> Dict[str, Any]:
    """Build an allowlist-projected, IP-safe Engineering Assurance Brief (+ composed plugin briefs)."""
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    if redaction_level not in VALID_REDACTION_LEVELS:
        return {
            "ok": False,
            "errors": [
                f"[AssuranceBrief] Invalid redaction_level {redaction_level!r}; "
                f"expected one of {VALID_REDACTION_LEVELS}"
            ],
        }

    is_git_repo, dirty, commit_sha = _git_working_tree_status(root)
    if dirty and not allow_dirty:
        return {
            "ok": False,
            "errors": [
                "[AssuranceDirtyTree] Refusing to certify engineering assurance brief on a dirty working tree. "
                "Commit/stash changes or pass --allow-dirty."
            ],
        }

    # 1. Core Rule 0 structural guard & AST hygiene counts (zero file paths or code excerpts)
    guard_violations = audit_repo_rule0_invariants(root, config=cfg, use_cache=True)
    syntax_viols, by_category, scanned_rels = collect_ast_category_findings(root, cfg, use_cache=True)
    dirty_files: Set[str] = set()
    for items in by_category.values():
        for rel_p, _ln, _msg in items:
            dirty_files.add(rel_p)
    clean_file_count = max(0, len(scanned_rels) - len(dirty_files))

    # 2. Static test hygiene & test-file discovery counts
    existing_test_dirs = [d for d in cfg.test_audit.test_dirs if (root / d).is_dir()]
    test_file_count = 0
    skip_set = set(cfg.rule0.skip_dirs)
    for rel_dir in existing_test_dirs:
        base = (root / rel_dir).resolve()
        for cur_root, dirs, files in os.walk(base):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(d for d in dirs if d not in skip_set and not (cur_dir / d).is_symlink())
            for fname in files:
                if fname.endswith(".py") and fname != "__init__.py":
                    test_file_count += 1
    static_test_violations = (
        audit_test_files_static(
            root,
            test_dirs=existing_test_dirs,
            skip_dirs=cfg.rule0.skip_dirs,
            check_sleep_calls=cfg.test_audit.check_sleep_calls,
            max_sleep_seconds=cfg.test_audit.max_sleep_seconds,
            max_subprocesses_per_test=cfg.test_audit.max_subprocesses_per_test,
        )
        if existing_test_dirs
        else []
    )

    # 3. Governance & CI posture (booleans & counts only)
    workflows_dir = root / ".github" / "workflows"
    has_ci = workflows_dir.is_dir() and any(workflows_dir.glob("*.y*ml"))
    has_hooks = _has_git_hooks(root)

    # 4. Compose optional Rule0Plugin assurance briefs (e.g. rule0-sdid)
    plugin_raw = run_plugin_assurance_brief(
        root,
        cfg,
        redaction_level=redaction_level,
        allow_dirty=allow_dirty,
        forbid_terms=forbid_terms,
    )
    plugin_sections: Dict[str, Any] = {}
    plugin_markdowns: Dict[str, str] = {}
    plugin_errors: List[str] = []
    for pname, pres in sorted(plugin_raw.items()):
        if not pres.get("ok", False):
            plugin_errors.extend(str(e) for e in (pres.get("errors") or [f"[AssuranceBrief] Plugin {pname!r} failed"]))
        else:
            if isinstance(pres.get("brief"), dict):
                plugin_sections[pname] = pres["brief"]
            if isinstance(pres.get("markdown"), str) and pres["markdown"].strip():
                plugin_markdowns[pname] = pres["markdown"].strip()

    if plugin_errors:
        return {"ok": False, "errors": plugin_errors}

    crypto_binding: Dict[str, Any] = {}
    if redaction_level in ("partner", "auditor") and commit_sha is not None:
        crypto_binding["git_commit_sha"] = commit_sha
    for pname, pbrief in sorted(plugin_sections.items()):
        pcb = pbrief.get("cryptographic_binding")
        if isinstance(pcb, dict) and pcb.get("spec_tree_sha256"):
            crypto_binding[f"{pname}_spec_tree_sha256"] = pcb["spec_tree_sha256"]

    brief: Dict[str, Any] = {
        "schema_version": ASSURANCE_SCHEMA_VERSION,
        "redaction_level": redaction_level,
        "certified": bool(is_git_repo and not dirty),
        "dirty": dirty,
        "rule0_version": RULE0_VERSION,
        "cryptographic_binding": crypto_binding,
        "engineering_guardrails": {
            "guard_clean": len(guard_violations) == 0,
            "guard_violation_count": len(guard_violations),
            "syntax_error_count": len(syntax_viols),
            "scanned_module_count": len(scanned_rels),
            "clean_module_count": clean_file_count,
            "locked_clean_path_count": len(cfg.rule0.locked_clean_paths),
            "active_ratchet_category_count": len(cfg.rule0.ratchet_caps),
            "check_broad_except": bool(cfg.rule0.check_broad_except),
            "check_data_swallowers": bool(cfg.rule0.check_data_swallowers),
            "check_auto_defaults": bool(cfg.rule0.check_auto_defaults),
            "check_subprocess_timeout": bool(cfg.rule0.check_subprocess_timeout),
        },
        "test_hygiene": {
            "test_file_count": test_file_count,
            "static_hygiene_clean": len(static_test_violations) == 0,
            "static_violation_count": len(static_test_violations),
            "max_total_seconds": cfg.test_audit.max_total_seconds,
            "max_test_seconds": cfg.test_audit.max_test_seconds,
            "check_sleep_calls": bool(cfg.test_audit.check_sleep_calls),
        },
        "governance_and_airgap": {
            "runtime_airgap_enforced": bool(cfg.rule0.check_runtime_airgap),
            "dockerignore_airgap_enforced": bool(cfg.rule0.check_dockerignore_airgap),
            "pr_integration_guard_enforced": bool(cfg.rule0.enforce_pr_integration_guard),
            "git_hooks_configured": has_hooks,
            "ci_workflows_present": has_ci,
            "extra_check_commands_count": len(cfg.rule0.extra_check_commands),
        },
    }
    if plugin_sections:
        brief["plugins"] = plugin_sections

    rendered_json = json.dumps(brief, indent=2, sort_keys=True, ensure_ascii=False)
    rendered_md = render_engineering_assurance_markdown(brief, plugin_markdowns=plugin_markdowns)

    leak_errors = audit_engineering_brief_for_leaks(
        [rendered_json, rendered_md],
        repo_root=root,
        scanned_relpaths=scanned_rels,
        forbid_terms=forbid_terms,
    )
    if leak_errors:
        return {"ok": False, "errors": leak_errors}

    return {
        "ok": True,
        "errors": [],
        "brief": brief,
        "markdown": rendered_md,
        "json_text": rendered_json + "\n",
    }


def render_engineering_assurance_markdown(
    brief: Mapping[str, Any],
    *,
    plugin_markdowns: Optional[Mapping[str, str]] = None,
) -> str:
    """Deterministically render an IP-safe Engineering Assurance Brief (+ plugin sections)."""
    eng = brief.get("engineering_guardrails") or {}
    tst = brief.get("test_hygiene") or {}
    gov = brief.get("governance_and_airgap") or {}
    cb = brief.get("cryptographic_binding") or {}
    cert_label = "CERTIFIED (clean tree)" if brief.get("certified") else "UNCERTIFIED (dirty or non-git tree)"

    lines: List[str] = [
        "# Engineering Assurance Brief (IP-Safe)",
        "",
        f"- **Redaction Level:** `{brief.get('redaction_level', 'public')}` *(strict allowlist projection — zero source code, paths, or private internals)*",
        f"- **Certification Status:** `{cert_label}`",
        f"- **Generated by:** `rule0` `{brief.get('rule0_version', '')}`",
    ]
    for k, v in sorted(cb.items()):
        lines.append(f"- **Binding (`{k}`):** `{v}`")

    lines.extend(
        [
            "",
            "## Engineering Code Guardrails (`rule0`)",
            "",
            "| Control | Posture |",
            "| :--- | :--- |",
            f"| Mechanical AST & Structural Guard | `{'PASS' if eng.get('guard_clean') else 'FAIL'}` (`{eng.get('guard_violation_count', 0)}` violations across `{eng.get('scanned_module_count', 0)}` modules; `{eng.get('clean_module_count', 0)}` clean) |",
            f"| Brownfield Ratchets & Locked Paths | `{eng.get('locked_clean_path_count', 0)}` locked clean path(s), `{eng.get('active_ratchet_category_count', 0)}` active ratchet category(ies) |",
            f"| Test Suite Static Hygiene | `{'PASS' if tst.get('static_hygiene_clean') else 'FAIL'}` (`{tst.get('static_violation_count', 0)}` violations across `{tst.get('test_file_count', 0)}` test files; budget `{tst.get('max_total_seconds')}s` total / `{tst.get('max_test_seconds')}s` per test) |",
            f"| Dev-Governance Air-Gap & Enforcement | runtime_airgap=`{gov.get('runtime_airgap_enforced')}`, dockerignore_airgap=`{gov.get('dockerignore_airgap_enforced')}`, git_hooks=`{gov.get('git_hooks_configured')}`, ci=`{gov.get('ci_workflows_present')}` |",
        ]
    )

    if plugin_markdowns:
        for pname, pmd in sorted(plugin_markdowns.items()):
            lines.extend(["", "---", "", f"<!-- plugin:{pname} -->", pmd])

    return "\n".join(lines).rstrip() + "\n"


def run_assurance_brief_cli(args: Any) -> int:
    root = Path(args.repo_root).resolve() if getattr(args, "repo_root", None) else Path.cwd().resolve()
    try:
        forbid_terms = _load_forbid_terms(root, getattr(args, "forbid_terms_file", None))
    except ValueError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
        else:
            print(f"ERROR: {exc}")
        return 1

    res = build_engineering_assurance_brief(
        root,
        redaction_level=getattr(args, "redaction_level", "public"),
        allow_dirty=bool(getattr(args, "allow_dirty", False)),
        forbid_terms=forbid_terms,
    )
    if not res["ok"]:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "errors": res["errors"]}, indent=2))
        else:
            for err in res["errors"]:
                print(f"ERROR: {err}")
        return 1

    use_json = bool(getattr(args, "json", False)) or getattr(args, "format", "md") == "json"
    out_arg = getattr(args, "output", None)
    if out_arg:
        raw_out = Path(out_arg)
        out_path = raw_out.resolve() if raw_out.is_absolute() else (root / raw_out).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(res["json_text"] if use_json else res["markdown"], encoding="utf-8")
        if getattr(args, "json", False):
            print(json.dumps({"ok": True, "output": str(out_arg), "brief": res["brief"]}, indent=2))
        else:
            print(f"OK: Wrote IP-safe assurance brief ({res['brief']['redaction_level']}) to {out_arg}")
        return 0

    print(res["json_text"].rstrip() if use_json else res["markdown"].rstrip())
    return 0
