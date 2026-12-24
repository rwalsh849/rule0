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
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rule0 import __version__ as RULE0_VERSION
from rule0._guard_advise import collect_ast_category_findings
from rule0.config import ConfigError, ProjectConfig, load_config
from rule0.guard import audit_repo_rule0_invariants
from rule0.plugins import PluginLoadError, run_plugin_assurance_brief
from rule0.test_audit import audit_test_files_static

ASSURANCE_SCHEMA_VERSION = "1.0"
VALID_REDACTION_LEVELS: Tuple[str, ...] = ("public", "partner", "auditor")
VALID_ASSURANCE_FORMATS: Tuple[str, ...] = ("md", "json")

_SYNTAX_VIOL_RE = re.compile(r"^\[SyntaxError\]\s+([^:]+):")


def _load_forbid_terms(root: Path, terms_file: Optional[Path | str]) -> List[str]:
    if terms_file is None:
        return []
    raw_str = str(terms_file).strip()
    if not raw_str:
        raise ValueError("[AssuranceLeakGuard] --forbid-terms-file must be a non-empty file path")
    raw_p = Path(raw_str)
    path = raw_p.resolve() if raw_p.is_absolute() else (root / raw_p).resolve()
    if not path.is_file():
        raise ValueError(f"[AssuranceLeakGuard] --forbid-terms-file does not exist: {terms_file!r}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"[AssuranceLeakGuard] Failed reading --forbid-terms-file {terms_file!r}: {exc}") from exc
    terms: List[str] = []
    seen: Set[str] = set()
    for ln in raw_text.splitlines():
        clean = ln.strip()
        if not clean or clean.startswith("#"):
            continue
        if clean.lower() not in seen:
            seen.add(clean.lower())
            terms.append(clean)
    return terms


def _write_output_atomic(root: Path, output_arg: str | Path, content: str) -> Path:
    raw_str = str(output_arg).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError("[AssuranceBrief] --output must be a non-empty file path")
    raw_p = Path(raw_str)
    target = raw_p if raw_p.is_absolute() else (root / raw_p)
    if target.is_symlink():
        raise ValueError(f"[AssuranceBrief] Refusing to overwrite symlink --output path: {output_arg!r}")
    if target.exists() and target.is_dir():
        raise ValueError(f"[AssuranceBrief] --output path is a directory, not a file: {output_arg!r}")
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(parent),
            prefix=".rule0_assurance_",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        if target.is_symlink():
            raise ValueError(f"[AssuranceBrief] Refusing to overwrite symlink --output path: {output_arg!r}")
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    except OSError as exc:
        raise ValueError(f"[AssuranceBrief] Failed writing --output {output_arg!r}: {exc}") from exc
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()
    return target


def _git_working_tree_status(root: Path) -> Tuple[bool, bool, bool, Optional[str], Optional[str]]:
    """Return `(is_git_repo, dirty, clean_verified, commit_sha, git_error)` fail-closed."""
    if not (root / ".git").exists():
        return False, False, False, None, None
    try:
        st = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return True, True, False, None, f"git status failed: {exc}"
    if st.returncode != 0:
        detail = st.stderr.strip() or st.stdout.strip() or f"exit {st.returncode}"
        return True, True, False, None, f"git status failed: {detail}"
    dirty = bool(st.stdout.strip())

    try:
        rev = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD^{commit}"],
            capture_output=True,
            text=True,
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return True, dirty, True, None, f"git rev-parse HEAD failed: {exc}"
    if rev.returncode != 0 or not re.match(r"^[0-9a-f]{40}$", rev.stdout.strip().lower()):
        detail = rev.stderr.strip() or rev.stdout.strip() or "invalid HEAD commit"
        return True, dirty, True, None, f"git rev-parse HEAD failed: {detail}"
    return True, dirty, True, rev.stdout.strip().lower(), None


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

    git_common: Optional[Path] = None
    try:
        cg = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if cg.returncode == 0 and cg.stdout.strip():
            raw_cg = Path(cg.stdout.strip())
            git_common = raw_cg if raw_cg.is_absolute() else (root / raw_cg).resolve()
    except (OSError, subprocess.SubprocessError):
        git_common = None

    hooks_dir = (git_common / "hooks") if git_common is not None else (root / ".git" / "hooks")
    return (hooks_dir / "pre-commit").is_file() or (hooks_dir / "pre-push").is_file()


def _is_confined_to_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def audit_engineering_brief_for_leaks(
    rendered_texts: Sequence[str],
    *,
    repo_root: Path,
    scanned_relpaths: Sequence[str],
    forbid_terms: Sequence[str] = (),
    extra_sensitive_paths: Sequence[str] = (),
    repo_name: Optional[str] = None,
) -> List[str]:
    """Fail closed with `[AssuranceLeakGuard]` if repo paths, filenames, or forbidden terms leak."""
    needles: List[Tuple[str, str]] = [("repo_root_path", str(repo_root.resolve()))]
    for term in forbid_terms:
        needles.append(("forbid_term", term))
    if repo_name:
        rn = str(repo_name).strip()
        if len(rn) >= 4 and rn.lower() not in {"rule0", "brief", "public", "partner", "auditor"}:
            needles.append(("repo_name", rn))
    for rel in list(scanned_relpaths) + list(extra_sensitive_paths):
        clean = str(rel or "").strip()
        if clean:
            needles.append(("source_path", clean))
            base_name = Path(clean).name
            if base_name.endswith(".py") and len(base_name) >= 7:
                needles.append(("source_filename", base_name))

    violations: List[str] = []
    seen: Set[Tuple[str, str]] = set()
    forbid_idx = 0
    for text in rendered_texts:
        low = text.lower()
        for category, needle in needles:
            low_n = needle.lower()
            if not low_n:
                continue
            if category == "repo_name" and len(low_n) < 12:
                matched = bool(re.search(rf"(?<![a-z0-9_]){re.escape(low_n)}(?![a-z0-9_])", low))
            else:
                matched = low_n in low
            if matched and (category, low_n) not in seen:
                seen.add((category, low_n))
                if category == "forbid_term":
                    forbid_idx += 1
                    violations.append(
                        f"[AssuranceLeakGuard] Blocked IP leak (forbid_term): prohibited caller term #{forbid_idx} detected in rendered brief (redacted from log)"
                    )
                else:
                    violations.append(
                        f"[AssuranceLeakGuard] Blocked IP leak ({category}): prohibited repository path or identifier detected in rendered brief"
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
    if not root.is_dir():
        return {"ok": False, "errors": [f"[AssuranceBrief] Repository root does not exist: {repo_root!r}"]}
    try:
        cfg = config if config is not None else load_config(root)
    except ConfigError as exc:
        return {"ok": False, "errors": [f"[AssuranceConfig] {exc}"]}

    if redaction_level not in VALID_REDACTION_LEVELS:
        return {
            "ok": False,
            "errors": [
                f"[AssuranceBrief] Invalid redaction_level {redaction_level!r}; "
                f"expected one of {VALID_REDACTION_LEVELS}"
            ],
        }

    is_git_repo, dirty, clean_verified, commit_sha, git_err = _git_working_tree_status(root)
    if git_err is not None and not allow_dirty:
        return {"ok": False, "errors": [f"[AssuranceDirtyTree] {git_err}"]}
    if dirty and not allow_dirty:
        return {
            "ok": False,
            "errors": [
                "[AssuranceDirtyTree] Refusing to certify engineering assurance brief on a dirty working tree. "
                "Commit/stash changes or pass --allow-dirty."
            ],
        }

    # 1. Core Rule 0 structural guard & AST hygiene counts (zero file paths or code excerpts)
    try:
        guard_violations = audit_repo_rule0_invariants(root, config=cfg, use_cache=True)
        syntax_viols, by_category, scanned_rels = collect_ast_category_findings(root, cfg, use_cache=True)
    except (ConfigError, PluginLoadError, OSError) as exc:
        return {"ok": False, "errors": [f"[AssuranceBrief] {exc}"]}

    dirty_files: Set[str] = set()
    for items in by_category.values():
        for rel_p, _msg in items:
            dirty_files.add(rel_p)
    for sv in syntax_viols:
        m = _SYNTAX_VIOL_RE.match(sv)
        if m:
            dirty_files.add(m.group(1))
    clean_file_count = max(0, len(scanned_rels) - len(dirty_files))

    # 2. Static test hygiene & confined test-file discovery counts
    existing_test_dirs: List[str] = []
    test_relpaths: List[str] = []
    skip_set = set(cfg.rule0.skip_dirs)
    for rel_dir in cfg.test_audit.test_dirs:
        cand = root / rel_dir
        if not cand.is_dir() or not _is_confined_to_root(cand, root):
            continue
        existing_test_dirs.append(rel_dir)
        base = cand.resolve()
        for cur_root, dirs, files in os.walk(base):
            cur_dir = Path(cur_root)
            dirs[:] = sorted(
                d
                for d in dirs
                if d not in skip_set and not (cur_dir / d).is_symlink() and _is_confined_to_root(cur_dir / d, root)
            )
            for fname in sorted(files):
                fpath = cur_dir / fname
                if fname.endswith(".py") and fname != "__init__.py" and not fpath.is_symlink() and _is_confined_to_root(fpath, root):
                    test_relpaths.append(fpath.resolve().relative_to(root).as_posix())
    test_file_count = len(test_relpaths)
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

    # 4. Compose optional Rule0Plugin assurance briefs (e.g. rule0-sdid) fail-closed
    try:
        plugin_raw = run_plugin_assurance_brief(
            root,
            cfg,
            redaction_level=redaction_level,
            allow_dirty=allow_dirty,
            forbid_terms=forbid_terms,
        )
    except (PluginLoadError, ConfigError, OSError, RuntimeError, ValueError, TypeError) as exc:
        return {"ok": False, "errors": [f"[AssurancePlugin] {exc}"]}

    plugin_sections: Dict[str, Any] = {}
    plugin_markdowns: Dict[str, str] = {}
    plugin_errors: List[str] = []
    for pname, pres in sorted(plugin_raw.items()):
        if not isinstance(pres, Mapping):
            plugin_errors.append(f"[AssurancePlugin] Plugin {pname!r} returned non-mapping result")
            continue
        if not pres.get("ok", False):
            raw_errs = pres.get("errors")
            if isinstance(raw_errs, str):
                plugin_errors.append(raw_errs)
            elif isinstance(raw_errs, Sequence) and not isinstance(raw_errs, (bytes, bytearray)):
                plugin_errors.extend(str(e) for e in raw_errs)
            else:
                plugin_errors.append(f"[AssurancePlugin] Plugin {pname!r} failed without structured errors")
            continue
        pbrief = pres.get("brief")
        if pbrief is not None and not isinstance(pbrief, dict):
            plugin_errors.append(f"[AssurancePlugin] Plugin {pname!r} returned malformed 'brief' (expected dict)")
            continue
        pmd = pres.get("markdown")
        if pmd is not None and not isinstance(pmd, str):
            plugin_errors.append(f"[AssurancePlugin] Plugin {pname!r} returned malformed 'markdown' (expected str)")
            continue
        if isinstance(pbrief, dict):
            plugin_sections[pname] = pbrief
        if isinstance(pmd, str) and pmd.strip():
            plugin_markdowns[pname] = pmd.strip()

    if plugin_errors:
        return {"ok": False, "errors": plugin_errors}

    crypto_binding: Dict[str, Any] = {}
    if redaction_level in ("partner", "auditor") and commit_sha is not None:
        crypto_binding["git_commit_sha"] = commit_sha
    for pname, pbrief in sorted(plugin_sections.items()):
        pcb = pbrief.get("cryptographic_binding")
        if isinstance(pcb, dict) and pcb.get("spec_tree_sha256"):
            crypto_binding[f"{pname}_spec_tree_sha256"] = pcb["spec_tree_sha256"]

    certified = bool(is_git_repo and clean_verified and not dirty and commit_sha is not None and git_err is None)
    brief: Dict[str, Any] = {
        "schema_version": ASSURANCE_SCHEMA_VERSION,
        "redaction_level": redaction_level,
        "certified": certified,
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

    rendered_json = json.dumps(brief, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
    rendered_md = render_engineering_assurance_markdown(brief, plugin_markdowns=plugin_markdowns)

    extra_paths = list(test_relpaths) + list(cfg.rule0.locked_clean_paths)
    leak_errors = audit_engineering_brief_for_leaks(
        [rendered_json, rendered_md],
        repo_root=root,
        scanned_relpaths=scanned_rels,
        forbid_terms=forbid_terms,
        extra_sensitive_paths=extra_paths,
        repo_name=cfg.repo_name,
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
    emit_json_envelope = bool(getattr(args, "json", False))
    try:
        forbid_terms = _load_forbid_terms(root, getattr(args, "forbid_terms_file", None))
    except ValueError as exc:
        if emit_json_envelope:
            print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2, allow_nan=False))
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
        if emit_json_envelope:
            print(json.dumps({"ok": False, "errors": res["errors"]}, indent=2, allow_nan=False))
        else:
            for err in res["errors"]:
                print(f"ERROR: {err}")
        return 1

    fmt = getattr(args, "format", "md")
    out_arg = getattr(args, "output", None)
    if out_arg is not None:
        file_content = res["json_text"] if fmt == "json" else res["markdown"]
        try:
            _write_output_atomic(root, out_arg, file_content)
        except ValueError as exc:
            if emit_json_envelope:
                print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2, allow_nan=False))
            else:
                print(f"ERROR: {exc}")
            return 1
        if emit_json_envelope:
            print(json.dumps({"ok": True, "output": str(out_arg), "brief": res["brief"]}, indent=2, allow_nan=False))
        else:
            print(f"OK: Wrote IP-safe assurance brief ({res['brief']['redaction_level']}) to {out_arg}")
        return 0

    if emit_json_envelope:
        print(json.dumps({"ok": True, "brief": res["brief"]}, indent=2, allow_nan=False))
    elif fmt == "json":
        print(res["json_text"].rstrip())
    else:
        print(res["markdown"].rstrip())
    return 0
