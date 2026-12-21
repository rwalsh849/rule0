"""Materialized asset drift, wildcard private-module diff helper, and `--advise` leaf-doc bloat check."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from rule0 import __version__
from rule0.config import ProjectConfig, load_config
from rule0.spec import SpecGuardError, match_module_glob, resolve_inside_root

ASSETS_RELDIR = ".agents/rule0"
VERSION_RELPATH = ".agents/rule0/VERSION"
MANIFEST_RELPATH = ".agents/rule0/MANIFEST.json"
DEFAULT_LEAF_SPEC_DOC_ADVISE_BYTES = 16384

_LEAF_SPEC_DOC_TARGETS: Tuple[Tuple[str, str], ...] = (
    ("capabilities", "CAP-"),
    ("decisions", "DEC-"),
    ("contracts", "CONTRACT-"),
)


def check_materialized_asset_version_drift(repo_root: Path) -> Optional[str]:
    """Return a clear advisory string when `.agents/rule0/` lags behind installed `rule0.__version__`.

    Returns ``None`` when the repository does not use materialized `.agents/rule0/` assets
    (for example `.rule0/` Git submodule consumers) or when the stamped version matches.
    """
    root = Path(repo_root).resolve()
    version_path = root / VERSION_RELPATH
    manifest_path = root / MANIFEST_RELPATH

    if version_path.is_file():
        try:
            stamped = version_path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            warn_msg = (
                f"[Rule0AssetVersionDrift] Failed reading {VERSION_RELPATH} ({exc}); "
                f"installed rule0 is {__version__}. Run 'rule0 sync --repo-root .' to refresh assets."
            )
            return warn_msg
        if not stamped:
            return (
                f"[Rule0AssetVersionDrift] {VERSION_RELPATH} is empty while installed rule0 is "
                f"{__version__}; run 'rule0 sync --repo-root .' to refresh materialized assets."
            )
        if stamped != __version__:
            return (
                f"[Rule0AssetVersionDrift] Materialized assets in {ASSETS_RELDIR}/ are stamped "
                f"{stamped} but installed rule0 is {__version__}; "
                "run 'rule0 sync --repo-root .' to refresh."
            )
        return None

    if manifest_path.is_file():
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            warn_msg = (
                f"[Rule0AssetVersionDrift] {VERSION_RELPATH} is missing and {MANIFEST_RELPATH} is "
                f"unreadable ({exc}); run 'rule0 sync --repo-root .' to repair materialized assets."
            )
            return warn_msg
        m_ver = data.get("version") if isinstance(data, dict) else None
        if not isinstance(m_ver, str) or m_ver.strip() != __version__:
            return (
                f"[Rule0AssetVersionDrift] {VERSION_RELPATH} is missing and {MANIFEST_RELPATH} "
                f"version ({m_ver!r}) differs from installed rule0 ({__version__!r}); "
                "run 'rule0 sync --repo-root .' to refresh."
            )
    return None


def is_private_helper_module_relpath(rel_posix: str) -> bool:
    """Return True when ``rel_posix`` has a private ``_*`` basename (excluding dunder files like ``__init__.py``)."""
    name = Path(rel_posix.replace("\\", "/")).name
    if not name.startswith("_"):
        return False
    first_stem = name.split(".", 1)[0]
    if first_stem.startswith("__") and first_stem.endswith("__"):
        return False
    return True


def _extract_wildcard_node_globs(raw_text: str, source_label: str) -> Optional[List[Tuple[str, str]]]:
    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        sys.stderr.write(f"WARNING: corrupt {source_label} ({exc}); failing closed on new-module check\n")
        return None
    if not isinstance(payload, dict) or not isinstance(payload.get("nodes"), list):
        return None
    pairs: List[Tuple[str, str]] = []
    for idx, node in enumerate(payload["nodes"]):
        if not isinstance(node, dict):
            continue
        raw_id = node.get("id")
        nid = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else f"idx:{idx}"
        globs = node.get("module_globs")
        if not isinstance(globs, list):
            continue
        for pat in globs:
            if isinstance(pat, str) and "*" in pat:
                pairs.append((nid, pat))
    return pairs


def _load_base_and_current_wildcard_globs(
    root: Path,
    graph_rel: str,
    *,
    eff_base: Optional[str],
    staged: bool,
) -> Tuple[Optional[List[Tuple[str, str]]], Optional[List[Tuple[str, str]]]]:
    base_ref_for_show = "HEAD" if staged else eff_base
    if not base_ref_for_show:
        return None, None
    try:
        base_proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{base_ref_for_show}:{graph_rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=15.0,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        sys.stderr.write(f"WARNING: git show {base_ref_for_show}:{graph_rel} failed ({exc})\n")
        return None, None
    if base_proc.returncode != 0:
        return None, None
    base_pairs = _extract_wildcard_node_globs(base_proc.stdout, f"{base_ref_for_show}:{graph_rel}")
    if not base_pairs:
        return None, None

    if staged:
        try:
            curr_proc = subprocess.run(
                ["git", "-C", str(root), "show", f":{graph_rel}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15.0,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            sys.stderr.write(f"WARNING: git show :{graph_rel} failed ({exc})\n")
            return None, None
        if curr_proc.returncode != 0:
            return None, None
        curr_raw = curr_proc.stdout
    else:
        try:
            graph_file = resolve_inside_root(graph_rel, root, field="system_graph", source="diff_spec_touch")
        except SpecGuardError as exc:
            sys.stderr.write(f"WARNING: invalid system_graph path ({exc})\n")
            return None, None
        if not graph_file.is_file():
            return None, None
        try:
            curr_raw = graph_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"WARNING: unreadable {graph_rel} ({exc})\n")
            return None, None

    curr_pairs = _extract_wildcard_node_globs(curr_raw, graph_rel)
    return base_pairs, curr_pairs


def _matches_wildcard_pairs(
    rel_posix: str,
    pairs: Sequence[Tuple[str, str]],
    *,
    unique_ownership: bool,
) -> bool:
    matched_nodes = {nid for nid, pat in pairs if match_module_glob(rel_posix, pat)}
    if unique_ownership:
        return len(matched_nodes) == 1
    return len(matched_nodes) >= 1


def filter_unmapped_new_strict_modules(
    root: Path,
    new_strict_modules: Set[str],
    graph_rel: str,
    *,
    eff_base: Optional[str],
    staged: bool = False,
    unique_ownership: bool = False,
) -> Set[str]:
    """Exempt newly added private ``_*`` helpers already matched by an existing wildcard ``module_globs`` entry."""
    if not any(is_private_helper_module_relpath(rel) for rel in new_strict_modules):
        return set(new_strict_modules)
    base_pairs, curr_pairs = _load_base_and_current_wildcard_globs(
        root, graph_rel, eff_base=eff_base, staged=staged
    )
    if not base_pairs or not curr_pairs:
        return set(new_strict_modules)
    remaining: Set[str] = set()
    for rel in new_strict_modules:
        if (
            is_private_helper_module_relpath(rel)
            and _matches_wildcard_pairs(rel, base_pairs, unique_ownership=unique_ownership)
            and _matches_wildcard_pairs(rel, curr_pairs, unique_ownership=unique_ownership)
        ):
            continue
        remaining.add(rel)
    return remaining


def advise_leaf_spec_doc_bloat(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    threshold_bytes: int = DEFAULT_LEAF_SPEC_DOC_ADVISE_BYTES,
) -> Optional[Dict[str, Any]]:
    """Return a read-only `--advise` recommendation when any `CAP-*`/`DEC-*`/`CONTRACT-*` leaf doc exceeds ``threshold_bytes``."""
    if isinstance(threshold_bytes, bool) or not isinstance(threshold_bytes, int) or threshold_bytes <= 0:
        raise ValueError(f"threshold_bytes must be a positive integer, got {threshold_bytes!r}")

    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)
    spec_dir = resolve_inside_root(cfg.spec.spec_dir, root, field="spec_dir", source="advise_leaf_spec_doc_bloat")
    if not spec_dir.is_dir():
        return None

    skip_dirs = set(cfg.rule0.skip_dirs)
    bloated_docs: List[Dict[str, Any]] = []
    for subdir_name, prefix in _LEAF_SPEC_DOC_TARGETS:
        layer_dir = spec_dir / subdir_name
        if layer_dir.is_symlink() or not layer_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(layer_dir, followlinks=False):
            cur_dir = Path(dirpath)
            dirnames[:] = sorted(
                d for d in dirnames if d not in skip_dirs and not (cur_dir / d).is_symlink()
            )
            for fname in sorted(filenames):
                if not (fname.startswith(prefix) and fname.endswith(".md")):
                    continue
                fp = cur_dir / fname
                if fp.is_symlink() or not fp.is_file():
                    continue
                resolved_fp = fp.resolve()
                try:
                    rel_posix = resolved_fp.relative_to(root).as_posix()
                except ValueError:
                    continue
                try:
                    size_bytes = int(resolved_fp.stat().st_size)
                except OSError as exc:
                    sys.stderr.write(f"WARNING: failed stat on {rel_posix}: {exc}\n")
                    continue
                if size_bytes > threshold_bytes:
                    bloated_docs.append({"file": rel_posix, "bytes": size_bytes})

    if not bloated_docs:
        return None

    bloated_docs.sort(key=lambda item: str(item["file"]))
    summary = ", ".join(f"{item['file']} ({item['bytes']} bytes)" for item in bloated_docs[:5])
    if len(bloated_docs) > 5:
        summary += f" (+{len(bloated_docs) - 5} more)"
    return {
        "id": "sdid_leaf_doc_bloat",
        "level": 2,
        "reason": f"Spec leaf doc(s) exceed {threshold_bytes} bytes ({summary}).",
        "suggestion": (
            "Keep leaf `CAP-*.md`, `DEC-*.md`, and `CONTRACT-*.md` docs focused by spinning "
            "detailed protocols, schemas, or payload tables into linked `CONTRACT-*` docs or "
            "`*.schema.json` pointers."
        ),
        "threshold_bytes": threshold_bytes,
        "files": bloated_docs,
    }
