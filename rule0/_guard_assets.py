"""Materialized `.agents/rule0/` asset version-drift check for `rule0.guard`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from rule0 import __version__

ASSETS_RELDIR = ".agents/rule0"
VERSION_RELPATH = ".agents/rule0/VERSION"
MANIFEST_RELPATH = ".agents/rule0/MANIFEST.json"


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
