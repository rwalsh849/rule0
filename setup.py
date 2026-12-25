"""Minimal setuptools build hook bundling Option A assets into the wheel without duplicating files in Git.

Copies `standards/`, `skills/`, `enforcement/git-hooks/`, `examples/`, `CHANGELOG.md`, and
`adapters/antigravity/quota_audit.py` into `rule0/_bundled_assets/` inside `build_lib` during
wheel/package builds. Source distributions include the same paths via `MANIFEST.in`.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
from typing import List, Tuple

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py

BUNDLED_ASSET_DIRS: Tuple[str, ...] = (
    "standards",
    "skills",
    "enforcement/git-hooks",
    "enforcement/github-actions",
    "examples",
)
BUNDLED_ASSET_FILES: Tuple[str, ...] = (
    "CHANGELOG.md",
    "adapters/antigravity/quota_audit.py",
)
_SKIP_DIR_NAMES = frozenset({"__pycache__", ".git", ".pytest_cache", ".mypy_cache"})
_SKIP_FILE_NAMES = frozenset({".DS_Store"})
_SKIP_FILE_SUFFIXES = frozenset({".pyc", ".pyo"})


def _iter_asset_files(repo_root: Path) -> List[Path]:
    """Return sorted relative file paths under all required bundled asset directories and files."""
    files: List[Path] = []
    for rel_dir in BUNDLED_ASSET_DIRS:
        src_dir = repo_root / rel_dir
        if not src_dir.is_dir():
            raise FileNotFoundError(
                f"Required rule0 asset directory missing during package build: {rel_dir}"
            )
        for cur_root, dirnames, filenames in os.walk(src_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIR_NAMES)
            cur_path = Path(cur_root)
            for fname in sorted(filenames):
                if fname in _SKIP_FILE_NAMES or Path(fname).suffix.lower() in _SKIP_FILE_SUFFIXES:
                    continue
                files.append((cur_path / fname).relative_to(repo_root))
    for rel_file in BUNDLED_ASSET_FILES:
        src_file = repo_root / rel_file
        if not src_file.is_file():
            raise FileNotFoundError(
                f"Required rule0 asset file missing during package build: {rel_file}"
            )
        files.append(Path(rel_file))
    return sorted(files)


class build_py(_build_py):
    """Copy non-code governance assets into `rule0/_bundled_assets/` inside `build_lib`."""

    def _bundled_dest_root(self) -> Path:
        return Path(self.build_lib) / "rule0" / "_bundled_assets"

    def run(self) -> None:
        super().run()
        repo_root = Path(__file__).resolve().parent
        dest_root = self._bundled_dest_root()
        if dest_root.exists():
            shutil.rmtree(dest_root)
        for rel_file in _iter_asset_files(repo_root):
            src = repo_root / rel_file
            dst = dest_root / rel_file
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)

    def get_outputs(self, include_bytecode: int = 1) -> List[str]:
        outputs = list(super().get_outputs(include_bytecode=include_bytecode))
        repo_root = Path(__file__).resolve().parent
        dest_root = self._bundled_dest_root()
        for rel_file in _iter_asset_files(repo_root):
            outputs.append(str(dest_root / rel_file))
        return outputs


if __name__ == "__main__":
    setup(cmdclass={"build_py": build_py})
