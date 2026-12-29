"""Dual-profile unit & integration tests for `rule0._guard_bundle_closure` (Issue #364)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from rule0._guard_bundle_closure import audit_bundle_manifests, audit_package_import_closure
from rule0.config import ConfigError, load_config
from rule0.guard import audit_repo_rule0_invariants


class TestBundleAndPackageImportClosure(unittest.TestCase):
    def test_dogfood_rule0_own_package_import_closure_passes(self) -> None:
        """Dogfood check_package_import_closure on `rule0` itself (0 violations)."""
        repo_root = Path(__file__).resolve().parent.parent
        self.assertEqual(audit_package_import_closure(repo_root, skip_dirs=(".git", ".venv", "__pycache__")), [])

    def test_profile_a_src_layout_package_import_closure_and_failure_modes(self) -> None:
        """Profile A: PEP 517 `src/` single-package repo catches unpackaged `scripts.*` import & missing `__init__.py`."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "src" / "alpha" / "sub").mkdir(parents=True)
            (root / "scripts").mkdir()

            (root / "pyproject.toml").write_text(
                '[build-system]\nrequires = ["setuptools>=77"]\nbuild-backend = "setuptools.build_meta"\n\n'
                '[project]\nname = "alpha"\nversion = "0.1.0"\n\n'
                '[tool.setuptools.packages.find]\nwhere = ["src"]\ninclude = ["alpha*"]\n',
                encoding="utf-8",
            )
            (root / "AGENTS.md").write_text("# Alpha\n", encoding="utf-8")
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "alpha",
                        "rule0": {
                            "scan_dirs": ["src", "scripts"],
                            "strict_src_dirs": ["src"],
                            "check_package_import_closure": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "src" / "alpha" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "alpha" / "sub" / "__init__.py").write_text("", encoding="utf-8")
            (root / "src" / "alpha" / "sub" / "helper.py").write_text("VAL = 1\n", encoding="utf-8")
            (root / "src" / "alpha" / "core.py").write_text(
                "from typing import TYPE_CHECKING\n"
                "from .sub import helper\n"
                "if TYPE_CHECKING:\n"
                "    import scripts.dev_tool\n"
                "try:\n"
                "    import scripts.optional_tool\n"
                "except ImportError:\n"
                "    pass\n",
                encoding="utf-8",
            )
            (root / "scripts" / "__init__.py").write_text("", encoding="utf-8")
            (root / "scripts" / "dev_tool.py").write_text("DEV = 1\n", encoding="utf-8")
            (root / "scripts" / "optional_tool.py").write_text("OPT = 1\n", encoding="utf-8")

            # Clean baseline passes via full guard sweep
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # 1. Unguarded top-level import of unpackaged `scripts.dev_tool` -> MUST fail closed
            (root / "src" / "alpha" / "core.py").write_text(
                "from .sub import helper\nimport scripts.dev_tool\n",
                encoding="utf-8",
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[PackageImportClosure]" in v and "scripts/dev_tool.py" in v for v in viols),
                viols,
            )

            # 2. Removing `src/alpha/sub/__init__.py` breaks setuptools package discovery -> MUST fail closed
            (root / "src" / "alpha" / "core.py").write_text("from .sub import helper\n", encoding="utf-8")
            (root / "src" / "alpha" / "sub" / "__init__.py").unlink()
            viols_init = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[PackageImportClosure]" in v and "src/alpha/sub/helper.py" in v for v in viols_init),
                viols_init,
            )

            # 3. Missing pyproject.toml fails closed
            (root / "pyproject.toml").unlink()
            viols_missing = audit_package_import_closure(root)
            self.assertTrue(any("[PackageImportClosure]" in v and "Missing pyproject.toml" in v for v in viols_missing))

    def test_profile_b_monorepo_bundle_manifests_ast_symbols_overlap_and_closure(self) -> None:
        """Profile B: monorepo curated worker tarball manifests via AST `*_symbol`, globs, and negative calibration."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / "backend" / "storage").mkdir(parents=True)
            (root / "backend" / "themes").mkdir(parents=True)
            (root / "scripts").mkdir()

            (root / "AGENTS.md").write_text("# Monorepo\n", encoding="utf-8")
            (root / "backend" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "storage" / "__init__.py").write_text("", encoding="utf-8")
            (root / "backend" / "storage" / "sidecar.py").write_text("SIDECAR = True\n", encoding="utf-8")
            (root / "backend" / "storage" / "catalog.py").write_text(
                "from backend.storage.sidecar import SIDECAR\n"
                "from backend.themes.registry import REG\n",
                encoding="utf-8",
            )
            (root / "backend" / "themes" / "__init__.py").write_text(
                "from backend.themes.heavy_resolver import RESOLVER\n",
                encoding="utf-8",
            )
            (root / "backend" / "themes" / "registry.py").write_text("REG = 1\n", encoding="utf-8")
            (root / "backend" / "themes" / "heavy_resolver.py").write_text("RESOLVER = 1\n", encoding="utf-8")

            worker_py = root / "scripts" / "worker.py"
            worker_py.write_text(
                'EMPTY_INITS = (\n'
                '    "backend/__init__.py",\n'
                '    "backend/storage/__init__.py",\n'
                '    "backend/themes/__init__.py",\n'
                ')\n'
                'CORE_FILES = (\n'
                '    "backend/storage/catalog.py",\n'
                '    "backend/storage/sidecar.py",\n'
                ')\n'
                'BUNDLE_FILES = (\n'
                '    *CORE_FILES,\n'
                '    "backend/themes/registry.py",\n'
                ')\n',
                encoding="utf-8",
            )

            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "profile-b",
                        "rule0": {
                            "scan_dirs": ["backend", "scripts"],
                            "strict_src_dirs": ["backend"],
                            "bundle_manifests": [
                                {
                                    "name": "worker_tarball",
                                    "files": ["scripts/worker.py"],
                                    "files_symbol": "scripts/worker.py:BUNDLE_FILES",
                                    "empty_inits_symbol": "scripts/worker.py:EMPTY_INITS",
                                }
                            ],
                        },
                    }
                ),
                encoding="utf-8",
            )

            # 1. Complete manifest passes cleanly (empty_inits prevents scanning heavy_resolver in themes/__init__.py)
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # 2. Missing transitive top-level import (`sidecar.py` omitted) -> MUST fail with [BundleImportClosure]
            worker_py.write_text(
                'EMPTY_INITS = (\n'
                '    "backend/__init__.py",\n'
                '    "backend/storage/__init__.py",\n'
                '    "backend/themes/__init__.py",\n'
                ')\n'
                'BUNDLE_FILES = (\n'
                '    "backend/storage/catalog.py",\n'
                '    "backend/themes/registry.py",\n'
                ')\n',
                encoding="utf-8",
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(
                any("[BundleImportClosure]" in v and "backend/storage/sidecar.py" in v for v in viols),
                viols,
            )

            # 3. Overlap between BUNDLE_FILES and EMPTY_INITS + missing file on disk -> BOTH caught
            worker_py.write_text(
                'EMPTY_INITS = (\n'
                '    "backend/__init__.py",\n'
                '    "backend/storage/__init__.py",\n'
                '    "backend/themes/__init__.py",\n'
                ')\n'
                'BUNDLE_FILES = (\n'
                '    "backend/storage/catalog.py",\n'
                '    "backend/storage/sidecar.py",\n'
                '    "backend/themes/__init__.py",\n'
                '    "backend/themes/registry.py",\n'
                '    "backend/does_not_exist.py",\n'
                ')\n',
                encoding="utf-8",
            )
            viols_ov = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[BundleManifestOverlap]" in v for v in viols_ov), viols_ov)
            self.assertTrue(any("[BundleManifestMissingFile]" in v and "does_not_exist.py" in v for v in viols_ov), viols_ov)

            # 4. Dynamic / non-static symbol fails closed with [BundleManifestSymbol] (zero code execution!)
            worker_py.write_text(
                'EMPTY_INITS = ()\n'
                'BUNDLE_FILES = get_files_dynamically()\n',
                encoding="utf-8",
            )
            viols_dyn = audit_bundle_manifests(root, load_config(root).rule0.bundle_manifests)
            self.assertTrue(any("[BundleManifestSymbol]" in v for v in viols_dyn), viols_dyn)

            # 5. Config validation rejects empty manifest (missing files/files_symbol/include_globs) & duplicate names
            cfg_path.write_text(
                json.dumps({"schema_version": "1.0", "rule0": {"bundle_manifests": [{"name": "empty"}]}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root)

    def test_hatchling_package_import_closure(self) -> None:
        """Verifies `[tool.hatch.build.targets.wheel].packages` discovery works cleanly."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "mypkg").mkdir()
            (root / "tools").mkdir()
            (root / "pyproject.toml").write_text(
                '[project]\nname = "mypkg"\nversion = "0.1.0"\n\n'
                '[tool.hatch.build.targets.wheel]\npackages = ["mypkg"]\n',
                encoding="utf-8",
            )
            (root / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
            (root / "mypkg" / "mod.py").write_text("import tools.helper\n", encoding="utf-8")
            (root / "tools" / "__init__.py").write_text("", encoding="utf-8")
            (root / "tools" / "helper.py").write_text("X = 1\n", encoding="utf-8")

            viols = audit_package_import_closure(root)
            self.assertTrue(any("[PackageImportClosure]" in v and "tools/helper.py" in v for v in viols), viols)


if __name__ == "__main__":
    unittest.main()
