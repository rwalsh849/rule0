"""Unit tests for opt-in private packaging namespace & anti-PyPI publish guards (DEC-024, #356)."""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from rule0._guard_packaging import (
    audit_forbid_public_pypi_publish,
    audit_private_package_namespace,
)
from rule0.config import ConfigError, load_config
from rule0.guard import audit_repo_rule0_invariants


class TestPrivatePackagingGuards(unittest.TestCase):
    def _write_json(self, path: Path, payload: dict) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")

    def test_config_validation_and_defaults(self) -> None:
        with self.subTest("defaults_off"):
            from tempfile import TemporaryDirectory

            with TemporaryDirectory() as tmp:
                cfg = load_config(Path(tmp))
                self.assertIsNone(cfg.rule0.private_package_prefix)
                self.assertFalse(cfg.rule0.forbid_public_pypi_publish)

        with self.subTest("valid_opt_in"):
            from tempfile import TemporaryDirectory

            with TemporaryDirectory() as tmp:
                root = Path(tmp)
                self._write_json(
                    root / ".agents" / "rule0.json",
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "private_package_prefix": "acme-",
                            "forbid_public_pypi_publish": True,
                        },
                    },
                )
                cfg = load_config(root)
                self.assertEqual(cfg.rule0.private_package_prefix, "acme-")
                self.assertTrue(cfg.rule0.forbid_public_pypi_publish)

        for bad_name, bad_rule0 in (
            ("blank_prefix", {"private_package_prefix": "   "}),
            ("whitespace_prefix", {"private_package_prefix": "acme internal"}),
            ("non_string_prefix", {"private_package_prefix": 42}),
            ("non_bool_pypi_flag", {"forbid_public_pypi_publish": "yes"}),
        ):
            with self.subTest(bad_name):
                from tempfile import TemporaryDirectory

                with TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    self._write_json(root / ".agents" / "rule0.json", {"schema_version": "1.0", "rule0": bad_rule0})
                    with self.assertRaises(ConfigError):
                        load_config(root)

    def test_private_namespace_guard_enforces_prefix_fail_closed(self) -> None:
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing pyproject.toml fails closed
            missing = audit_private_package_namespace(root, "acme-")
            self.assertNotEqual(missing, [])
            self.assertEqual(len(missing), 1)
            self.assertIn("[PrivateNamespaceGuard]", missing[0])

            # Invalid TOML fails closed
            (root / "pyproject.toml").write_text("[project\nname = 'acme-core'\n", encoding="utf-8")
            corrupt = audit_private_package_namespace(root, "acme-")
            self.assertEqual(len(corrupt), 1)
            self.assertIn("[PrivateNamespaceGuard]", corrupt[0])

            # Unprefixed name fails closed
            (root / "pyproject.toml").write_text('[project]\nname = "core"\nversion = "1.0.0"\n', encoding="utf-8")
            clash = audit_private_package_namespace(root, "acme-")
            self.assertEqual(len(clash), 1)
            self.assertIn("[PrivateNamespaceGuard]", clash[0])
            self.assertIn("'core'", clash[0])

            # Prefixed name passes cleanly (including PEP 503 case/underscore normalization)
            (root / "pyproject.toml").write_text('[project]\nname = "acme-core"\nversion = "1.0.0"\n', encoding="utf-8")
            self.assertEqual(audit_private_package_namespace(root, "acme-"), [])
            (root / "pyproject.toml").write_text('[project]\nname = "ACME_Core"\nversion = "1.0.0"\n', encoding="utf-8")
            self.assertEqual(audit_private_package_namespace(root, "acme-"), [])

            # Prefix-only name with empty suffix fails closed
            (root / "pyproject.toml").write_text('[project]\nname = "acme-"\nversion = "1.0.0"\n', encoding="utf-8")
            empty_suffix = audit_private_package_namespace(root, "acme-")
            self.assertNotEqual(empty_suffix, [])
            self.assertIn("[PrivateNamespaceGuard]", empty_suffix[0])

    def test_forbid_public_pypi_publish_catches_all_upload_vectors(self) -> None:
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True, exist_ok=True)
            (wf_dir / "private-release.yml").write_text(
                "name: Private Release\n"
                "jobs:\n"
                "  build:\n"
                "    steps:\n"
                "      - run: python -m build --wheel\n"
                "      - run: gh release create v1.0.0 dist/*.whl\n"
                "      # twine upload dist/*  (commented out)\n"
                "      - run: echo https://upload.pypi.org/legacy/ # rule0-ok: documentation echo only\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_forbid_public_pypi_publish(root), [])

            for vector_name, bad_line in (
                ("twine_upload", "      - run: twine upload dist/*\n"),
                ("twine_flags_upload", "      - run: twine --verbose upload dist/*\n"),
                ("gh_action_pypi", "      - uses: pypa/gh-action-pypi-publish@v1\n"),
                ("upload_pypi_org", "      - run: curl https://upload.pypi.org/legacy/\n"),
                ("test_pypi_org", "      - run: curl https://test.pypi.org/legacy/\n"),
                ("uv_publish", "      - run: uv publish dist/*\n"),
                ("uv_flags_publish", "      - run: uv --no-cache publish dist/*\n"),
                ("maturin_publish", "      - run: maturin publish --skip-existing\n"),
                ("poetry_publish", "      - run: poetry publish\n"),
                ("flit_publish", "      - run: flit publish\n"),
                ("hatch_publish", "      - run: hatch publish\n"),
                ("pdm_publish", "      - run: pdm publish\n"),
                ("quoted_hash_then_upload", "      - run: echo 'a#b' && twine upload dist/*\n"),
                ("spoofed_rule0_ok_in_quotes", "      - run: echo '# rule0-ok: fake' && uv publish\n"),
            ):
                with self.subTest(vector_name):
                    bad_wf = wf_dir / f"bad_{vector_name}.yml"
                    bad_wf.write_text(f"name: Bad\nsteps:\n{bad_line}", encoding="utf-8")
                    viols = audit_forbid_public_pypi_publish(root)
                    bad_wf.unlink()
                    self.assertNotEqual(viols, [])
                    self.assertEqual(len(viols), 1)
                    self.assertIn("[PrivateRepoNoPyPI]", viols[0])

            # Composite actions under .github/actions/ are also scanned fail-closed
            act_dir = root / ".github" / "actions" / "release"
            act_dir.mkdir(parents=True, exist_ok=True)
            (act_dir / "action.yml").write_text("runs:\n  steps:\n    - run: maturin publish\n", encoding="utf-8")
            act_viols = audit_forbid_public_pypi_publish(root)
            self.assertNotEqual(act_viols, [])
            self.assertIn("[PrivateRepoNoPyPI]", act_viols[0])

    def test_audit_repo_rule0_invariants_opt_in_integration(self) -> None:
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "pyproject.toml").write_text('[project]\nname = "unprefixed"\n', encoding="utf-8")
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True, exist_ok=True)
            (wf_dir / "publish.yml").write_text("steps:\n  - run: twine upload dist/*\n", encoding="utf-8")

            # Disabled by default -> zero packaging violations
            self._write_json(root / ".agents" / "rule0.json", {"schema_version": "1.0", "rule0": {"scan_dirs": ["src"]}})
            self.assertEqual(audit_repo_rule0_invariants(root, use_cache=False), [])

            # Opted in -> both guards fire fail-closed
            self._write_json(
                root / ".agents" / "rule0.json",
                {
                    "schema_version": "1.0",
                    "rule0": {
                        "scan_dirs": ["src"],
                        "private_package_prefix": "acme-",
                        "forbid_public_pypi_publish": True,
                    },
                },
            )
            viols = audit_repo_rule0_invariants(root, use_cache=False)
            self.assertTrue(any("[PrivateNamespaceGuard]" in v for v in viols), viols)
            self.assertTrue(any("[PrivateRepoNoPyPI]" in v for v in viols), viols)


if __name__ == "__main__":
    unittest.main()
