"""Dual-profile unit tests for opt-in magic-number & unguarded env-var numeric cast diff guard (#230)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.config import ConfigError, load_config
from rule0.guard import audit_diff_rule0_invariants


def _git_init_and_commit(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test User"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", "chore: baseline"], check=True, capture_output=True)


def _setup_repo(root: Path, *, monorepo: bool, enabled: bool, exempt: list[int | float] | None = None) -> Path:
    src_dir = "backend/src" if monorepo else "src"
    cfg_r0: dict = {
        "scan_dirs": [src_dir],
        "strict_src_dirs": [src_dir],
        "check_magic_numbers_in_diff": enabled,
    }
    if exempt is not None:
        cfg_r0["magic_number_exempt_literals"] = exempt
    (root / ".agents").mkdir(parents=True, exist_ok=True)
    (root / ".agents" / "rule0.json").write_text(
        json.dumps({"schema_version": "1.0", "repo_name": "magic-test", "rule0": cfg_r0}, indent=2),
        encoding="utf-8",
    )
    src_path = root / src_dir
    src_path.mkdir(parents=True, exist_ok=True)
    mod = src_path / "worker.py"
    mod.write_text(
        "import os\nfrom enum import IntEnum\n\n"
        "LEGACY_UNTOUCHED_MAGIC = 777\n\n"
        "def old_fn(x: int) -> int:\n"
        "    return x + 999\n",
        encoding="utf-8",
    )
    _git_init_and_commit(root)
    return mod


class TestMagicNumberAndEnvCastDiffGuard(unittest.TestCase):
    def test_dual_profile_flags_new_magic_numbers_and_unguarded_env_casts_while_honoring_exemptions(self) -> None:
        for monorepo in (False, True):
            with self.subTest(monorepo=monorepo), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                mod = _setup_repo(root, monorepo=monorepo, enabled=True)

                # Add clean exempt constructs + one bad magic number + one negative magic + one unguarded env cast
                mod.write_text(
                    mod.read_text(encoding="utf-8")
                    + "\nfrom os import environ\n"
                    + "MAX_RETRIES: int = 5\n"
                    + "BIG_MODULUS = " + ("9" * 350) + "\n"
                    + "TIMEOUT_BOUNDS = (0.5, 30.0)\n\n"
                    + "class Priority(IntEnum):\n"
                    + "    HIGH = 42\n\n"
                    + "def safe_compute(x: int) -> float:\n"
                    + "    flag = True\n"
                    + "    pct = (x + 1 - 1 + 0) * 2 / 100\n"
                    + "    clamped = max(1, min(MAX_RETRIES, int(os.getenv('RETRIES', '3'))))\n"
                    + "    try:\n"
                    + "        checked = float(os.environ.get('RATE', '1.0'))\n"
                    + "    except ValueError:\n"
                    + "        checked = 1.0\n"
                    + "    if checked < 0.0 or checked > 100.0:\n"
                    + "        raise ValueError('out of range')\n"
                    + "    annotated = 3.14159  # rule0-ok: intentional pi literal\n"
                    + "    return pct + clamped + checked + annotated + (1 if flag else 0)\n\n"
                    + "def risky_compute(x: float, other_flag: int) -> float:\n"
                    + "    port = int(os.getenv('API_PORT') or '8080')\n"
                    + "    if other_flag > 0:\n"
                    + "        _ = port\n"
                    + "    workers = int(environ['WORKERS'])\n"
                    + "    offset = -17.5\n"
                    + "    return x * 0.85 + offset + port + workers\n",
                    encoding="utf-8",
                )
                # Colocated test_*.py file under strict_src_dirs is exempt per CONTRACT-003
                (mod.parent / "test_colocated.py").write_text("def test_x() -> None:\n    assert 42 == 42\n", encoding="utf-8")

                viols = audit_diff_rule0_invariants(root, staged=False, base_ref="main", use_cache=False)
                magic_viols = [v for v in viols if "[Diff MagicNumber]" in v]
                env_viols = [v for v in viols if "[Diff UnguardedEnvCast]" in v]

                # Exactly 2 bare magic numbers (0.85 and -17.5) and 2 unguarded env casts (API_PORT and WORKERS);
                # >308-digit BIG_MODULUS, try/except+validated checked, and colocated test_colocated.py are all clean!
                self.assertEqual(len(magic_viols), 2, viols)
                self.assertTrue(any("0.85" in v for v in magic_viols), magic_viols)
                self.assertTrue(any("-17.5" in v for v in magic_viols), magic_viols)
                self.assertEqual(len(env_viols), 2, viols)
                self.assertFalse(any("999" in v for v in viols), viols)
                self.assertFalse(any("test_colocated.py" in v for v in viols), viols)

    def test_default_disabled_and_config_validation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            mod = _setup_repo(root, monorepo=False, enabled=False)
            mod.write_text(
                mod.read_text(encoding="utf-8") + "\ndef noisy() -> float:\n    return 42.5 + int(os.getenv('X', '9'))\n",
                encoding="utf-8",
            )
            viols = audit_diff_rule0_invariants(root, staged=False, base_ref="main", use_cache=False)
            self.assertEqual(viols, [])

            # Invalid magic_number_exempt_literals (boolean or non-numeric) fails closed with ConfigError
            cfg_file = root / ".agents" / "rule0.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {"check_magic_numbers_in_diff": True, "magic_number_exempt_literals": [0, True]},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_config(root)


if __name__ == "__main__":
    unittest.main()
