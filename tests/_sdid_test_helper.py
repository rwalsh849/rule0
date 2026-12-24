"""Shared helper for optional companion `sdid` integration tests inside `rule0`.

When `sdid` (https://github.com/rwalsh849/rule0-sdid) is installed in the active environment
(e.g. via `pip install git+https://github.com/rwalsh849/rule0-sdid.git` or `PYTHONPATH`),
registers `SdidPlugin` if not already discovered via entry points so integration tests
exercise the full `rule0` + `sdid` plugin seam end-to-end. When `sdid` is absent,
`require_sdid()` skips cleanly so standalone lean `rule0` passes with zero external deps.
"""

from __future__ import annotations

import importlib
import unittest

from rule0.plugins import register_builtin_plugin_factory


def sdid_available() -> bool:
    try:
        importlib.import_module("sdid.spec")
        importlib.import_module("sdid.rule0_plugin")
        return True
    except ImportError:
        return False


def ensure_sdid_plugin_registered() -> bool:
    if not sdid_available():
        return False
    rp = importlib.import_module("sdid.rule0_plugin")
    register_builtin_plugin_factory("sdid", rp.create_plugin)
    return True


def require_sdid(test_case: unittest.TestCase) -> None:
    if not ensure_sdid_plugin_registered():
        test_case.skipTest("Optional companion `sdid` package (https://github.com/rwalsh849/rule0-sdid) not installed")
