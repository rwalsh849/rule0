"""Dual-profile regression tests for unborn-HEAD (0-commit) git diff & hook enforcement."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from rule0._guard_test_quality import find_untested_code_diff_files
from rule0.config import (
    GIT_EMPTY_TREE_SHA,
    load_config,
    resolve_git_head_or_empty_tree,
)
from rule0.guard import (
    audit_diff_rule0_invariants,
    compute_code_diff_sha256,
    handle_hook_payload,
)


def _init_unborn_repo(tmp_path: Path, *, profile: str) -> Path:
    repo = tmp_path / f"unborn_{profile}"
    repo.mkdir(parents=True)
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True, timeout=15.0)
    (repo / ".agents").mkdir()
    if profile == "profile_a":
        cfg = {
            "schema_version": "1.0",
            "repo_name": "demo-pkg",
            "rule0": {
                "scan_dirs": ["src", "scripts"],
                "strict_src_dirs": ["src"],
                "watch_paths": ["src", "scripts", "AGENTS.md"],
            },
            "test_audit": {
                "test_dirs": ["tests"],
                "code_diff_test_policy": "enforce",
            },
        }
    else:
        cfg = {
            "schema_version": "1.0",
            "repo_name": "demo-mono",
            "rule0": {
                "scan_dirs": ["backend", "scripts"],
                "strict_src_dirs": ["backend"],
                "watch_paths": ["backend", "frontend", "AGENTS.md"],
            },
            "test_audit": {
                "test_dirs": ["tests"],
                "code_diff_test_policy": "enforce",
            },
        }
    (repo / ".agents" / "rule0.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    (repo / "AGENTS.md").write_text("# Agent Guide\n", encoding="utf-8")
    return repo


@pytest.mark.parametrize("profile", ["profile_a", "profile_b"])
def test_unborn_head_clean_repo_passes_diff_and_hooks(tmp_path: Path, profile: str) -> None:
    repo = _init_unborn_repo(tmp_path, profile=profile)
    src_dir = repo / ("src" if profile == "profile_a" else "backend")
    src_dir.mkdir(parents=True)
    (src_dir / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text("def test_add() -> None:\n    assert 1 + 1 == 2\n", encoding="utf-8")

    assert resolve_git_head_or_empty_tree(repo) == GIT_EMPTY_TREE_SHA

    cfg = load_config(repo)
    sha = compute_code_diff_sha256(repo, config=cfg)
    assert len(sha) == 64

    assert audit_diff_rule0_invariants(repo, config=cfg, staged=False) == []
    untested, test_files = find_untested_code_diff_files(repo, cfg, staged=False)
    assert untested == []
    assert "tests/test_app.py" in test_files

    # Staging files on unborn HEAD also works cleanly for both staged=True and PreToolUse git commit
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True, timeout=15.0)
    assert audit_diff_rule0_invariants(repo, config=cfg, staged=True) == []
    commit_resp = handle_hook_payload(
        {
            "hookEventName": "PreToolUse",
            "cwd": str(repo),
            "toolCall": {
                "name": "run_command",
                "args": {
                    "CommandLine": "git add -A && git commit -m 'init'",
                    "Cwd": str(repo),
                },
            },
        },
        repo_root=repo,
    )
    assert commit_resp.get("decision") == "allow"

    stop_resp = handle_hook_payload(
        {
            "hookEventName": "Stop",
            "cwd": str(repo),
            "fullyIdle": True,
            "conversationId": "conv-unborn-clean",
        },
        repo_root=repo,
    )
    assert "exit status 128" not in str(stop_resp.get("reason", ""))
    assert "[Rule 0 Diff Fail-Closed]" not in str(stop_resp.get("reason", ""))
    stop_resp_2 = handle_hook_payload(
        {
            "hookEventName": "Stop",
            "cwd": str(repo),
            "fullyIdle": True,
            "conversationId": "conv-unborn-clean",
        },
        repo_root=repo,
    )
    assert stop_resp_2.get("decision") == "stop"


def test_unborn_head_still_blocks_violations_and_non_git_fails_closed(tmp_path: Path) -> None:
    repo = _init_unborn_repo(tmp_path, profile="profile_a")
    (repo / "src").mkdir()
    (repo / "src" / "bad.py").write_text(
        "def risky() -> None:\n    try:\n        pass\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True, timeout=15.0)
    cfg = load_config(repo)

    viols = audit_diff_rule0_invariants(repo, config=cfg, staged=False)
    joined = "\n".join(viols)
    assert "[Diff BroadExcept]" in joined
    assert "[Diff MissingTests]" in joined

    # Non-git directory MUST still fail closed (never silently fall back to empty tree)
    non_git = tmp_path / "not_a_git_repo"
    non_git.mkdir()
    (non_git / "AGENTS.md").write_text("# Not Git\n", encoding="utf-8")
    assert resolve_git_head_or_empty_tree(non_git) == "HEAD"
    with pytest.raises(RuntimeError, match="git inspection failed"):
        compute_code_diff_sha256(non_git, config=cfg)
