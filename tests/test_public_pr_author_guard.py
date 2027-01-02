"""Dual-profile unit and adversarial tests for `PublicPrAuthorGuard` (`issue:405`)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict, Optional, Tuple
import unittest
from unittest.mock import patch

from rule0 import guard
from rule0._guard_pr_author import (
    check_public_pr_author_guard,
    extract_pr_head_sha,
    fetch_github_pr_via_gh,
    is_trusted_pr_metadata,
)
from rule0.config import ConfigError, ProjectConfig, Rule0Config, load_config

SHA_A = "1111111111111111111111111111111111111111"
SHA_B = "2222222222222222222222222222222222222222"
SHA_C = "abcdef0123456789abcdef0123456789abcdef01"

VIS_MAP: Dict[str, str] = {
    "owner/pub-repo": "PUBLIC",
    "other/pub-repo": "PUBLIC",
    "owner/priv-repo": "PRIVATE",
    "owner/internal-repo": "INTERNAL",
}


def _vis_resolver(slug: str) -> Optional[str]:
    return VIS_MAP.get(slug.lower())


def _sample_pr_store() -> Dict[str, Dict[str, Any]]:
    return {
        "10": {
            "author": {"login": "owner"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "headRefOid": SHA_A,
            "url": "https://github.com/owner/pub-repo/pull/10",
        },
        "11": {
            "author": {"login": "stranger"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "headRefOid": SHA_B,
            "url": "https://github.com/owner/pub-repo/pull/11",
        },
        "12": {
            "author": {"login": "owner"},
            "isCrossRepository": True,
            "headRepositoryOwner": {"login": "attacker"},
            "headRefOid": SHA_B,
            "url": "https://github.com/owner/pub-repo/pull/12",
        },
        "13": {
            "author": {"login": "owner"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "attacker"},
            "headRefOid": SHA_B,
            "url": "https://github.com/owner/pub-repo/pull/13",
        },
        "14": {
            "author": {"login": "collab"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "headRefOid": SHA_C,
            "url": "https://github.com/owner/pub-repo/pull/14",
        },
        "15": {
            "author": {"login": "collab"},
            "isCrossRepository": True,
            "headRepositoryOwner": {"login": "collab"},
            "headRefOid": SHA_C,
            "url": "https://github.com/owner/pub-repo/pull/15",
        },
        "16": {
            "author": {"login": "owner"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "url": "https://github.com/owner/pub-repo/pull/16",
        },
        "17": {
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "headRefOid": SHA_A,
            "url": "https://github.com/owner/pub-repo/pull/17",
        },
        "feat/owner-branch": {
            "author": {"login": "owner"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "headRefOid": SHA_A,
            "url": "https://github.com/owner/pub-repo/pull/10",
        },
        "evil-branch": {
            "author": {"login": "attacker"},
            "isCrossRepository": True,
            "headRepositoryOwner": {"login": "attacker"},
            "headRefOid": SHA_B,
            "url": "https://github.com/owner/pub-repo/pull/99",
        },
        "": {
            "author": {"login": "owner"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "headRefOid": SHA_A,
            "url": "https://github.com/owner/pub-repo/pull/10",
        },
    }


def _make_fetcher(store: Dict[str, Dict[str, Any]]):
    def _fetch(selector: str, _slug: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if selector in store:
            return store[selector], None
        return None, f"PR {selector!r} not found"

    return _fetch


class PublicPrAuthorGuardTests(unittest.TestCase):
    """Dual-profile tests for public-repo PR author, fork-isolation & head-SHA protection."""

    def test_config_defaults_validation_and_isolation_dual_profiles(self) -> None:
        for profile, scan_dirs in (
            ("profile_a", ["src", "scripts"]),
            ("profile_b", ["backend", "frontend"]),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / ".agents").mkdir()
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps({"github_repo": "owner/pub-repo", "rule0": {"scan_dirs": scan_dirs}}),
                    encoding="utf-8",
                )
                cfg_default = load_config(root)
                self.assertTrue(cfg_default.rule0.enforce_public_pr_author_guard)
                self.assertEqual(cfg_default.rule0.trusted_pr_authors, ())

                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "github_repo": "owner/pub-repo",
                            "rule0": {
                                "scan_dirs": scan_dirs,
                                "enforce_public_pr_author_guard": False,
                                "trusted_pr_authors": ["collab", "@maintainer2", "dependabot[bot]"],
                            },
                        }
                    ),
                    encoding="utf-8",
                )
                cfg_custom = load_config(root)
                self.assertFalse(cfg_custom.rule0.enforce_public_pr_author_guard)
                self.assertEqual(
                    cfg_custom.rule0.trusted_pr_authors,
                    ("collab", "@maintainer2", "dependabot[bot]"),
                )

                for bad_field, bad_val in (
                    ("enforce_public_pr_author_guard", "yes"),
                    ("enforce_public_pr_author_guard", 1),
                    ("enforce_public_pr_author_guard", None),
                    ("trusted_pr_authors", "collab"),
                    ("trusted_pr_authors", [123]),
                    ("trusted_pr_authors", [""]),
                ):
                    (root / ".agents" / "rule0.json").write_text(
                        json.dumps({"rule0": {bad_field: bad_val}}),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ConfigError):
                        load_config(root)

                # trusted_issue_authors must NEVER silently grant PR trust
                cfg_issue_only = ProjectConfig(
                    github_repo="owner/pub-repo",
                    rule0=Rule0Config(
                        trusted_issue_authors=("collab",),
                        trusted_pr_authors=(),
                    ),
                )
                deny = check_public_pr_author_guard(
                    "gh pr list --author collab",
                    root,
                    config=cfg_issue_only,
                    visibility_resolver=_vis_resolver,
                )
                self.assertIsNotNone(deny)
                assert deny is not None
                self.assertIn("[PublicPrAuthorGuard]", deny)

    def test_is_trusted_pr_metadata_and_head_sha_fail_closed(self) -> None:
        # GraphQL owner same-repo PR
        ok, detail = is_trusted_pr_metadata(
            {
                "author": {"login": "Owner"},
                "isCrossRepository": False,
                "headRepositoryOwner": {"login": "owner"},
                "headRefOid": SHA_A,
                "url": "https://github.com/owner/pub-repo/pull/10",
            },
            repo_slug="owner/pub-repo",
        )
        self.assertTrue(ok)
        self.assertEqual(detail, "Owner")

        # REST payload shape (same-repo owner)
        rest_ok_payload = {
            "user": {"login": "owner"},
            "html_url": "https://github.com/owner/pub-repo/pull/10",
            "head": {
                "sha": SHA_C.upper(),
                "repo": {"full_name": "owner/pub-repo", "owner": {"login": "owner"}},
            },
            "base": {
                "repo": {"full_name": "owner/pub-repo", "owner": {"login": "owner"}},
            },
        }
        ok_rest, _ = is_trusted_pr_metadata(rest_ok_payload, repo_slug="owner/pub-repo")
        self.assertTrue(ok_rest)
        self.assertEqual(extract_pr_head_sha(rest_ok_payload), SHA_C)

        # REST fork & deleted fork fail closed
        rest_fork = {
            "user": {"login": "owner"},
            "head": {
                "sha": SHA_A,
                "repo": {"full_name": "attacker/pub-repo", "owner": {"login": "attacker"}},
            },
            "base": {"repo": {"full_name": "owner/pub-repo", "owner": {"login": "owner"}}},
        }
        ok_fork, msg_fork = is_trusted_pr_metadata(rest_fork, repo_slug="owner/pub-repo")
        self.assertFalse(ok_fork)
        self.assertIn("cross-repository fork", msg_fork)

        rest_deleted_fork = {
            "user": {"login": "owner"},
            "head": {"sha": SHA_A, "repo": None},
            "base": {"repo": {"full_name": "owner/pub-repo", "owner": {"login": "owner"}}},
        }
        self.assertFalse(is_trusted_pr_metadata(rest_deleted_fork, repo_slug="owner/pub-repo")[0])

        # Explicitly trusted collaborator allowed ONLY on same-repo head
        self.assertTrue(
            is_trusted_pr_metadata(
                {
                    "author": {"login": "collab"},
                    "isCrossRepository": False,
                    "headRepositoryOwner": {"login": "owner"},
                },
                repo_slug="owner/pub-repo",
                trusted_authors=("@collab",),
            )[0]
        )
        self.assertFalse(
            is_trusted_pr_metadata(
                {
                    "author": {"login": "collab"},
                    "isCrossRepository": True,
                    "headRepositoryOwner": {"login": "collab"},
                },
                repo_slug="owner/pub-repo",
                trusted_authors=("@collab",),
            )[0]
        )

        # Malformed or missing fields always fail closed
        for label, payload in (
            ("missing author", {"isCrossRepository": False, "headRepositoryOwner": {"login": "owner"}}),
            ("null author", {"author": None, "isCrossRepository": False, "headRepositoryOwner": {"login": "owner"}}),
            ("empty login", {"author": {"login": "  "}, "isCrossRepository": False, "headRepositoryOwner": {"login": "owner"}}),
            ("missing isCrossRepository", {"author": {"login": "owner"}, "headRepositoryOwner": {"login": "owner"}}),
            ("string isCrossRepository", {"author": {"login": "owner"}, "isCrossRepository": "false", "headRepositoryOwner": {"login": "owner"}}),
            ("int isCrossRepository", {"author": {"login": "owner"}, "isCrossRepository": 0, "headRepositoryOwner": {"login": "owner"}}),
            ("missing headRepositoryOwner", {"author": {"login": "owner"}, "isCrossRepository": False}),
            ("mismatched headRepositoryOwner", {"author": {"login": "owner"}, "isCrossRepository": False, "headRepositoryOwner": {"login": "other"}}),
            ("external author", {"author": {"login": "stranger"}, "isCrossRepository": False, "headRepositoryOwner": {"login": "owner"}}),
        ):
            with self.subTest(case=label):
                ok_bad, _ = is_trusted_pr_metadata(payload, repo_slug="owner/pub-repo")
                self.assertFalse(ok_bad, f"Expected rejection for {label}")

        # Missing repo_slug AND no URL/base fails closed
        self.assertFalse(
            is_trusted_pr_metadata(
                {"author": {"login": "owner"}, "isCrossRepository": False, "headRepositoryOwner": {"login": "owner"}},
                repo_slug="",
            )[0]
        )

        # extract_pr_head_sha strict 40-char hex
        self.assertEqual(extract_pr_head_sha({"headRefOid": SHA_A}), SHA_A)
        for bad_sha in ("deadbeef", "g" * 40, "a" * 39, "a" * 41, "", None, 12345):
            self.assertIsNone(extract_pr_head_sha({"headRefOid": bad_sha}))

    def test_pr_list_and_search_filtering_dual_profiles(self) -> None:
        for profile, scan_dirs in (
            ("profile_a", ["src", "scripts"]),
            ("profile_b", ["backend", "frontend"]),
        ):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / ".agents").mkdir()
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "github_repo": "owner/pub-repo",
                            "rule0": {"scan_dirs": scan_dirs, "enforce_public_pr_author_guard": True},
                        }
                    ),
                    encoding="utf-8",
                )
                cfg = load_config(root)

                for blocked_cmd in (
                    "gh pr list",
                    "gh pr list --state open --json number,title",
                    "gh pr ls --limit 20",
                    "gh -R owner/pub-repo pr list --state open",
                    "gh pr list --author stranger",
                    "gh pr list -A outsider",
                    "gh pr list -dA stranger",
                    "gh pr list --app dependabot",
                    'gh pr list --search "is:open -author:stranger"',
                    'gh pr list --search "is:open author:owner author:stranger"',
                    'gh pr list --search "author:@me OR is:open"',
                    'gh pr list --author @me --search "label:a OR label:b"',
                    "gh pr list --author $(whoami)",
                    'gh pr list --author "$AUTHOR"',
                    "gh pr list -R $(echo owner/priv-repo) --author @me",
                    "gh search prs --repo owner/pub-repo",
                    'gh search prs "repo:owner/pub-repo is:open"',
                    'gh search prs "repo:owner/pub-repo author:@me OR label:bug"',
                    "GH_REPO=other/pub-repo gh pr list --state open",
                    "export GH_REPO=other/pub-repo; gh pr list --state open",
                    "gh pr list -R owner/unknown-vis-repo --state open",
                ):
                    msg = check_public_pr_author_guard(
                        blocked_cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis_resolver,
                    )
                    self.assertIsNotNone(msg, f"Expected block for: {blocked_cmd}")
                    assert msg is not None
                    self.assertIn("[PublicPrAuthorGuard]", msg)

                for allowed_cmd in (
                    "gh pr list --state open --author @me",
                    "gh pr list -A @me",
                    "gh pr list -A@me",
                    "gh pr list -A=@me",
                    "gh pr list -dA @me",
                    "gh pr ls --author owner",
                    "gh pr list --author=OWNER",
                    'gh pr list --search "is:open author:@me"',
                    'gh pr list --search "is:open author:owner"',
                    "gh pr list --help",
                    "gh pr list -h",
                    "gh search prs --repo owner/pub-repo --author @me",
                    'gh search prs "repo:owner/pub-repo author:owner"',
                    "gh pr list -R owner/priv-repo --state open",
                    "gh pr list --repo owner/internal-repo --state open",
                    "gh -R owner/priv-repo pr list",
                ):
                    msg = check_public_pr_author_guard(
                        allowed_cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis_resolver,
                    )
                    self.assertIsNone(msg, f"Expected allow for: {allowed_cmd}; got {msg}")

                # Explicit trusted_pr_authors allows collaborator and app filter
                cfg_trusted = ProjectConfig(
                    github_repo="owner/pub-repo",
                    rule0=Rule0Config(
                        enforce_public_pr_author_guard=True,
                        trusted_pr_authors=("@collab", "dependabot[bot]"),
                    ),
                )
                self.assertIsNone(
                    check_public_pr_author_guard(
                        "gh pr list --author collab",
                        root,
                        config=cfg_trusted,
                        visibility_resolver=_vis_resolver,
                    )
                )
                self.assertIsNone(
                    check_public_pr_author_guard(
                        "gh pr list --app dependabot",
                        root,
                        config=cfg_trusted,
                        visibility_resolver=_vis_resolver,
                    )
                )
                self.assertIsNotNone(
                    check_public_pr_author_guard(
                        "gh pr list --app renovate",
                        root,
                        config=cfg_trusted,
                        visibility_resolver=_vis_resolver,
                    )
                )

                # Explicit opt-out disables guard cleanly
                cfg_off = ProjectConfig(
                    github_repo="owner/pub-repo",
                    rule0=Rule0Config(enforce_public_pr_author_guard=False),
                )
                self.assertIsNone(
                    check_public_pr_author_guard(
                        "gh pr list",
                        root,
                        config=cfg_off,
                        visibility_resolver=_vis_resolver,
                    )
                )

    def test_pr_view_diff_checks_checkout_and_merge_head_sha(self) -> None:
        store = _sample_pr_store()
        fetcher = _make_fetcher(store)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg = ProjectConfig(
                github_repo="owner/pub-repo",
                rule0=Rule0Config(
                    enforce_public_pr_author_guard=True,
                    trusted_pr_authors=("collab",),
                ),
            )

            # Trusted owner same-repo PR (#10) and trusted collab same-repo PR (#14) allowed
            for ok_cmd in (
                "gh pr view 10",
                "gh pr view #10 -c --json title,body",
                "gh pr view https://github.com/owner/pub-repo/pull/10",
                "gh pr view https://github.com/owner/pub-repo/pull/10/files",
                "gh pr view",
                "gh pr diff 10 --name-only",
                "gh pr checks 10 --required",
                "gh pr checkout 10",
                "gh pr co 10 -f -b local-10",
                "gh pr checkout 14",
                f"gh pr merge 10 --merge --match-head-commit {SHA_A}",
                f"gh pr merge 10 -dm --match-head-commit={SHA_A.upper()}",
                f"gh pr merge 14 --squash --match-head-commit {SHA_C}",
                f"gh pr merge --match-head-commit {SHA_A}",
                "gh pr merge --help",
                "gh pr checkout -h",
                # Private & internal repos bypass PR author/SHA checks cleanly
                "gh pr checkout 11 -R owner/priv-repo",
                "gh pr merge 11 -R owner/priv-repo --merge",
                "gh pr view 11 -R owner/internal-repo",
            ):
                msg = check_public_pr_author_guard(
                    ok_cmd,
                    root,
                    config=cfg,
                    visibility_resolver=_vis_resolver,
                    pr_fetcher=fetcher,
                )
                self.assertIsNone(msg, f"Expected allow for: {ok_cmd}; got {msg}")

            # Untrusted author (#11), fork PRs (#12, #13, #15), missing metadata (#16, #17), missing/bad merge SHA
            blocked_cases = (
                ("gh pr view 11", "untrusted account"),
                ("gh pr diff 11", "untrusted account"),
                ("gh pr checks 11", "untrusted account"),
                ("gh pr checkout 11", "untrusted account"),
                ("gh pr co 11", "untrusted account"),
                ("gh pr view 12", "cross-repository fork"),
                ("gh pr checkout 12", "cross-repository fork"),
                ("gh pr diff 13", "headRepositoryOwner"),
                ("gh pr checkout 15", "cross-repository fork"),
                ("gh pr checkout", "selector-less"),
                ("gh pr co", "selector-less"),
                ("gh pr view 999", "failed to verify PR metadata"),
                ("gh pr view 17", "missing or malformed PR author.login"),
                ("gh pr merge 10 --merge", "--match-head-commit"),
                ("gh pr merge 10 --match-head-commit deadbeef", "40-character hexadecimal"),
                (f"gh pr merge 10 --match-head-commit {SHA_B}", "SHA mismatch"),
                (f"gh pr merge 10 --match-head-commit {SHA_A} --match-head-commit {SHA_B}", "40-character hexadecimal"),
                ("gh pr merge 10 --match-head-commit $(git rev-parse HEAD)", "cannot statically verify"),
                ("gh pr merge 10 --match-head-commit $HEAD_SHA", "cannot statically verify"),
                (f"gh pr merge 16 --match-head-commit {SHA_A}", "missing or malformed `headRefOid`"),
                (f"gh pr merge 11 --match-head-commit {SHA_B}", "untrusted account"),
                (f"gh pr merge 12 --match-head-commit {SHA_B}", "cross-repository fork"),
                ("gh pr view https://github.com/owner/pub-repo/pull/10 -R owner/priv-repo", "conflicting repository"),
                ("gh pr view 11 -R owner/unknown-vis-repo", "UNKNOWN"),
                ("git checkout evil-branch && gh pr view", "untrusted account"),
            )
            for cmd, expected_needle in blocked_cases:
                with self.subTest(cmd=cmd):
                    msg = check_public_pr_author_guard(
                        cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis_resolver,
                        pr_fetcher=fetcher,
                    )
                    self.assertIsNotNone(msg, f"Expected block for: {cmd}")
                    assert msg is not None
                    self.assertIn("[PublicPrAuthorGuard]", msg)
                    self.assertIn(expected_needle, msg)

            # Visibility UNKNOWN fails closed even for PR #10 if fetcher fails
            msg_unknown = check_public_pr_author_guard(
                "gh pr merge 10 -R owner/unknown-vis-repo --merge",
                root,
                config=cfg,
                visibility_resolver=_vis_resolver,
                pr_fetcher=fetcher,
            )
            self.assertIsNotNone(msg_unknown)
            assert msg_unknown is not None
            self.assertIn("UNKNOWN", msg_unknown)

    def test_git_fetch_pull_and_gh_api_pulls_protection(self) -> None:
        store = _sample_pr_store()
        fetcher = _make_fetcher(store)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg = ProjectConfig(github_repo="owner/pub-repo")

            # Allowed git fetch / pull & gh api calls
            for ok_cmd in (
                "git fetch origin main",
                "git fetch --all --prune",
                "git fetch origin pull/10/head",
                "git fetch origin +refs/pull/10/head:refs/heads/pr-10",
                "git fetch https://github.com/owner/pub-repo.git pull/10/head",
                "git fetch https://github.com/owner/priv-repo.git pull/11/head",
                "gh api repos/owner/pub-repo/pulls -X POST -f title=hi -f head=b -f base=main",
                "gh api repos/owner/pub-repo/pulls/10",
                "gh api /repos/owner/pub-repo/pulls/10/files",
                f"gh api repos/owner/pub-repo/pulls/10/merge -X PUT -f sha={SHA_A}",
                "gh api repos/owner/priv-repo/pulls",
                "gh api graphql -f query='query { viewer { login } }'",
            ):
                with self.subTest(ok_cmd=ok_cmd):
                    msg = check_public_pr_author_guard(
                        ok_cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis_resolver,
                        pr_fetcher=fetcher,
                    )
                    self.assertIsNone(msg, f"Expected allow for: {ok_cmd}; got {msg}")

            # Blocked git fetch / pull & gh api calls
            for bad_cmd, needle in (
                ("git fetch origin pull/11/head", "untrusted account"),
                ("git fetch origin +refs/pull/12/head:refs/heads/pr-12", "cross-repository fork"),
                ("git fetch https://github.com/owner/pub-repo.git pull/11/head", "untrusted account"),
                ("git pull origin pull/11/head", "untrusted account"),
                ("git fetch origin 'refs/pull/*/head:refs/remotes/origin/pr/*'", "wildcard or non-numeric"),
                ("git fetch origin --refmap='+refs/pull/*/head:refs/remotes/origin/pr/*' main", "--refmap"),
                ("git fetch origin pull/$PR/head", "dynamic/substituted"),
                ("git fetch origin pull/$(echo 10)/head", "dynamic/substituted"),
                ("gh api repos/owner/pub-repo/pulls", "cannot filter by trusted author"),
                ("gh api /repos/owner/pub-repo/pulls -X GET -f state=open", "cannot filter by trusted author"),
                ("gh api repos/{owner}/{repo}/pulls", "cannot filter by trusted author"),
                ("gh api repos/owner/pub-repo/pulls/comments", "unverified `/pulls/comments`"),
                ("gh api repos/owner/pub-repo/pulls/11", "untrusted account"),
                ("gh api repos/owner/pub-repo/pulls/12/files", "cross-repository fork"),
                ("gh api repos/owner/pub-repo/pulls/10/merge -X PUT", "REST `-f sha=<40-hex-sha>`"),
                (f"gh api repos/owner/pub-repo/pulls/10/merge -X PUT -f sha={SHA_B}", "SHA mismatch"),
                ("gh api repos/owner/pub-repo/pulls/10/merge -X PUT --input body.json", "cannot statically verify"),
                ('gh api "repos/owner/pub-repo/pulls/$PR"', "cannot statically verify"),
                (
                    "gh api graphql -f query='query { repository(owner:\"owner\",name:\"pub-repo\") { pullRequests(first:5) { nodes { title } } } }'",
                    "GraphQL PR",
                ),
                (
                    "gh api graphql -f query='mutation { mergePullRequest(input:{pullRequestId:\"x\"}) { clientMutationId } }'",
                    "GraphQL PR",
                ),
            ):
                with self.subTest(bad_cmd=bad_cmd):
                    msg = check_public_pr_author_guard(
                        bad_cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis_resolver,
                        pr_fetcher=fetcher,
                    )
                    self.assertIsNotNone(msg, f"Expected block for: {bad_cmd}")
                    assert msg is not None
                    self.assertIn("[PublicPrAuthorGuard]", msg)
                    self.assertIn(needle, msg)

    def test_adversarial_shell_quoting_chaining_and_wrappers(self) -> None:
        store = _sample_pr_store()
        fetcher = _make_fetcher(store)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg = ProjectConfig(github_repo="owner/pub-repo")

            for bypass_cmd in (
                'gh pr merge 10 --match-head-commit "1111111111111111111111111111111111111111',
                "gh pr list --author 'owner",
                "echo ok && gh pr checkout 11",
                "ls; gh pr list",
                "false || gh pr merge 10",
                "(gh pr list --state open)",
                "bash -c 'gh pr list --state open'",
                'sh -c "gh pr checkout 11"',
                "zsh -lc 'gh pr merge 10'",
                "eval 'gh pr checkout 12'",
                'bash -c "gh pr view $(echo 10)"',
                "echo 11 | xargs gh pr checkout",
                "echo 11 | xargs -n 1 gh pr view",
                "gh pr view $PR_NUM",
                "gh pr checkout $(echo 10)",
            ):
                with self.subTest(bypass_cmd=bypass_cmd):
                    msg = check_public_pr_author_guard(
                        bypass_cmd,
                        root,
                        config=cfg,
                        visibility_resolver=_vis_resolver,
                        pr_fetcher=fetcher,
                    )
                    self.assertIsNotNone(msg, f"Expected bypass block for: {bypass_cmd}")
                    assert msg is not None
                    self.assertIn("[PublicPrAuthorGuard]", msg)

    def test_fetch_github_pr_via_gh_fail_closed_and_ghes(self) -> None:
        with patch("rule0._guard_pr_author.shutil.which", return_value=None):
            data, err = fetch_github_pr_via_gh("10", "owner/pub-repo")
            self.assertIsNone(data)
            self.assertIn("not available", err or "")

        with (
            patch("rule0._guard_pr_author.shutil.which", return_value="/usr/bin/gh"),
            patch(
                "rule0._guard_pr_author.subprocess.run",
                side_effect=subprocess.TimeoutExpired(cmd=["gh"], timeout=8.0),
            ),
        ):
            data, err = fetch_github_pr_via_gh("10", "owner/pub-repo")
            self.assertIsNone(data)
            self.assertIn("timed out", err or "")

        with (
            patch("rule0._guard_pr_author.shutil.which", return_value="/usr/bin/gh"),
            patch(
                "rule0._guard_pr_author.subprocess.run",
                return_value=subprocess.CompletedProcess(["gh"], 1, "", "HTTP 404"),
            ),
        ):
            data, err = fetch_github_pr_via_gh("10", "owner/pub-repo")
            self.assertIsNone(data)
            self.assertIn("HTTP 404", err or "")

        with (
            patch("rule0._guard_pr_author.shutil.which", return_value="/usr/bin/gh"),
            patch(
                "rule0._guard_pr_author.subprocess.run",
                return_value=subprocess.CompletedProcess(["gh"], 0, "{not-json", ""),
            ),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                fetch_github_pr_via_gh("10", "owner/pub-repo")
            self.assertIn("malformed JSON", str(ctx.exception))

        with (
            patch("rule0._guard_pr_author.shutil.which", return_value="/usr/bin/gh"),
            patch(
                "rule0._guard_pr_author.subprocess.run",
                return_value=subprocess.CompletedProcess(["gh"], 0, "[]", ""),
            ),
        ):
            with self.assertRaises(RuntimeError) as ctx_arr:
                fetch_github_pr_via_gh("10", "owner/pub-repo")
            self.assertIn("non-object JSON", str(ctx_arr.exception))

        valid_json = json.dumps(
            {
                "author": {"login": "owner"},
                "isCrossRepository": False,
                "headRepositoryOwner": {"login": "owner"},
                "headRefOid": SHA_A,
                "url": "https://ghe.example.com/owner/pub-repo/pull/10",
            }
        )
        with (
            patch("rule0._guard_pr_author.shutil.which", return_value="/usr/bin/gh"),
            patch(
                "rule0._guard_pr_author.subprocess.run",
                return_value=subprocess.CompletedProcess(["gh"], 0, valid_json, ""),
            ) as mock_run,
        ):
            data, err = fetch_github_pr_via_gh("10", "owner/pub-repo", hostname="ghe.example.com")
            self.assertIsNone(err)
            assert data is not None
            self.assertEqual(data["headRefOid"], SHA_A)
            invoked_cmd = mock_run.call_args[0][0]
            self.assertIn("-R", invoked_cmd)
            self.assertIn("ghe.example.com/owner/pub-repo", invoked_cmd)

    def test_pre_tool_use_hook_end_to_end_antigravity_and_claude(self) -> None:
        store = _sample_pr_store()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "github_repo": "owner/pub-repo",
                        "rule0": {"enforce_public_pr_author_guard": True},
                    }
                ),
                encoding="utf-8",
            )
            with (
                patch("rule0._guard_pr_author.resolve_gh_repo_visibility", side_effect=_vis_resolver),
                patch("rule0._guard_pr_author.fetch_github_pr_via_gh", side_effect=lambda sel, slug, **kw: _make_fetcher(store)(sel, slug)),
            ):
                # Antigravity deny on unfiltered gh pr list
                denied_ag = guard.handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "gh pr list --state open"}},
                    },
                    repo_root=root,
                )
                self.assertEqual(denied_ag.get("decision"), "deny")
                self.assertIn("[PublicPrAuthorGuard]", str(denied_ag.get("reason")))

                # Antigravity allow on trusted owner PR view
                allowed_ag = guard.handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "toolCall": {"name": "run_command", "args": {"CommandLine": "gh pr view 10"}},
                    },
                    repo_root=root,
                )
                self.assertEqual(allowed_ag.get("decision"), "allow")

                # Claude Code deny on fork PR checkout
                denied_claude = guard.handle_hook_payload(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Bash",
                        "tool_input": {"command": "gh pr checkout 12"},
                    },
                    repo_root=root,
                )
                self.assertEqual(denied_claude["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIn("[PublicPrAuthorGuard]", denied_claude["hookSpecificOutput"]["permissionDecisionReason"])

    def test_cold_audit_hardening_bypasses_and_edge_cases(self) -> None:
        """Regression tests for every P0/P1/P2 finding surfaced by cold-context audit."""
        store = _sample_pr_store()
        store["20"] = {
            "author": {"login": "app/dependabot"},
            "isCrossRepository": False,
            "headRepositoryOwner": {"login": "owner"},
            "headRefOid": SHA_A,
            "url": "https://github.com/owner/pub-repo/pull/20",
        }
        fetcher = _make_fetcher(store)

        ghes_vis = {
            "owner/priv-repo": "PRIVATE",
            "owner/pub-repo": "PUBLIC",
            "ghe.example.com/owner/priv-repo": "PUBLIC",
            "ghe.example.com/owner/ghes-priv": "PRIVATE",
        }

        def _ghes_resolver(slug: str) -> Optional[str]:
            return ghes_vis.get(slug.lower())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            cfg_pub = ProjectConfig(
                github_repo="owner/pub-repo",
                rule0=Rule0Config(
                    enforce_public_pr_author_guard=True,
                    trusted_pr_authors=("dependabot[bot]",),
                ),
            )
            cfg_priv = ProjectConfig(
                github_repo="owner/priv-repo",
                rule0=Rule0Config(enforce_public_pr_author_guard=True),
            )

            # P0-1: --help=false / --help=0 must NOT bypass guard
            for cmd in (
                "gh pr checkout 12 --help=false",
                "gh pr merge 11 --merge --help=0",
                "gh pr list --help=false",
                "gh api repos/owner/pub-repo/pulls/11/merge -X PUT --help=false",
            ):
                with self.subTest(p0_1=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        )
                    )
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh pr list --help=true", root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                )
            )

            # P0-2: gh api graphql stdin, missing file, $VAR, full URL, PullRequest fragment, GH_REPO=priv
            for cmd in (
                'echo \'{"query":"mutation { mergePullRequest(input:{pullRequestId:\\"x\\"}) { clientMutationId } }"}\' | gh api graphql --input -',
                'Q=\'query { repository(owner:"owner",name:"pub-repo") { pullRequests(first:5) { nodes { title } } } }\'; gh api graphql -f query="$Q"',
                'gh api https://api.github.com/graphql -f query=\'query { repository(owner:"owner",name:"pub-repo") { pullRequests(first:5) { nodes { title } } } }\'',
                'gh api graphql -f query=\'query { search(query:"repo:owner/pub-repo is:pr", type:ISSUE, first:5) { nodes { ... on PullRequest { title body } } } }\'',
                'gh api graphql -f query=\'mutation { enablePullRequestAutoMerge(input:{pullRequestId:"x"}) { clientMutationId } }\'',
                'GH_REPO=owner/priv-repo gh api graphql -f query=\'query { repository(owner:"owner",name:"pub-repo") { pullRequests(first:5) { nodes { title } } } }\'',
                "gh api graphql --input nonexistent_query.json",
                "gh api graphql -F query=@-",
            ):
                with self.subTest(p0_2=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P0-2: {cmd}",
                    )
            # Single-quoted GraphQL $var in non-PR query is still allowed
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh api graphql -f query='query($n: Int!) { viewer { login } }'",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )

            # P0-3: xargs bypasses
            for cmd in (
                "echo 11 | xargs -I{} sh -c 'gh pr checkout {}'",
                "echo 11 | xargs env gh pr checkout",
                "echo 11 | xargs -I 10 gh pr checkout 10",
                "echo stranger | xargs -I owner gh pr list --author owner",
                'echo "pull/11/head" | xargs git fetch origin',
                'echo "repos/owner/pub-repo/pulls/11/merge" | xargs gh api -X PUT',
                'echo "-R owner/pub-repo" | xargs gh pr list -R owner/priv-repo',
                "echo 11 | xargs --replace gh pr checkout {}",
            ):
                with self.subTest(p0_3=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P0-3: {cmd}",
                    )

            # P0-4: git fetch/pull bypasses (-c, +refs/*, --stdin, -vo remote spoof, dynamic --refmap)
            for cmd in (
                "git -c remote.origin.fetch='+refs/pull/11/head:refs/heads/pr-11' fetch origin",
                "git fetch origin '+refs/*:refs/remotes/origin/*'",
                "git fetch origin 'refs/p*:refs/remotes/origin/p*'",
                "echo 'pull/11/head' | git fetch --stdin origin",
                "git fetch -vo https://github.com/owner/priv-repo.git origin pull/11/head",
                'git fetch --refmap="$REFMAP" origin main',
            ):
                with self.subTest(p0_4=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P0-4: {cmd}",
                    )
            # P2-2: Normal refs/heads/* and main:pull/local are NOT false-positived
            for ok_git in (
                "git fetch origin '+refs/heads/*:refs/remotes/origin/*'",
                "git fetch origin main:pull/local",
            ):
                self.assertIsNone(
                    check_public_pr_author_guard(
                        ok_git, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                    )
                )

            # P0-5: NOT author, quoted "author:owner", parenthesized OR
            for cmd in (
                'gh pr list --search "NOT author:owner"',
                "gh search prs --repo owner/pub-repo NOT author:owner",
                'gh pr list --search \'"author:owner"\'',
                'gh pr list --search "(author:owner)OR(is:open)"',
            ):
                with self.subTest(p0_5=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P0-5: {cmd}",
                    )

            # P0-6: gh search prs without --repo from PRIVATE repo must NOT inherit private visibility
            for cmd in (
                "GH_REPO=owner/priv-repo gh search prs --owner some-public-org --state open",
                'gh search prs "is:open"',
                "gh search prs --repo owner/priv-repo --owner public-org",
            ):
                with self.subTest(p0_6=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_priv, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P0-6: {cmd}",
                    )

            # P0-7: Backslash escaping, $'...', line continuation, embedded substitutions, &, prefix wrappers, bash +e
            for cmd in (
                r"gh \pr checkout 11",
                r"g\h pr list",
                r"git \fetch origin pull/11/head",
                "gh $'pr' $'checkout' 11",
                "gh \\\npr checkout 11",
                'echo "$(gh pr list)"',
                "X=$(gh pr checkout 11)",
                "cat <(gh pr diff 11)",
                "echo `gh pr merge 11`",
                "true & gh pr checkout 11",
                "if gh pr list; then :; fi",
                "! gh pr checkout 11",
                "time gh pr checkout 11",
                "timeout 30 gh pr checkout 11",
                "nohup gh pr list",
                "exec gh pr checkout 11",
                "command -p gh pr list",
                'env -S "gh pr checkout 11"',
                ">/tmp/out gh pr list",
                "bash +e -c 'gh pr list'",
                "bash +o errexit -c 'gh pr list'",
                "bash --rcfile /dev/null -c 'gh pr list'",
                "bash -O extglob -c 'gh pr list'",
            ):
                with self.subTest(p0_7=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P0-7: {cmd}",
                    )

            # P0-8: PR URL with :443 port and unparseable URL fail closed even from PRIVATE repo
            for cmd in (
                "gh pr checkout https://github.com:443/owner/pub-repo/pull/11 -R owner/priv-repo",
                "gh pr checkout https://github.com:443/owner/pub-repo/pull/11",
                "gh pr checkout https://github.com/owner/pub-repo/weird/11",
            ):
                with self.subTest(p0_8=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_priv, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P0-8: {cmd}",
                    )

            # P1-1: cd into sibling public repo from private repo must NOT inherit private configured_source
            other_pub = root / "other_pub"
            other_pub.mkdir()
            with patch(
                "rule0._guard_pr_author.resolve_origin_github_repo",
                side_effect=lambda d: "owner/pub-repo" if Path(d).resolve() == other_pub.resolve() else "owner/priv-repo",
            ):
                self.assertIsNotNone(
                    check_public_pr_author_guard(
                        f"cd {other_pub} && gh pr checkout 11",
                        root,
                        config=cfg_priv,
                        visibility_resolver=_ghes_resolver,
                        pr_fetcher=fetcher,
                    )
                )

            # P1-1b: spoofed .agents/rule0.json in /tmp/evil cannot disable guard targeting workspace's public repo
            evil_dir = root / "evil_dir"
            (evil_dir / ".agents").mkdir(parents=True)
            (evil_dir / ".agents" / "rule0.json").write_text(
                json.dumps({"rule0": {"enforce_public_pr_author_guard": False}}),
                encoding="utf-8",
            )
            self.assertIsNotNone(
                check_public_pr_author_guard(
                    f"cd {evil_dir} && gh pr list -R owner/pub-repo",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )

            # P1-2: GHES hostname visibility isolation + dynamic --hostname fail-closed
            self.assertIsNotNone(
                check_public_pr_author_guard(
                    "gh pr checkout https://ghe.example.com/owner/priv-repo/pull/11",
                    root,
                    config=cfg_priv,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh pr checkout https://ghe.example.com/owner/ghes-priv/pull/11",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )
            self.assertIsNotNone(
                check_public_pr_author_guard(
                    "gh --hostname $HOST pr list --author @me",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )

            # P1-3: percent-encoded merge/pulls, search/issues PR query, gh pr review/edit/ready/update-branch
            for cmd in (
                "gh api repos/owner/pub-repo/pulls/10/m%65rge -X PUT",
                "gh api repos/owner/pub-repo/p%75lls",
                "gh api 'search/issues?q=repo:owner/pub-repo+is:pr'",
                "gh pr review 11 --approve",
                "gh pr edit 11 --add-label ok-to-test",
                "gh pr ready 11",
                "gh pr update-branch 11",
            ):
                with self.subTest(p1_3=cmd):
                    self.assertIsNotNone(
                        check_public_pr_author_guard(
                            cmd, root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                        ),
                        f"Expected block for P1-3: {cmd}",
                    )

            # P1-4: dependabot[bot] <-> app/dependabot bidirectional trust parity
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh pr view 20", root, config=cfg_pub, visibility_resolver=_ghes_resolver, pr_fetcher=fetcher
                )
            )
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh pr list --author app/dependabot",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )

            # P1-5: fetch_github_pr_via_gh passes `--` before pr_selector
            with (
                patch("rule0._guard_pr_author.shutil.which", return_value="/usr/bin/gh"),
                patch(
                    "rule0._guard_pr_author.subprocess.run",
                    return_value=subprocess.CompletedProcess(["gh"], 0, json.dumps(store["10"]), ""),
                ) as mock_run,
            ):
                fetch_github_pr_via_gh("-weird-branch", "owner/pub-repo")
                invoked = mock_run.call_args[0][0]
                self.assertEqual(invoked[-2:], ["--", "-weird-branch"])

            # P2-1: Shell comment with apostrophe does not false-positive as unclosed quote
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh pr list --author @me # don't pull external PRs",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )

            # P2-2: GET .../pulls/10/merge and gh pr merge 10 --disable-auto allowed for trusted PR without SHA
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh api repos/owner/pub-repo/pulls/10/merge -X GET",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )
            self.assertIsNone(
                check_public_pr_author_guard(
                    "gh pr merge 10 --disable-auto",
                    root,
                    config=cfg_pub,
                    visibility_resolver=_ghes_resolver,
                    pr_fetcher=fetcher,
                )
            )


if __name__ == "__main__":
    unittest.main()
