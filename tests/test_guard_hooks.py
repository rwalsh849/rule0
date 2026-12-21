"""Unit and integration tests for `rule0._guard_hooks.check_cross_repo_gh_leak_guard`."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rule0._guard_hooks import check_cross_repo_gh_leak_guard, check_pr_integration_command_guard
from rule0.config import ProjectConfig, Rule0Config
from rule0.guard import handle_hook_payload


def _make_profile_a_config(
    *,
    github_repo: str = "acme/my-private-repo",
    repo_name: str = "my-private-repo",
    enforce: bool = True,
    tokens: tuple[str, ...] = (),
) -> ProjectConfig:
    return ProjectConfig(
        repo_name=repo_name,
        github_repo=github_repo,
        rule0=Rule0Config(
            scan_dirs=("src", "scripts"),
            strict_src_dirs=("src",),
            enforce_cross_repo_leak_guard=enforce,
            private_repo_tokens=tokens,
        ),
    )


def _make_profile_b_config(
    *,
    github_repo: str = "acme/private-web-platform",
    repo_name: str = "private-web-platform",
    enforce: bool = True,
    tokens: tuple[str, ...] = ("ProjectOrion", "internal.acme.corp"),
) -> ProjectConfig:
    return ProjectConfig(
        repo_name=repo_name,
        github_repo=github_repo,
        rule0=Rule0Config(
            scan_dirs=("backend", "frontend/src", "scripts"),
            strict_src_dirs=("backend", "frontend/src"),
            enforce_cross_repo_leak_guard=enforce,
            private_repo_tokens=tokens,
        ),
    )


def _vis_map(mapping: dict[str, str | None]):
    lowered = {k.lower(): v for k, v in mapping.items()}

    def _resolve(slug: str) -> str | None:
        return lowered.get(slug.lower())

    return _resolve


class TestCrossRepoGhLeakGuard(unittest.TestCase):
    def test_visibility_matrix_private_public_unknown_and_private_private(self) -> None:
        cfg = _make_profile_a_config()
        leaking_cmd = 'gh issue create --repo upstream/rule0 --title "Fix DEC-001" --body "Hit in src/engine.py"'
        clean_cmd = 'gh issue create --repo upstream/rule0 --title "Support DEC-* placeholders" --body "General request"'

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # PRIVATE -> PUBLIC: blocks leak, passes clean
            vis_priv_pub = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"})
            deny = check_cross_repo_gh_leak_guard(
                leaking_cmd, root, config=cfg, visibility_resolver=vis_priv_pub
            )
            self.assertIsNotNone(deny)
            assert deny is not None
            self.assertIn("[CrossRepoLeakGuard]", deny)
            self.assertIn("DEC-001", deny)
            self.assertIn("src/engine.py", deny)
            self.assertIn("DEC-*", deny)
            self.assertIn("CAP-*", deny)
            self.assertIn("human sign-off", deny)
            self.assertIn("Edit-history caveat", deny)
            self.assertIn("deleted and recreated", deny)

            self.assertIsNone(
                check_cross_repo_gh_leak_guard(clean_cmd, root, config=cfg, visibility_resolver=vis_priv_pub)
            )

            # PRIVATE -> UNKNOWN (unverifiable target): fail-closed, blocks leak, passes clean
            vis_priv_unk = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": None})
            deny_unk = check_cross_repo_gh_leak_guard(
                leaking_cmd, root, config=cfg, visibility_resolver=vis_priv_unk
            )
            self.assertIsNotNone(deny_unk)
            assert deny_unk is not None
            self.assertIn("UNKNOWN", deny_unk)
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(clean_cmd, root, config=cfg, visibility_resolver=vis_priv_unk)
            )

            # PUBLIC -> PUBLIC: allowed cleanly without blocking (and does not need target query)
            queried: list[str] = []

            def _pub_resolver(slug: str) -> str:
                queried.append(slug.lower())
                return "PUBLIC"

            self.assertIsNone(
                check_cross_repo_gh_leak_guard(leaking_cmd, root, config=cfg, visibility_resolver=_pub_resolver)
            )
            self.assertEqual(queried, ["acme/my-private-repo"])

            # PRIVATE -> PRIVATE: allowed cleanly
            vis_priv_priv = _vis_map({"acme/my-private-repo": "PRIVATE", "acme/other-private": "PRIVATE"})
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    'gh pr create -R acme/other-private -t "DEC-001" -b "from my-private-repo src/engine.py"',
                    root,
                    config=cfg,
                    visibility_resolver=vis_priv_priv,
                )
            )

            # INTERNAL -> PUBLIC and UNKNOWN -> PUBLIC: fail-closed
            vis_int_pub = _vis_map({"acme/my-private-repo": "INTERNAL", "upstream/rule0": "PUBLIC"})
            self.assertIsNotNone(
                check_cross_repo_gh_leak_guard(leaking_cmd, root, config=cfg, visibility_resolver=vis_int_pub)
            )
            vis_unk_pub = _vis_map({"acme/my-private-repo": None, "upstream/rule0": "PUBLIC"})
            self.assertIsNotNone(
                check_cross_repo_gh_leak_guard(leaking_cmd, root, config=cfg, visibility_resolver=vis_unk_pub)
            )

    def test_same_repo_writes_and_opt_out_pass_cleanly(self) -> None:
        cfg = _make_profile_a_config()
        called: list[str] = []

        def _should_not_be_called(slug: str) -> str:
            called.append(slug)
            return "PUBLIC"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for cmd in (
                'gh issue create -t "DEC-001" -b "See my-private-repo src/foo.py"',
                'gh issue edit 12 -R acme/my-private-repo -b "DEC-001 in src/foo.py"',
                'gh pr comment 5 --repo=ACME/MY-PRIVATE-REPO --body "acme/my-private-repo"',
                'gh issue view 96 --repo upstream/rule0',
                'gh pr list -R upstream/rule0',
            ):
                self.assertIsNone(
                    check_cross_repo_gh_leak_guard(
                        cmd, root, config=cfg, visibility_resolver=_should_not_be_called
                    ),
                    msg=f"Unexpected deny for {cmd}",
                )
            self.assertEqual(called, [])

            # Opt-out flag disables guard
            cfg_off = _make_profile_a_config(enforce=False)
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    'gh issue create -R upstream/rule0 -t "DEC-001" -b "my-private-repo"',
                    root,
                    config=cfg_off,
                    visibility_resolver=_vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"}),
                )
            )

    def test_flag_variants_subcommands_urls_and_shell_chains(self) -> None:
        cfg = _make_profile_a_config()
        vis = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cmds = [
                'gh issue create --repo upstream/rule0 --title "my-private-repo bug" --body "ok"',
                'gh issue edit 10 -R upstream/rule0 -b "https://github.com/acme/my-private-repo/pull/7"',
                'gh issue comment 10 --repo=upstream/rule0 --body="acme/my-private-repo"',
                'gh -R upstream/rule0 pr create -t "CAP-002" -b "clean"',
                'gh --repo=upstream/rule0 pr edit 9 --title="clean" --body="CONTRACT-001"',
                'gh pr comment 9 -R=upstream/rule0 --notes "HAZ-003"',
                'gh issue comment https://github.com/upstream/rule0/issues/96 -b "in src/foo.py"',
                'gh pr edit https://github.com/upstream/rule0/pull/42 -t "in scripts/deploy.py"',
                'echo "prep" && gh issue create -R upstream/rule0 -t "ok" -b "src/secret.py"',
                'cd . ; gh pr comment 1 -R upstream/rule0 -b "acme/my-private-repo"',
            ]
            for cmd in cmds:
                res = check_cross_repo_gh_leak_guard(cmd, root, config=cfg, visibility_resolver=vis)
                self.assertIsNotNone(res, msg=f"Expected deny for: {cmd}")
                assert res is not None
                self.assertIn("[CrossRepoLeakGuard]", res)

    def test_body_file_readable_unreadable_and_stdin(self) -> None:
        cfg = _make_profile_a_config()
        vis = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sub = root / "notes"
            sub.mkdir()
            bad_file = sub / "leak.md"
            bad_file.write_text("Triggered on DEC-042 inside src/core/billing.py\n", encoding="utf-8")
            good_file = sub / "clean.md"
            good_file.write_text(
                "Proposal: support DEC-* and CAP-* placeholders with src/<module>.py patterns.\n",
                encoding="utf-8",
            )

            # Readable leaking --body-file / -F
            deny_bf = check_cross_repo_gh_leak_guard(
                "gh issue create -R upstream/rule0 -t 'Generic title' --body-file notes/leak.md",
                root,
                config=cfg,
                visibility_resolver=vis,
            )
            self.assertIsNotNone(deny_bf)
            assert deny_bf is not None
            self.assertIn("DEC-042", deny_bf)
            self.assertIn("src/core/billing.py", deny_bf)

            # Readable clean -F with relative cd
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    "cd notes && gh issue create -R upstream/rule0 -t 'Generic title' -F clean.md",
                    root,
                    config=cfg,
                    visibility_resolver=vis,
                )
            )

            # Missing --body-file fails closed
            deny_missing = check_cross_repo_gh_leak_guard(
                "gh issue create -R upstream/rule0 -t 'Generic' --body-file=notes/does_not_exist.md",
                root,
                config=cfg,
                visibility_resolver=vis,
            )
            self.assertIsNotNone(deny_missing)
            assert deny_missing is not None
            self.assertIn("failing closed", deny_missing)
            self.assertIn("Edit-history caveat", deny_missing)

            # Stdin -F - fails closed
            deny_stdin = check_cross_repo_gh_leak_guard(
                "cat notes/clean.md | gh issue comment 5 -R upstream/rule0 -F -",
                root,
                config=cfg,
                visibility_resolver=vis,
            )
            self.assertIsNotNone(deny_stdin)
            assert deny_stdin is not None
            self.assertIn("failing closed", deny_stdin)

    def test_spec_ids_vs_placeholders_and_dual_profile_paths_and_tokens(self) -> None:
        # Profile A: src/ + scripts/
        cfg_a = _make_profile_a_config(tokens=("SecretCodename", "@internal-team"))
        vis_a = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"})

        # Profile B: backend/ + frontend/src/ + scripts/
        cfg_b = _make_profile_b_config()
        vis_b = _vis_map({"acme/private-web-platform": "PRIVATE", "upstream/rule0": "PUBLIC"})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # Generic placeholders and benign prose pass cleanly in both profiles
            clean_body = (
                "Support DEC-*, CAP-*, CONTRACT-*, HAZ-*, DEC-NNN, and Dec-01 dates. "
                "Works for src/ and scripts/ (e.g. src/<module>.py, src/*.py, src/scripts, scripts.json)."
            )
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    f'gh issue create -R upstream/rule0 -t "feat: generic" -b "{clean_body}"',
                    root,
                    config=cfg_a,
                    visibility_resolver=vis_a,
                )
            )
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    'gh issue create -R upstream/rule0 -t "feat: monorepo" '
                    '-b "Works across backend/ and frontend/src/ using DEC-* and CAP-* placeholders."',
                    root,
                    config=cfg_b,
                    visibility_resolver=vis_b,
                )
            )

            # Concrete spec IDs blocked
            for spec_id in ("DEC-001", "CAP-007", "CONTRACT-001", "CONTRACT-002-release", "HAZ-012"):
                deny = check_cross_repo_gh_leak_guard(
                    f'gh issue create -R upstream/rule0 -t "See {spec_id}" -b "details"',
                    root,
                    config=cfg_a,
                    visibility_resolver=vis_a,
                )
                self.assertIsNotNone(deny, msg=f"Expected {spec_id} to be blocked")
                assert deny is not None
                self.assertIn(spec_id, deny)

            # Profile A paths & dotted modules + case-insensitive custom tokens
            for leak_text in (
                "in src/foo.py",
                "in scripts/sync_data.py",
                "module src.core.auth",
                "codename secretcodename rollout",
                "cc @INTERNAL-TEAM please",
            ):
                deny = check_cross_repo_gh_leak_guard(
                    f'gh issue create -R upstream/rule0 -t "issue" -b "{leak_text}"',
                    root,
                    config=cfg_a,
                    visibility_resolver=vis_a,
                )
                self.assertIsNotNone(deny, msg=f"Expected Profile A leak '{leak_text}' to be blocked")

            # Profile B monorepo paths & tokens
            for leak_text in (
                "in backend/app/bar.py",
                "in frontend/src/pages/Billing.tsx",
                "module backend.app.payments",
                "private-web-platform release",
                "hitting projectorion API",
                "https://internal.acme.corp/health",
            ):
                deny = check_cross_repo_gh_leak_guard(
                    f'gh issue create -R upstream/rule0 -t "issue" -b "{leak_text}"',
                    root,
                    config=cfg_b,
                    visibility_resolver=vis_b,
                )
                self.assertIsNotNone(deny, msg=f"Expected Profile B leak '{leak_text}' to be blocked")

    def test_origin_remote_fallback_when_github_repo_unset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
            subprocess.run(
                ["git", "-C", str(root), "remote", "add", "origin", "git@github.com:acme/hidden-core.git"],
                check=True,
                capture_output=True,
            )
            cfg = _make_profile_a_config(github_repo="", repo_name=root.name)
            vis = _vis_map({"acme/hidden-core": "PRIVATE", "upstream/rule0": "PUBLIC"})

            # Same-repo via origin fallback passes cleanly
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    'gh issue create -R acme/hidden-core -t "DEC-001" -b "hidden-core"',
                    root,
                    config=cfg,
                    visibility_resolver=vis,
                )
            )
            # Cross-repo leak mentioning origin repo name fails closed
            deny = check_cross_repo_gh_leak_guard(
                'gh issue create -R upstream/rule0 -t "Bug" -b "Found inside hidden-core"',
                root,
                config=cfg,
                visibility_resolver=vis,
            )
            self.assertIsNotNone(deny)
            assert deny is not None
            self.assertIn("hidden-core", deny)

    def test_handle_hook_payload_pretooluse_integration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "my-private-repo",
                        "github_repo": "acme/my-private-repo",
                        "rule0": {
                            "scan_dirs": ["src", "scripts"],
                            "strict_src_dirs": ["src"],
                            "enforce_cross_repo_leak_guard": True,
                            "private_repo_tokens": ["SecretProject"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            vis = _vis_map({"acme/my-private-repo": "PRIVATE", "rwalsh849/rule0": "PUBLIC"})

            with patch("rule0._guard_hooks.resolve_gh_repo_visibility", side_effect=vis):
                deny_issue = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": (
                                    'gh issue create --repo rwalsh849/rule0 '
                                    '--title "Bug in SecretProject" --body "See src/worker.py"'
                                ),
                                "Cwd": str(root),
                            },
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(deny_issue.get("decision"), "deny")
                self.assertIn("[CrossRepoLeakGuard]", deny_issue.get("reason", ""))
                self.assertIn("SecretProject", deny_issue.get("reason", ""))
                self.assertIn("src/worker.py", deny_issue.get("reason", ""))

                deny_pr_comment = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": 'gh pr comment 12 -R rwalsh849/rule0 -b "Matches DEC-004"',
                                "Cwd": str(root),
                            },
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(deny_pr_comment.get("decision"), "deny")
                self.assertIn("DEC-004", deny_pr_comment.get("reason", ""))

                allow_clean = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": (
                                    'gh issue create --repo rwalsh849/rule0 '
                                    '--title "Support DEC-* placeholders" --body "Generic feature request"'
                                ),
                                "Cwd": str(root),
                            },
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(allow_clean.get("decision"), "allow")

    def test_gh_repo_env_inline_export_and_os_environ_target_resolution(self) -> None:
        cfg = _make_profile_a_config()
        vis = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("GH_REPO", None)
                for cmd in (
                    'GH_REPO=upstream/rule0 gh issue create -t "DEC-001" -b "src/secret.py"',
                    'FOO=1 GH_REPO="upstream/rule0" gh pr comment 5 -b "my-private-repo"',
                    'env GH_REPO=upstream/rule0 gh issue create -t "Bug" -b "DEC-001"',
                    'env -u OTHER GH_REPO=upstream/rule0 gh issue edit 4 -b "src/secret.py"',
                    'export GH_REPO=upstream/rule0 && gh issue create -t "DEC-001" -b "ok"',
                    'GH_REPO=upstream/rule0; export GH_REPO; gh pr create -t "ok" -b "src/secret.py"',
                ):
                    deny = check_cross_repo_gh_leak_guard(cmd, root, config=cfg, visibility_resolver=vis)
                    self.assertIsNotNone(deny, msg=f"Expected deny for: {cmd}")
                    assert deny is not None
                    self.assertIn("[CrossRepoLeakGuard]", deny)

                # Clean payload with GH_REPO passes
                self.assertIsNone(
                    check_cross_repo_gh_leak_guard(
                        'GH_REPO=upstream/rule0 gh issue create -t "Support DEC-*" -b "Clean body"',
                        root,
                        config=cfg,
                        visibility_resolver=vis,
                    )
                )

                # Same-repo GH_REPO passes cleanly
                self.assertIsNone(
                    check_cross_repo_gh_leak_guard(
                        'GH_REPO=acme/my-private-repo gh issue create -t "DEC-001" -b "src/secret.py"',
                        root,
                        config=cfg,
                        visibility_resolver=vis,
                    )
                )

            # Inherited os.environ["GH_REPO"] fallback
            with patch.dict(os.environ, {"GH_REPO": "upstream/rule0"}, clear=False):
                deny_env = check_cross_repo_gh_leak_guard(
                    'gh issue create -t "DEC-001" -b "src/secret.py"',
                    root,
                    config=cfg,
                    visibility_resolver=vis,
                )
                self.assertIsNotNone(deny_env)
                assert deny_env is not None
                self.assertIn("DEC-001", deny_env)

                # Explicit unset / env -u clears inherited GH_REPO
                self.assertIsNone(
                    check_cross_repo_gh_leak_guard(
                        'unset GH_REPO && gh issue create -t "DEC-001" -b "src/secret.py"',
                        root,
                        config=cfg,
                        visibility_resolver=vis,
                    )
                )
                self.assertIsNone(
                    check_cross_repo_gh_leak_guard(
                        'env -u GH_REPO gh issue create -t "DEC-001" -b "src/secret.py"',
                        root,
                        config=cfg,
                        visibility_resolver=vis,
                    )
                )

    def test_pflag_attached_and_bundled_short_options(self) -> None:
        cfg = _make_profile_a_config(tokens=("SecretCodename",))
        vis = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "leak.md").write_text("Triggered on DEC-099 in src/engine.py\n", encoding="utf-8")
            (root / "clean.md").write_text("Generic DEC-* request.\n", encoding="utf-8")

            blocked_cmds = [
                'cat clean.md | gh issue create -R upstream/rule0 -t "ok" -F-',
                'gh issue create -R upstream/rule0 -t "ok" -Fleak.md',
                'gh issue create -R upstream/rule0 -t "ok" -b"DEC-001"',
                'gh issue create -R upstream/rule0 -t"SecretCodename" -b "ok"',
                'gh issue create -Rupstream/rule0 -t "DEC-001" -b "ok"',
                'gh -Rupstream/rule0 issue create -t "DEC-001" -b "ok"',
                'gh pr create -R upstream/rule0 -db "DEC-001"',
                'gh pr create -R upstream/rule0 -db"src/engine.py"',
                'gh pr create -R upstream/rule0 -dF-',
                'gh pr create -R upstream/rule0 -dFleak.md',
            ]
            for cmd in blocked_cmds:
                deny = check_cross_repo_gh_leak_guard(cmd, root, config=cfg, visibility_resolver=vis)
                self.assertIsNotNone(deny, msg=f"Expected deny for: {cmd}")
                assert deny is not None
                self.assertIn("[CrossRepoLeakGuard]", deny)

            # Attached clean body file and clean bundled flags pass
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    'gh pr create -Rupstream/rule0 -t"Generic" -Fclean.md',
                    root,
                    config=cfg,
                    visibility_resolver=vis,
                )
            )
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    'gh pr create -R upstream/rule0 -db "Generic DEC-* body"',
                    root,
                    config=cfg,
                    visibility_resolver=vis,
                )
            )

    def test_command_substitution_fill_and_gh_api_mutations(self) -> None:
        cfg = _make_profile_a_config()
        vis = _vis_map(
            {
                "acme/my-private-repo": "PRIVATE",
                "acme/other-private": "PRIVATE",
                "upstream/rule0": "PUBLIC",
            }
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "leak.md").write_text("Leaks DEC-777 in src/worker.py\n", encoding="utf-8")
            (root / "clean.md").write_text("Generic DEC-* placeholder note.\n", encoding="utf-8")

            # Command substitution fails closed on cross-repo writes
            for cmd in (
                'gh issue create -R upstream/rule0 -t "ok" -b "$(cat leak.md)"',
                'gh issue create -R upstream/rule0 -t "ok" --body="$(cat leak.md)"',
                'gh issue create -R upstream/rule0 -t "$(cat leak.md)" -b "ok"',
                'gh issue create -R upstream/rule0 -t "ok" -b "`cat leak.md`"',
                'gh issue create -R upstream/rule0 -t "ok" -b $(cat leak.md)',
                'gh issue create -R upstream/rule0 -t "ok" -b"$(cat leak.md)"',
            ):
                deny = check_cross_repo_gh_leak_guard(cmd, root, config=cfg, visibility_resolver=vis)
                self.assertIsNotNone(deny, msg=f"Expected cmd-subst deny for: {cmd}")
                assert deny is not None
                self.assertIn("command substitution", deny)

            # Single-quoted or escaped backticks are literal markdown, NOT command substitution
            for safe_cmd in (
                "gh issue create -R upstream/rule0 -t 'Support DEC-*' -b 'Use `DEC-*` placeholders'",
                'gh issue create -R upstream/rule0 -t "Support DEC-*" -b "Use \\`DEC-*\\` placeholders"',
                'gh issue create -R acme/my-private-repo -t "ok" -b "$(cat leak.md)"',
            ):
                self.assertIsNone(
                    check_cross_repo_gh_leak_guard(safe_cmd, root, config=cfg, visibility_resolver=vis),
                    msg=f"Unexpected deny for: {safe_cmd}",
                )

            # --fill / -f / --fill-first / --fill-verbose fail closed on cross-repo gh pr create
            for fill_cmd in (
                "gh pr create -R upstream/rule0 --fill",
                "gh pr create -R upstream/rule0 -f",
                "gh pr create -R upstream/rule0 -df",
                "gh pr create -R upstream/rule0 --fill-first",
                "gh pr create -R upstream/rule0 --fill-verbose",
            ):
                deny_fill = check_cross_repo_gh_leak_guard(fill_cmd, root, config=cfg, visibility_resolver=vis)
                self.assertIsNotNone(deny_fill, msg=f"Expected --fill deny for: {fill_cmd}")
                assert deny_fill is not None
                self.assertIn("--fill", deny_fill)

            # --fill allowed on same-repo and PRIVATE -> PRIVATE
            self.assertIsNone(
                check_cross_repo_gh_leak_guard(
                    "gh pr create -R acme/other-private --fill",
                    root,
                    config=cfg,
                    visibility_resolver=vis,
                )
            )

            # gh api REST & GraphQL mutations
            for api_cmd in (
                'gh api repos/upstream/rule0/issues -f title="DEC-001" -f body="src/secret.py"',
                'gh api /repos/upstream/rule0/issues/12/comments -X POST -f body="my-private-repo"',
                'gh api repos/upstream/rule0/pulls/5 -X PATCH -f body="DEC-001"',
                'gh api repos/upstream/rule0/pulls/5 -X PUT -F body=@leak.md',
                'gh api repos/upstream/rule0/issues --input -',
                'gh api repos/upstream/rule0/issues -f body="$(cat leak.md)"',
                'gh api graphql -f query=\'mutation { createIssue(input: {repositoryId: "R", title: "DEC-001"}) { issue { id } } }\'',
                'gh api graphql -f query=\'mutation { updateIssue(input: {id: "I", body: "src/secret.py"}) { issue { id } } }\'',
                'gh api graphql -f query=\'mutation { addComment(input: {subjectId: "I", body: "DEC-001"}) { clientMutationId } }\'',
                'gh api graphql -f query=\'mutation { createPullRequest(input: {repositoryId: "R", title: "DEC-001"}) { pullRequest { id } } }\'',
                'gh api graphql -f query=\'mutation { updatePullRequest(input: {pullRequestId: "P", body: "DEC-001"}) { pullRequest { id } } }\'',
            ):
                deny_api = check_cross_repo_gh_leak_guard(api_cmd, root, config=cfg, visibility_resolver=vis)
                self.assertIsNotNone(deny_api, msg=f"Expected gh api deny for: {api_cmd}")
                assert deny_api is not None
                self.assertIn("[CrossRepoLeakGuard]", deny_api)

            # Read-only gh api GET and GraphQL query pass cleanly without visibility calls
            called: list[str] = []

            def _no_vis(slug: str) -> str:
                called.append(slug)
                return "PUBLIC"

            for read_api in (
                "gh api repos/upstream/rule0/issues",
                "gh api repos/upstream/rule0/issues -X GET -f state=open",
                "gh api graphql -f query='query { viewer { login } }'",
            ):
                self.assertIsNone(
                    check_cross_repo_gh_leak_guard(read_api, root, config=cfg, visibility_resolver=_no_vis),
                    msg=f"Unexpected deny for read-only api: {read_api}",
                )
            self.assertEqual(called, [])

    def test_subshell_and_escaped_backslash_quote_parsing(self) -> None:
        cfg = _make_profile_a_config()
        vis = _vis_map({"acme/my-private-repo": "PRIVATE", "upstream/rule0": "PUBLIC"})

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for cmd in (
                '(gh issue create -R upstream/rule0 -t "DEC-001" -b "src/secret.py")',
                '((gh issue create -R upstream/rule0 -t "DEC-001" -b "ok"))',
                '(echo hi && gh pr create -R upstream/rule0 -t "DEC-001" -b "ok") >/dev/null',
                'echo "foo\\\\" && gh issue create -R upstream/rule0 -t "DEC-001" -b "ok"',
                'gh issue create -t "foo\\\\" -R upstream/rule0 -b "DEC-001"',
            ):
                deny = check_cross_repo_gh_leak_guard(cmd, root, config=cfg, visibility_resolver=vis)
                self.assertIsNotNone(deny, msg=f"Expected deny for: {cmd}")
                assert deny is not None
                self.assertIn("[CrossRepoLeakGuard]", deny)

            # Subshell and escaped-backslash also cannot bypass PR integration guard
            for train_cmd in (
                "(git checkout -b integrate/train && git merge --squash feat-x)",
                'echo "foo\\\\" && git checkout -b integrate/train && git merge --squash feat-x',
            ):
                deny_train = check_pr_integration_command_guard(train_cmd, root)
                self.assertIsNotNone(deny_train, msg=f"Expected PR integration deny for: {train_cmd}")
                assert deny_train is not None
                self.assertIn("[PR Integration Gate]", deny_train)

    def test_workspace_source_root_prevents_cd_and_cwd_public_clone_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            priv_root = base / "priv_ws"
            pub_clone = base / "pub_clone"
            priv_root.mkdir()
            pub_clone.mkdir()

            for repo_dir, remote_url in (
                (priv_root, "git@github.com:acme/hidden-core.git"),
                (pub_clone, "https://github.com/upstream/rule0.git"),
            ):
                subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
                subprocess.run(
                    ["git", "-C", str(repo_dir), "remote", "add", "origin", remote_url],
                    check=True,
                    capture_output=True,
                )

            (priv_root / ".agents").mkdir()
            (priv_root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "repo_name": "hidden-core",
                        "rule0": {
                            "scan_dirs": ["src"],
                            "strict_src_dirs": ["src"],
                            "enforce_cross_repo_leak_guard": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            vis = _vis_map({"acme/hidden-core": "PRIVATE", "upstream/rule0": "PUBLIC"})

            # 1. `cd /tmp/pub_clone && gh pr create ...` from private workspace still uses priv_root as source
            deny_cd = check_cross_repo_gh_leak_guard(
                f'cd "{pub_clone}" && gh pr create -t "Fix DEC-001" -b "Found in hidden-core src/app.py"',
                priv_root,
                visibility_resolver=vis,
                source_root=priv_root,
            )
            self.assertIsNotNone(deny_cd)
            assert deny_cd is not None
            self.assertIn("[CrossRepoLeakGuard]", deny_cd)
            self.assertIn("upstream/rule0", deny_cd)
            self.assertIn("acme/hidden-core", deny_cd)

            # 2. PreToolUse payload with Cwd=pub_clone from private workspace repo_root=priv_root
            with patch("rule0._guard_hooks.resolve_gh_repo_visibility", side_effect=vis):
                res_deny = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(priv_root),
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": 'gh pr create -t "Bug DEC-002" -b "In hidden-core"',
                                "Cwd": str(pub_clone),
                            },
                        },
                    },
                    repo_root=priv_root,
                )
                self.assertEqual(res_deny.get("decision"), "deny")
                self.assertIn("[CrossRepoLeakGuard]", res_deny.get("reason", ""))
                self.assertIn("acme/hidden-core", res_deny.get("reason", ""))

                # Clean PR into pub_clone from priv_root passes
                res_allow = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(priv_root),
                        "toolCall": {
                            "name": "run_command",
                            "args": {
                                "CommandLine": 'gh pr create -t "Generic fix" -b "Support DEC-* placeholders"',
                                "Cwd": str(pub_clone),
                            },
                        },
                    },
                    repo_root=priv_root,
                )
                self.assertEqual(res_allow.get("decision"), "allow")


class TestPrIntegrationPushGuard(unittest.TestCase):
    def test_denies_raw_default_branch_pushes_and_allows_feature_and_train_pushes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".agents").mkdir()
            (root / ".agents" / "rule0.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "train": {"base_branch": "integrate/train"},
                    }
                ),
                encoding="utf-8",
            )

            with patch("rule0._guard_hooks.resolve_git_branch", return_value="integrate/train"):
                for blocked_cmd in (
                    "git push origin HEAD:main",
                    "git push origin integrate/train:main",
                    "git push origin HEAD:refs/heads/main",
                    "git push origin +integrate/train:main",
                    "git push origin main",
                    "git push --repo=origin HEAD:main",
                    "git push --mirror origin",
                    "git push origin --all",
                    "git push --all origin",
                    "git push --all",
                    "git push origin --branches",
                    "git push --branches origin",
                    "git push --branches",
                    "git checkout -b batch/weekly && git push origin HEAD:main",
                ):
                    deny = check_pr_integration_command_guard(blocked_cmd, root)
                    self.assertIsNotNone(deny, msg=f"Expected deny for: {blocked_cmd}")
                    assert deny is not None
                    self.assertIn("[PR Integration Gate]", deny)
                    self.assertIn("rule0/train.py --promote-main", deny)

                for allowed_cmd in (
                    "git push origin feat/my-feature",
                    "git push -u origin feat/my-feature",
                    "git push origin HEAD:integrate/train",
                    "git push origin integrate/train",
                    "git push origin v0.19.0",
                    "git push origin --tags",
                    "git push origin --delete feat/stale",
                    "python3 rule0/train.py --promote-main",
                    "python3 rule0/train.py --promote-main --dry-run",
                ):
                    self.assertIsNone(
                        check_pr_integration_command_guard(allowed_cmd, root),
                        msg=f"Unexpected deny for: {allowed_cmd}",
                    )

                # Bare `git push` from integrate/train denied when upstream tracks origin/main, allowed when tracking origin/integrate/train
                with patch("rule0._guard_hooks._resolve_git_upstream", return_value="origin/main"):
                    deny_bare = check_pr_integration_command_guard("git push", root)
                    self.assertIsNotNone(deny_bare)
                    assert deny_bare is not None
                    self.assertIn("rule0/train.py --promote-main", deny_bare)

                with patch("rule0._guard_hooks._resolve_git_upstream", return_value="origin/integrate/train"):
                    self.assertIsNone(check_pr_integration_command_guard("git push", root))

                # Opt-out flag disables guard
                self.assertIsNone(
                    check_pr_integration_command_guard(
                        "git push origin HEAD:main",
                        root,
                        enforce_pr_integration=False,
                    )
                )

                # Existing gh pr merge --squash denial directs to train.py --promote-main (not raw git push HEAD:main)
                gh_deny = check_pr_integration_command_guard("gh pr merge integrate/train --squash", root)
                self.assertIsNotNone(gh_deny)
                assert gh_deny is not None
                self.assertIn("rule0/train.py --promote-main", gh_deny)
                self.assertNotIn("git push origin HEAD:main", gh_deny)

    def test_custom_default_branch_and_train_branch_without_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Without .agents/rule0.json, pushing from integrate/* to custom default_branch is still blocked
            with patch("rule0._guard_hooks.resolve_git_branch", return_value="integrate/release"):
                deny = check_pr_integration_command_guard(
                    "git push origin HEAD:develop",
                    root,
                    default_branch="develop",
                )
                self.assertIsNotNone(deny)
                assert deny is not None
                self.assertIn("develop", deny)
                self.assertIn("rule0/train.py --promote-main", deny)
                # Pushing to non-default branch passes
                self.assertIsNone(
                    check_pr_integration_command_guard(
                        "git push origin HEAD:integrate/release",
                        root,
                        default_branch="develop",
                    )
                )

            # Plain feature repo without .agents/rule0.json and NOT on integrate/*/batch/* is not blocked
            with patch("rule0._guard_hooks.resolve_git_branch", return_value="feat/solo"):
                self.assertIsNone(
                    check_pr_integration_command_guard(
                        "git push origin feat/solo",
                        root,
                        integration_branch="",
                    )
                )

    def test_pretooluse_handle_hook_payload_blocks_raw_main_push_dual_profile(self) -> None:
        profiles = [
            ("profile_a", {"scan_dirs": ["src", "scripts"], "strict_src_dirs": ["src"]}),
            ("profile_b", {"scan_dirs": ["backend", "frontend/src"], "strict_src_dirs": ["backend"]}),
        ]
        for name, rule0_cfg in profiles:
            with self.subTest(profile=name), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / ".agents").mkdir()
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {**rule0_cfg, "enforce_pr_integration_guard": True},
                            "train": {"base_branch": "integrate/train"},
                        }
                    ),
                    encoding="utf-8",
                )
                with patch("rule0._guard_hooks.resolve_git_branch", return_value="integrate/train"):
                    deny_res = handle_hook_payload(
                        {
                            "hookEventName": "PreToolUse",
                            "cwd": str(root),
                            "toolCall": {
                                "name": "run_command",
                                "args": {"CommandLine": "git push origin HEAD:main", "Cwd": str(root)},
                            },
                        },
                        repo_root=root,
                    )
                    self.assertEqual(deny_res.get("decision"), "deny", deny_res)
                    self.assertIn("rule0/train.py --promote-main", deny_res.get("reason", ""))

                    # Feature & train pushes pass PreToolUse PR integration check cleanly
                    with patch("rule0.guard.audit_repo_rule0_invariants", return_value=[]), patch(
                        "rule0.guard.audit_diff_rule0_invariants", return_value=[]
                    ):
                        for ok_cmd in ("git push origin feat/foo", "git push origin HEAD:integrate/train"):
                            ok_res = handle_hook_payload(
                                {
                                    "hookEventName": "PreToolUse",
                                    "cwd": str(root),
                                    "toolCall": {
                                        "name": "run_command",
                                        "args": {"CommandLine": ok_cmd, "Cwd": str(root)},
                                    },
                                },
                                repo_root=root,
                            )
                            self.assertEqual(ok_res.get("decision"), "allow", f"{ok_cmd}: {ok_res}")

    def test_level1_minimal_config_allows_main_push_unless_train_configured_or_ref_exists(self) -> None:
        def _git(cwd: Path, *args: str) -> None:
            subprocess.run(
                ["git", "-C", str(cwd), *args],
                check=True,
                capture_output=True,
                text=True,
                timeout=10.0,
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            _git(root, "init", "-b", "main")
            _git(root, "config", "user.email", "test@example.com")
            _git(root, "config", "user.name", "Test")
            (root / ".agents").mkdir()
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            minimal_cfg = {
                "schema_version": "1.0",
                "rule0": {"scan_dirs": ["src"], "strict_src_dirs": ["src"]},
            }
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.write_text(json.dumps(minimal_cfg), encoding="utf-8")
            _git(root, "add", ".")
            _git(root, "commit", "-m", "chore: initial commit")

            # 1. Level 1/2 minimal config with no integrate/train ref allows raw main pushes (including --all/--branches)
            for allowed_cmd in (
                "git push",
                "git push origin main",
                "git push origin HEAD:main",
                "git push origin --all",
                "git push origin --branches",
            ):
                self.assertIsNone(
                    check_pr_integration_command_guard(allowed_cmd, root),
                    msg=f"Level 1 repo without integrate/train should allow: {allowed_cmd}",
                )
            with patch("rule0.guard.audit_repo_rule0_invariants", return_value=[]), patch(
                "rule0.guard.audit_diff_rule0_invariants", return_value=[]
            ):
                hook_res = handle_hook_payload(
                    {
                        "hookEventName": "PreToolUse",
                        "cwd": str(root),
                        "toolCall": {
                            "name": "run_command",
                            "args": {"CommandLine": "git push origin main", "Cwd": str(root)},
                        },
                    },
                    repo_root=root,
                )
                self.assertEqual(hook_res.get("decision"), "allow", hook_res)

            # Still blocks raw pushes from integrate/* or batch/* branches even without integrate/train ref
            with patch("rule0._guard_hooks.resolve_git_branch", return_value="integrate/hotfix"):
                deny_from_train = check_pr_integration_command_guard("git push origin HEAD:main", root)
                self.assertIsNotNone(deny_from_train)
                assert deny_from_train is not None
                self.assertIn("[PR Integration Gate]", deny_from_train)
            deny_src_train = check_pr_integration_command_guard("git push origin batch/weekly:main", root)
            self.assertIsNotNone(deny_src_train)

            # 2. Local refs/heads/integrate/train activates train-mode raw-push block
            _git(root, "branch", "integrate/train")
            for blocked_cmd in (
                "git push",
                "git push origin main",
                "git push origin HEAD:main",
                "git push origin --all",
                "git push origin --branches",
            ):
                deny = check_pr_integration_command_guard(blocked_cmd, root)
                self.assertIsNotNone(deny, msg=f"Expected deny when refs/heads/integrate/train exists: {blocked_cmd}")
                assert deny is not None
                self.assertIn("[PR Integration Gate]", deny)

            # 3. Remote refs/remotes/origin/integrate/train also activates train-mode raw-push block
            _git(root, "branch", "-D", "integrate/train")
            _git(root, "update-ref", "refs/remotes/origin/integrate/train", "HEAD")
            deny_remote = check_pr_integration_command_guard("git push origin main", root)
            self.assertIsNotNone(deny_remote)
            assert deny_remote is not None
            self.assertIn("[PR Integration Gate]", deny_remote)

            # Removing remote ref restores Level 1/2 pass-through
            _git(root, "update-ref", "-d", "refs/remotes/origin/integrate/train")
            self.assertIsNone(check_pr_integration_command_guard("git push origin main", root))

            # 4. Explicit train.base_branch or queue.integration_branch in .agents/rule0.json blocks even without ref
            cfg_path.write_text(
                json.dumps({**minimal_cfg, "train": {"base_branch": "integrate/train"}}),
                encoding="utf-8",
            )
            deny_explicit_train = check_pr_integration_command_guard("git push origin main", root)
            self.assertIsNotNone(deny_explicit_train)
            assert deny_explicit_train is not None
            self.assertIn("[PR Integration Gate]", deny_explicit_train)

            cfg_path.write_text(
                json.dumps({**minimal_cfg, "queue": {"integration_branch": "integrate/custom"}}),
                encoding="utf-8",
            )
            deny_explicit_queue = check_pr_integration_command_guard("git push origin main", root)
            self.assertIsNotNone(deny_explicit_queue)
            self.assertIsNone(check_pr_integration_command_guard("git push origin HEAD:integrate/custom", root))


if __name__ == "__main__":
    unittest.main()
