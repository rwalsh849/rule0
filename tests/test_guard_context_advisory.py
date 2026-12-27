"""Stdlib `unittest` suite for `PreInvocation` context & cold-reload advisories (`DEC-016` / #151)."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Mapping, Sequence, Tuple
import unittest
from unittest.mock import patch

from rule0._guard_context import (
    CONTEXT_WATERMARK_FILENAME,
    TAIL_READ_BYTES,
    evaluate_preinvocation_context_advisory,
    inspect_transcript_tail,
    resolve_context_watermark_path,
)
from rule0.config import ConfigError, ProjectConfig, Rule0Config, load_config
from rule0.guard import handle_hook_payload, main as guard_main


def _write_jsonl(path: Path, entries: Sequence[Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: List[str] = []
    for entry in entries:
        lines.append(entry if isinstance(entry, str) else json.dumps(entry))
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return path


def _extract_advisory(result: Mapping[str, Any]) -> str:
    steps = result.get("injectSteps")
    if not isinstance(steps, list) or len(steps) != 1:
        raise AssertionError(f"Expected single injectSteps item, got: {result!r}")
    sys_outer = steps[0].get("systemMessage")
    if not isinstance(sys_outer, Mapping) or not isinstance(sys_outer.get("systemMessage"), str):
        raise AssertionError(f"Malformed injectSteps.systemMessage payload: {result!r}")
    return str(sys_outer["systemMessage"])


def _profile_a_manifest(
    *,
    compact_tokens: Any = 200_000,
    cold_reload_min: Any = 3,
) -> Dict[str, Any]:
    return {
        "schema_version": "1.0",
        "repo_name": "profile-a-app",
        "rule0": {
            "scan_dirs": ["src", "scripts"],
            "strict_src_dirs": ["src"],
            "context_compact_hint_tokens": compact_tokens,
            "context_cold_reload_hint_min_count": cold_reload_min,
        },
    }


def _profile_b_manifest(
    *,
    compact_tokens: Any = 200_000,
    cold_reload_min: Any = 3,
) -> Dict[str, Any]:
    return {
        "schema_version": "1.0",
        "repo_name": "profile-b-monorepo",
        "rule0": {
            "scan_dirs": ["backend", "frontend/src", "scripts"],
            "strict_src_dirs": ["backend", "frontend/src"],
            "context_compact_hint_tokens": compact_tokens,
            "context_cold_reload_hint_min_count": cold_reload_min,
        },
        "queue": {
            "integration_branch": "integrate/train",
        },
        "train": {
            "base_branch": "integrate/train",
        },
    }


class TestGuardContextAdvisoryConfig(unittest.TestCase):
    def test_defaults_and_dual_profile_config_loading(self) -> None:
        default_cfg = Rule0Config()
        self.assertEqual(default_cfg.context_compact_hint_tokens, 200_000)
        self.assertEqual(default_cfg.context_cold_reload_hint_min_count, 3)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for idx, manifest in enumerate(
                (
                    _profile_a_manifest(compact_tokens=250_000, cold_reload_min=4),
                    _profile_b_manifest(compact_tokens=0, cold_reload_min=0),
                )
            ):
                repo_dir = root / f"repo_{idx}"
                cfg_file = repo_dir / ".agents" / "rule0.json"
                cfg_file.parent.mkdir(parents=True, exist_ok=True)
                cfg_file.write_text(json.dumps(manifest), encoding="utf-8")
                loaded = load_config(repo_dir)
                self.assertEqual(
                    loaded.rule0.context_compact_hint_tokens,
                    manifest["rule0"]["context_compact_hint_tokens"],
                )
                self.assertEqual(
                    loaded.rule0.context_cold_reload_hint_min_count,
                    manifest["rule0"]["context_cold_reload_hint_min_count"],
                )

    def test_config_rejects_booleans_negatives_and_non_integers_fail_closed(self) -> None:
        bad_values: Tuple[Any, ...] = (True, False, -1, -200_000, 1.5, "200000", None, [200000])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_file = root / ".agents" / "rule0.json"
            cfg_file.parent.mkdir(parents=True, exist_ok=True)

            for bad in bad_values:
                cfg_file.write_text(
                    json.dumps(_profile_a_manifest(compact_tokens=bad, cold_reload_min=3)),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for compact={bad!r}"):
                    load_config(root)

                cfg_file.write_text(
                    json.dumps(_profile_a_manifest(compact_tokens=200_000, cold_reload_min=bad)),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for cold_reload={bad!r}"):
                    load_config(root)


class TestPreInvocationContextAdvisory(unittest.TestCase):
    def test_bucket_crossings_200k_300k_400k_dedup_and_post_compact_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            artifact_dir = base / "brain" / "conv-top-1"
            transcript = artifact_dir / ".system_generated" / "logs" / "transcript.jsonl"
            cfg = ProjectConfig(rule0=Rule0Config(context_compact_hint_tokens=200_000))

            def _invoke(input_tok: int, cache_tok: int) -> Dict[str, Any]:
                _write_jsonl(
                    transcript,
                    [
                        {
                            "step_index": 0,
                            "source": "USER_EXPLICIT",
                            "type": "USER_INPUT",
                            "content": "Continue implementation",
                        },
                        {
                            "step_index": 1,
                            "source": "MODEL",
                            "type": "PLANNER_RESPONSE",
                            "model": "gemini-4-carbon-high",
                            "input_tokens": input_tok,
                            "cache_read_tokens": cache_tok,
                            "output_tokens": 500,
                        },
                    ],
                )
                return handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "conv-top-1",
                        "rootConversationId": "conv-top-1",
                        "artifactDirectoryPath": str(artifact_dir),
                        "transcriptPath": str(transcript),
                        "modelName": "gemini-4-carbon-high",
                    },
                    repo_root=repo,
                    config=cfg,
                )

            # Below 200k: no injection and no unnecessary watermark file created.
            self.assertEqual(_invoke(10_000, 189_999), {})

            # Cross 200k (bucket 1): single advisory recommending ssc + fresh-tab first and /compact fallback.
            res_200k = _invoke(15_000, 185_000)
            msg_200k = _extract_advisory(res_200k)
            self.assertIn("200,000", msg_200k)
            self.assertIn("1-line operator hint", msg_200k)
            self.assertIn("`ssc`", msg_200k)
            self.assertIn("fresh", msg_200k)
            self.assertIn("`/compact`", msg_200k)
            self.assertIn("`/swarm`", msg_200k)
            self.assertLess(msg_200k.index("`ssc`"), msg_200k.index("`/compact`"))

            wm_file = artifact_dir / "scratch" / "rule0_context_watermark.json"
            self.assertTrue(wm_file.is_file())

            # Same bucket (200k, 250k, 299,999): deduplicated -> {}.
            self.assertEqual(_invoke(15_000, 185_000), {})
            self.assertEqual(_invoke(20_000, 230_000), {})
            self.assertEqual(_invoke(20_000, 279_999), {})

            # Cross 300k (bucket 2): injects once, then deduplicates at 360k.
            res_300k = _invoke(25_000, 275_000)
            msg_300k = _extract_advisory(res_300k)
            self.assertIn("300,000", msg_300k)
            self.assertEqual(_invoke(30_000, 330_000), {})

            # Cross 400k (bucket 3): injects once, then deduplicates at 450k.
            res_400k = _invoke(25_000, 380_000)
            msg_400k = _extract_advisory(res_400k)
            self.assertIn("405,000", msg_400k)
            self.assertIn("400,000", msg_400k)
            self.assertEqual(_invoke(30_000, 420_000), {})

            # Hysteresis zone (160k >= 75% of 200k = 150k): does NOT reset watermark on minor dip.
            self.assertEqual(_invoke(10_000, 150_000), {})
            self.assertEqual(_invoke(20_000, 190_000), {})

            # Post-/compact drop (< 150k, e.g. 95k): resets bucket watermark to 0 cleanly without injecting.
            self.assertEqual(_invoke(5_000, 90_000), {})
            wm_doc = json.loads(wm_file.read_text(encoding="utf-8"))
            self.assertEqual(wm_doc["last_context_bucket"], 0)

            # Subsequent climb back to >= 200k re-triggers bucket 1!
            res_retrigger = _invoke(15_000, 195_000)
            msg_retrigger = _extract_advisory(res_retrigger)
            self.assertIn("210,000", msg_retrigger)
            self.assertIn("`ssc`", msg_retrigger)

    def test_subagent_worker_invocation_num_non_preinvocation_and_claude_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            artifact_dir = base / "brain" / "worker-4"
            transcript = _write_jsonl(
                artifact_dir / "transcript.jsonl",
                [{"input_tokens": 90_000, "cache_read_tokens": 0, "model": "gemini-4-carbon-high"}] * 4
                + [{"input_tokens": 50_000, "cache_read_tokens": 220_000, "model": "gemini-4-hydrogen-high"}],
            )
            cfg = ProjectConfig(rule0=Rule0Config())

            # 1. Swarm worker / subagent (conversationId != rootConversationId) -> {}
            self.assertEqual(
                handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "worker-4-conv",
                        "rootConversationId": "coordinator-root-conv",
                        "artifactDirectoryPath": str(artifact_dir),
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg,
                ),
                {},
            )
            self.assertFalse((artifact_dir / "scratch" / "rule0_context_watermark.json").exists())

            # 2. Missing conversationId when rootConversationId is present -> {}
            self.assertEqual(
                evaluate_preinvocation_context_advisory(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "",
                        "rootConversationId": "coordinator-root-conv",
                        "artifactDirectoryPath": str(artifact_dir),
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg,
                ),
                {},
            )

            # 3. invocationNum > 0 (or boolean True) -> {}
            for non_zero_inv in (1, 2, "3", True):
                self.assertEqual(
                    evaluate_preinvocation_context_advisory(
                        {
                            "hookEventName": "PreInvocation",
                            "invocationNum": non_zero_inv,
                            "conversationId": "root-conv",
                            "rootConversationId": "root-conv",
                            "artifactDirectoryPath": str(artifact_dir),
                            "transcriptPath": str(transcript),
                        },
                        repo_root=repo,
                        config=cfg,
                    ),
                    {},
                )

            # 4. Non-PreInvocation event -> {}
            self.assertEqual(
                evaluate_preinvocation_context_advisory(
                    {
                        "hookEventName": "Stop",
                        "invocationNum": 0,
                        "conversationId": "root-conv",
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg,
                ),
                {},
            )

            # 5. Claude Code snake_case payload -> {} and zero watermark writes
            self.assertEqual(
                handle_hook_payload(
                    {
                        "hook_event_name": "PreInvocation",
                        "session_id": "claude-sess-1",
                        "transcript_path": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg,
                ),
                {},
            )
            self.assertEqual(list(repo.glob(".rule0_context_watermark_*.json")), [])

            # 6. Top-level session with absent / empty / None rootConversationId DOES trigger
            top_res = handle_hook_payload(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "standalone-top-conv",
                    "rootConversationId": None,
                    "artifactDirectoryPath": str(artifact_dir),
                    "transcriptPath": str(transcript),
                },
                repo_root=repo,
                config=cfg,
            )
            top_msg = _extract_advisory(top_res)
            self.assertIn("270,000", top_msg)
            self.assertIn("4 recent cold-cache reloads", top_msg)

    def test_cold_reload_thrash_model_switches_nested_usage_dedup_and_reset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            artifact_dir = base / "brain" / "conv-thrash"
            transcript = artifact_dir / "transcript.jsonl"
            cfg = ProjectConfig(
                rule0=Rule0Config(
                    context_compact_hint_tokens=200_000,
                    context_cold_reload_hint_min_count=3,
                )
            )

            # Mix nested usage blocks, flat Antigravity blocks, <=50k cache=0 (ignored), and CHECKPOINT
            entries: List[Dict[str, Any]] = [
                {
                    "type": "PLANNER_RESPONSE",
                    "model": "gemini-4-carbon-high",
                    "usage": {"input_tokens": 45_000, "cache_read_tokens": 0, "output_tokens": 200},
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "model": "gemini-4-carbon-high",
                    "usage": {"input_tokens": 62_000, "cache_read_tokens": 0, "output_tokens": 400},
                },
                {
                    "type": "CHECKPOINT",
                    "input_tokens": 55_000,
                    "cache_read_tokens": 10_000,
                    "output_tokens": 300,
                },
                {
                    "type": "PLANNER_RESPONSE",
                    "model": "gemini-4-hydrogen-high",
                    "input_tokens": 68_000,
                    "cache_read_tokens": 0,
                    "output_tokens": 350,
                },
            ]
            _write_jsonl(transcript, entries)

            payload = {
                "hookEventName": "PreInvocation",
                "invocationNum": 0,
                "conversationId": "conv-thrash",
                "artifactDirectoryPath": str(artifact_dir),
                "transcriptPath": str(transcript),
                "modelName": "gemini-4-carbon-high",
            }
            # Only 2 cold reloads > 50k so far (< 3): no advisory.
            self.assertEqual(handle_hook_payload(payload, repo_root=repo, config=cfg), {})

            # Add 3rd cold reload (> 50k, cache=0): triggers once with model-switch diagnostic!
            entries.append(
                {
                    "message": {
                        "model": "gemini-4-carbon-high",
                        "usage": {"inputTokens": 74_000, "cacheReadTokens": 0, "outputTokens": 500},
                    }
                }
            )
            _write_jsonl(transcript, entries)
            res_first = handle_hook_payload(payload, repo_root=repo, config=cfg)
            msg = _extract_advisory(res_first)
            self.assertIn("3 recent cold-cache reloads", msg)
            self.assertIn("gemini-4-carbon-high", msg)
            self.assertIn("gemini-4-hydrogen-high", msg)
            self.assertIn("standalone single-model tab", msg)
            self.assertIn("`ssc`", msg)
            self.assertIn("`/compact`", msg)

            # Next turn with 4 cold reloads in same episode: deduplicated -> {}!
            entries.append(
                {
                    "model": "gemini-4-hydrogen-high",
                    "input_tokens": 80_000,
                    "cache_read_tokens": 0,
                }
            )
            _write_jsonl(transcript, entries)
            self.assertEqual(handle_hook_payload(payload, repo_root=repo, config=cfg), {})

            # Reset episode when recent window has < 3 cold reloads (e.g. cache warms up / new window).
            _write_jsonl(
                transcript,
                [
                    {"model": "gemini-4-carbon-high", "input_tokens": 4_000, "cache_read_tokens": 80_000},
                ],
            )
            self.assertEqual(handle_hook_payload(payload, repo_root=repo, config=cfg), {})

            # New thrash episode reaching 3 cold reloads again re-triggers!
            _write_jsonl(
                transcript,
                [
                    {"model": "gemini-4-carbon-high", "input_tokens": 60_000, "cache_read_tokens": 0},
                    {"model": "gemini-4-hydrogen-high", "input_tokens": 65_000, "cache_read_tokens": 0},
                    {"model": "gemini-4-carbon-high", "input_tokens": 70_000, "cache_read_tokens": 0},
                ],
            )
            res_retrigger = handle_hook_payload(payload, repo_root=repo, config=cfg)
            self.assertIn("3 recent cold-cache reloads", _extract_advisory(res_retrigger))

    def test_zero_config_disablement_for_each_and_both_knobs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            transcript = _write_jsonl(
                base / "transcript.jsonl",
                [
                    {"model": "gemini-4-carbon-high", "input_tokens": 70_000, "cache_read_tokens": 0},
                    {"model": "gemini-4-hydrogen-high", "input_tokens": 80_000, "cache_read_tokens": 0},
                    {"model": "gemini-4-carbon-high", "input_tokens": 220_000, "cache_read_tokens": 0},
                ],
            )

            # Both 0 -> completely disabled (no watermark file written)
            art_both_off = base / "art_both_off"
            cfg_both_off = ProjectConfig(
                rule0=Rule0Config(context_compact_hint_tokens=0, context_cold_reload_hint_min_count=0)
            )
            self.assertEqual(
                handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "c1",
                        "artifactDirectoryPath": str(art_both_off),
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg_both_off,
                ),
                {},
            )
            self.assertFalse((art_both_off / "scratch" / CONTEXT_WATERMARK_FILENAME).exists())

            # Compact=0, ColdReload=3 -> only cold-reload fires
            art_compact_off = base / "art_compact_off"
            cfg_compact_off = ProjectConfig(
                rule0=Rule0Config(context_compact_hint_tokens=0, context_cold_reload_hint_min_count=3)
            )
            msg_cold_only = _extract_advisory(
                handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "c2",
                        "artifactDirectoryPath": str(art_compact_off),
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg_compact_off,
                )
            )
            self.assertIn("3 recent cold-cache reloads", msg_cold_only)
            self.assertNotIn("Prompt context reached", msg_cold_only)

            # Compact=200k, ColdReload=0 -> only context-size fires
            art_cold_off = base / "art_cold_off"
            cfg_cold_off = ProjectConfig(
                rule0=Rule0Config(context_compact_hint_tokens=200_000, context_cold_reload_hint_min_count=0)
            )
            msg_ctx_only = _extract_advisory(
                handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "c3",
                        "artifactDirectoryPath": str(art_cold_off),
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg_cold_off,
                )
            )
            self.assertIn("Prompt context reached 220,000 tokens", msg_ctx_only)
            self.assertNotIn("recent cold-cache reloads", msg_ctx_only)

    def test_tail_read_64kb_bounds_malformed_lines_and_missing_transcript_noop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            cfg = ProjectConfig(rule0=Rule0Config())

            # Missing / empty / directory transcriptPath -> graceful {}
            for bad_tp in (None, "", "   ", str(base / "does_not_exist.jsonl"), str(repo)):
                self.assertEqual(
                    handle_hook_payload(
                        {
                            "hookEventName": "PreInvocation",
                            "invocationNum": 0,
                            "conversationId": "conv-missing",
                            "transcriptPath": bad_tp,
                        },
                        repo_root=repo,
                        config=cfg,
                    ),
                    {},
                )

            empty_tp = _write_jsonl(base / "empty.jsonl", [])
            self.assertEqual(
                handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "conv-empty",
                        "transcriptPath": str(empty_tp),
                    },
                    repo_root=repo,
                    config=cfg,
                ),
                {},
            )

            # All malformed JSONL lines -> graceful {}
            corrupt_tp = _write_jsonl(
                base / "corrupt.jsonl",
                [
                    "{not valid json",
                    "[]",
                    '{"input_tokens": -5, "cache_read_tokens": 10}',
                    '{"input_tokens": true, "cache_read_tokens": 10}',
                    '{"input_tokens": NaN, "cache_read_tokens": 10}',
                ],
            )
            self.assertEqual(
                handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "conv-corrupt",
                        "transcriptPath": str(corrupt_tp),
                    },
                    repo_root=repo,
                    config=cfg,
                ),
                {},
            )

            # Multi-hundred-KB transcript: older cold reloads outside ~64 KB tail are ignored,
            # partial leading line at seek boundary (including multi-byte UTF-8) is discarded cleanly,
            # and malformed lines inside the tail are skipped without crashing.
            large_tp = base / "large_transcript.jsonl"
            old_cold = json.dumps({"model": "m1", "input_tokens": 90_000, "cache_read_tokens": 0})
            padding_blob = json.dumps(
                {"type": "GENERIC", "content": "日本語🙂" * 1200}
            )
            recent_valid = json.dumps(
                {"model": "gemini-4-carbon-high", "input_tokens": 15_000, "cache_read_tokens": 210_000}
            )
            lines = [old_cold, old_cold, old_cold] + [padding_blob] * 25 + ["{corrupt_mid_tail", recent_valid]
            large_tp.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertGreater(large_tp.stat().st_size, TAIL_READ_BYTES * 2)

            summary = inspect_transcript_tail(large_tp)
            self.assertIsNotNone(summary)
            assert summary is not None
            self.assertEqual(summary.latest_prompt_tokens, 225_000)
            self.assertEqual(summary.recent_cold_reloads, 0)
            self.assertEqual(summary.skipped_corrupt_lines, 1)

            res_large = handle_hook_payload(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-large",
                    "artifactDirectoryPath": str(base / "art_large"),
                    "transcriptPath": str(large_tp),
                },
                repo_root=repo,
                config=cfg,
            )
            msg_large = _extract_advisory(res_large)
            self.assertIn("225,000", msg_large)
            self.assertNotIn("cold-cache reloads", msg_large)

    def test_adversarial_conversation_id_path_confinement_and_symlink_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            repo = base / "repo"
            (repo / ".git").mkdir(parents=True)
            artifact_dir = base / "artifact"
            artifact_dir.mkdir()
            transcript = _write_jsonl(
                base / "transcript.jsonl",
                [{"input_tokens": 25_000, "cache_read_tokens": 195_000}],
            )
            cfg = ProjectConfig(rule0=Rule0Config())

            adversarial_ids = (
                "../../../etc/passwd",
                "..\\..\\windows\\system32\\drivers\\etc\\hosts",
                "/abs/outside/root",
                "nested/sub/dir/conv",
                "conv\x00null",
                "..",
                ".",
                "",
            )
            for adv_id in adversarial_ids:
                wm_with_art = resolve_context_watermark_path(repo, str(artifact_dir), adv_id)
                self.assertTrue(
                    wm_with_art.is_relative_to((artifact_dir / "scratch").resolve()),
                    msg=f"Escaped artifact scratch dir for {adv_id!r}: {wm_with_art}",
                )

                wm_git_fallback = resolve_context_watermark_path(repo, None, adv_id)
                self.assertEqual(
                    wm_git_fallback.parent,
                    (repo / ".git").resolve(),
                    msg=f"Escaped .git fallback dir for {adv_id!r}: {wm_git_fallback}",
                )

                res = handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": adv_id,
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg,
                )
                if adv_id:
                    self.assertIn("injectSteps", res)
                self.assertTrue(wm_git_fallback.is_file())

            # Symlinked scratch dir inside artifactDirectoryPath is refused safely without escaping.
            outside_dir = base / "outside_secret"
            outside_dir.mkdir()
            sym_art = base / "sym_artifact"
            sym_art.mkdir()
            os.symlink(outside_dir, sym_art / "scratch")

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                res_direct = evaluate_preinvocation_context_advisory(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "conv-sym",
                        "artifactDirectoryPath": str(sym_art),
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg,
                )
            self.assertEqual(res_direct, {})
            self.assertEqual(list(outside_dir.iterdir()), [])
            self.assertIn("Refusing symlinked scratch directory", err_buf.getvalue())

            err_buf_hook = io.StringIO()
            with redirect_stderr(err_buf_hook):
                res_sym = handle_hook_payload(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "conv-sym",
                        "artifactDirectoryPath": str(sym_art),
                        "transcriptPath": str(transcript),
                    },
                    repo_root=repo,
                    config=cfg,
                )
            self.assertEqual(res_sym, {})
            self.assertFalse((outside_dir / CONTEXT_WATERMARK_FILENAME).exists())

    def test_worktree_commondir_fallback_corrupt_watermark_recovery_and_cli_stdin_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td).resolve()
            common_git = base / "primary_repo" / ".git"
            wt_git = common_git / "worktrees" / "wt-1"
            wt_git.mkdir(parents=True)
            (wt_git / "commondir").write_text("../..\n", encoding="utf-8")

            worktree_root = base / "wt-1"
            worktree_root.mkdir()
            (worktree_root / ".git").write_text(f"gitdir: {wt_git}\n", encoding="utf-8")

            wm_path = resolve_context_watermark_path(worktree_root, None, "conv-wt")
            self.assertEqual(wm_path.parent, common_git.resolve())

            # Seed corrupt watermark JSON and verify graceful reset + recovery
            wm_path.write_text("{corrupt watermark json", encoding="utf-8")
            transcript = _write_jsonl(
                base / "transcript.jsonl",
                [
                    {"model": "gemini-4-carbon-high", "input_tokens": 60_000, "cache_read_tokens": 0},
                    {"model": "gemini-4-carbon-high", "input_tokens": 65_000, "cache_read_tokens": 0},
                    {"model": "gemini-4-carbon-high", "input_tokens": 70_000, "cache_read_tokens": 140_000},
                ],
            )
            # Active modelName in payload differs from transcript model -> model_switches detected!
            stdin_payload = json.dumps(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-wt",
                    "rootConversationId": "conv-wt",
                    "transcriptPath": str(transcript),
                    "modelName": "gemini-4-hydrogen-high",
                    "cwd": str(worktree_root),
                }
            )
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            fake_stdin = io.StringIO(stdin_payload)
            with (
                patch("sys.stdin", fake_stdin),
                redirect_stdout(out_buf),
                redirect_stderr(err_buf),
            ):
                rc = guard_main(["--repo-root", str(worktree_root)])
            self.assertEqual(rc, 0)
            self.assertIn("resetting unreadable/corrupt context watermark", err_buf.getvalue())
            parsed_stdout = json.loads(out_buf.getvalue())
            advisory = _extract_advisory(parsed_stdout)
            self.assertIn("210,000", advisory)
            self.assertIn("`ssc`", advisory)
            repaired_wm = json.loads(wm_path.read_text(encoding="utf-8"))
            self.assertEqual(repaired_wm["last_context_bucket"], 1)

    def test_multi_signal_v2_config_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_file = root / ".agents" / "rule0.json"
            cfg_file.parent.mkdir(parents=True, exist_ok=True)
            cfg_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rule0": {
                            "context_cache_hit_warn_floor": 0.55,
                            "context_cache_hit_warm_floor": 0.92,
                            "context_idle_ttl_minutes": 12.5,
                            "context_cached_token_weight": 0.15,
                            "context_advisory_cooldown_turns": 4,
                        },
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_config(root)
            self.assertAlmostEqual(loaded.rule0.context_cache_hit_warn_floor, 0.55)
            self.assertAlmostEqual(loaded.rule0.context_cache_hit_warm_floor, 0.92)
            self.assertAlmostEqual(loaded.rule0.context_idle_ttl_minutes, 12.5)
            self.assertAlmostEqual(loaded.rule0.context_cached_token_weight, 0.15)
            self.assertEqual(loaded.rule0.context_advisory_cooldown_turns, 4)

            # Fail closed on warm_floor < warn_floor, out-of-range floats, and invalid cooldown
            for bad_patch in (
                {"context_cache_hit_warn_floor": 0.85, "context_cache_hit_warm_floor": 0.70},
                {"context_cache_hit_warn_floor": 0.0},
                {"context_cached_token_weight": 1.5},
                {"context_idle_ttl_minutes": -1.0},
                {"context_advisory_cooldown_turns": -1},
                {"context_advisory_cooldown_turns": True},
            ):
                cfg_file.write_text(json.dumps({"schema_version": "1.0", "rule0": bad_patch}), encoding="utf-8")
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad_patch!r}"):
                    load_config(root)

    def test_multi_signal_warm_burst_suppression_cold_thrash_idle_ttl_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            cfg = ProjectConfig(
                rule0=Rule0Config(
                    context_compact_hint_tokens=200_000,
                    context_cold_reload_hint_min_count=3,
                    context_cache_hit_warn_floor=0.60,
                    context_cache_hit_warm_floor=0.90,
                    context_idle_ttl_minutes=10.0,
                    context_cached_token_weight=0.10,
                    context_advisory_cooldown_turns=4,
                )
            )

            # 1. Warm-cache active burst suppression & hysteresis cooldown
            art_burst = base / "art_burst"
            tp_burst = art_burst / "transcript.jsonl"
            t0 = 1_760_000_000.0
            _write_jsonl(
                tp_burst,
                [
                    {"input_tokens": 5_000, "cache_read_tokens": 205_000, "timestamp": t0},
                    {"input_tokens": 6_000, "cache_read_tokens": 210_000, "timestamp": t0 + 10.0},
                ],
            )
            res_b1 = evaluate_preinvocation_context_advisory(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-burst",
                    "artifactDirectoryPath": str(art_burst),
                    "transcriptPath": str(tp_burst),
                    "timestamp": t0 + 20.0,
                },
                repo_root=repo,
                config=cfg,
            )
            msg_b1 = _extract_advisory(res_b1)
            self.assertIn("97% cache hit, active burst", msg_b1)
            self.assertIn("weighted ~", msg_b1)
            self.assertIn("warm cache", msg_b1)

            # Next turn 15s later still in warm burst (even crossing 308k within cooldown) -> suppressed!
            _write_jsonl(
                tp_burst,
                [
                    {"input_tokens": 5_000, "cache_read_tokens": 205_000, "timestamp": t0},
                    {"input_tokens": 6_000, "cache_read_tokens": 210_000, "timestamp": t0 + 10.0},
                    {"input_tokens": 9_000, "cache_read_tokens": 299_000, "timestamp": t0 + 35.0},
                ],
            )
            res_b2 = evaluate_preinvocation_context_advisory(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-burst",
                    "artifactDirectoryPath": str(art_burst),
                    "transcriptPath": str(tp_burst),
                    "timestamp": t0 + 45.0,
                },
                repo_root=repo,
                config=cfg,
            )
            self.assertEqual(res_b2, {})

            # 2. Cold-cache thrash alert (moderate 180k @ ~42% hit rate escalates immediately even within cooldown)
            _write_jsonl(
                tp_burst,
                [
                    {"input_tokens": 104_000, "cache_read_tokens": 76_000, "timestamp": t0 + 60.0},
                ],
            )
            res_thrash = evaluate_preinvocation_context_advisory(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-burst",
                    "artifactDirectoryPath": str(art_burst),
                    "transcriptPath": str(tp_burst),
                    "timestamp": t0 + 70.0,
                },
                repo_root=repo,
                config=cfg,
            )
            msg_thrash = _extract_advisory(res_thrash)
            self.assertIn("180k @ 42% cache hit, cold-cache thrash", msg_thrash)
            self.assertIn("Cold-cache thrashing detected", msg_thrash)
            self.assertIn("break-even", msg_thrash)

            # 3. Idle-gap KV-TTL cliff warning (>= 150k after >= 10m idle)
            art_idle = base / "art_idle"
            tp_idle = art_idle / "transcript.jsonl"
            _write_jsonl(
                tp_idle,
                [
                    {"input_tokens": 12_000, "cache_read_tokens": 153_000, "timestamp": t0},
                ],
            )
            res_idle = evaluate_preinvocation_context_advisory(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-idle",
                    "artifactDirectoryPath": str(art_idle),
                    "transcriptPath": str(tp_idle),
                    "timestamp": t0 + 14 * 60.0,
                },
                repo_root=repo,
                config=cfg,
            )
            msg_idle = _extract_advisory(res_idle)
            self.assertIn("165k @ 93% cache hit, 14m idle KV-TTL cliff", msg_idle)
            self.assertIn("cold-cache rewrite", msg_idle)

            # 4. Graceful scalar fallback when cache-hit & timestamp metadata are completely absent
            art_fb = base / "art_fallback"
            tp_fb = art_fb / "transcript.jsonl"
            _write_jsonl(tp_fb, [{"input_tokens": 215_000}])
            res_fb = evaluate_preinvocation_context_advisory(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-fallback",
                    "artifactDirectoryPath": str(art_fb),
                    "transcriptPath": str(tp_fb),
                },
                repo_root=repo,
                config=cfg,
            )
            msg_fb = _extract_advisory(res_fb)
            self.assertIn("scalar watermark", msg_fb)
            self.assertIn("215,000", msg_fb)
            # Deduplicates in same bucket on repeat turn
            self.assertEqual(
                evaluate_preinvocation_context_advisory(
                    {
                        "hookEventName": "PreInvocation",
                        "invocationNum": 0,
                        "conversationId": "conv-fallback",
                        "artifactDirectoryPath": str(art_fb),
                        "transcriptPath": str(tp_fb),
                    },
                    repo_root=repo,
                    config=cfg,
                ),
                {},
            )

    def test_probe9_huge_integers_pre1970_timestamp_and_unconfined_git_head_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            (repo / ".git").mkdir(parents=True)
            # Adversarial absolute ref in .git/HEAD must not read outside .git
            outside = base / "secret.txt"
            outside.write_text("deadbeefcafebabe1234567890\n", encoding="utf-8")
            (repo / ".git" / "HEAD").write_text(f"ref: {outside}\n", encoding="utf-8")

            art = base / "art_p9"
            tp = art / "transcript.jsonl"
            huge = 10**400
            _write_jsonl(
                tp,
                [
                    {"input_tokens": huge, "cache_read_tokens": 0, "timestamp": huge},
                    {"input_tokens": 210_000, "cache_read_tokens": 0, "timestamp": "1900-01-01T00:00:00Z"},
                ],
            )
            # Seed watermark with >308-digit last_seen_ts -> must not raise OverflowError
            wm_path = resolve_context_watermark_path(repo, str(art), "conv-p9")
            wm_path.parent.mkdir(parents=True, exist_ok=True)
            wm_path.write_text(
                json.dumps(
                    {
                        "version": 2,
                        "conversations": {
                            "ignored": {},
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = ProjectConfig(rule0=Rule0Config(context_compact_hint_tokens=200_000))
            res = evaluate_preinvocation_context_advisory(
                {
                    "hookEventName": "PreInvocation",
                    "invocationNum": 0,
                    "conversationId": "conv-p9",
                    "artifactDirectoryPath": str(art),
                    "transcriptPath": str(tp),
                    "timestamp": huge,
                },
                repo_root=repo,
                config=cfg,
            )
            msg = _extract_advisory(res)
            self.assertIn("210,000", msg)
            saved = json.loads(wm_path.read_text(encoding="utf-8"))
            for conv_entry in saved["conversations"].values():
                self.assertNotIn("deadbeef", str(conv_entry.get("last_git_head") or ""))


if __name__ == "__main__":
    unittest.main()
