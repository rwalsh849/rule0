"""Stdlib `unittest` suite for `adapters/antigravity/quota_audit.py`."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from typing import Any, Dict, List, Mapping, Sequence, Tuple
import unittest

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT_PATH = _REPO_ROOT / "adapters" / "antigravity" / "quota_audit.py"


def _load_quota_audit_module() -> Any:
    spec = importlib.util.spec_from_file_location("antigravity_quota_audit", _SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec for {_SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


quota_audit = _load_quota_audit_module()


def _write_transcript(brain_dir: Path, conversation_id: str, records: Sequence[Any]) -> Path:
    path = brain_dir / conversation_id / ".system_generated" / "logs" / "transcript.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: List[str] = []
    for rec in records:
        if isinstance(rec, str):
            lines.append(rec)
        else:
            lines.append(json.dumps(rec))
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return path


def _run_cli(
    argv: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    now: datetime | None = None,
) -> Tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    clean_env: Dict[str, str] = {} if env is None else dict(env)
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = quota_audit.main(list(argv), env=clean_env, now=now)
    return rc, out_buf.getvalue(), err_buf.getvalue()


class _FakeConversationServiceHandler(BaseHTTPRequestHandler):
    conversations: Dict[str, Dict[str, Any]] = {}
    expected_csrf: str = "test-csrf-token"
    enable_list_conversations: bool = True
    calls: List[Tuple[str, Dict[str, Any]]] = []

    def log_message(self, fmt: str, *args: Any) -> None:
        _ = (fmt, args)

    def do_POST(self) -> None:
        if self.headers.get("Connect-Protocol-Version") != "1":
            self.send_response(400)
            self.end_headers()
            return
        if self.headers.get("x-antigravity-csrf-token") != self.expected_csrf:
            self.send_response(403)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        type(self).calls.append((self.path, body))

        if self.path == "/product.v1.ConversationService/GetConversation":
            cid = body.get("conversationId", "")
            conv = self.conversations.get(cid)
            if conv is None:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'{"code":"not_found"}')
                return
            payload = json.dumps(conv).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        if self.path == "/product.v1.ConversationService/ListConversations" and self.enable_list_conversations:
            parent_id = body.get("parentConversationId")
            matches = [
                c
                for c in self.conversations.values()
                if c.get("metadata", {}).get("parentConversationId") == parent_id
            ]
            payload = json.dumps({"conversations": matches}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_response(404)
        self.end_headers()


class TestAntigravityQuotaAudit(unittest.TestCase):
    def test_exact_token_aggregation_across_multiple_models_and_turns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = Path(td) / "brain"
            _write_transcript(
                brain,
                "conv-multi",
                [
                    {
                        "step_index": 0,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "created_at": "2026-12-21T20:00:00Z",
                        "content": "Audit repo",
                    },
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "created_at": "2026-12-21T20:00:05Z",
                        "model": "gemini-4-carbon-high",
                        "input_tokens": 18000,
                        "cache_read_tokens": 0,
                        "output_tokens": 600,
                    },
                    {
                        "step_index": 2,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "status": "DONE",
                        "created_at": "2026-12-21T20:00:07Z",
                        "content": "Created At: 2026-12-21T20:00:06Z\nCompleted At: 2026-12-21T20:00:07Z\nOK",
                    },
                    {
                        "step_index": 3,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "created_at": "2026-12-21T20:00:10Z",
                        "model": "gemini-4-carbon-high",
                        "input_tokens": 4000,
                        "cache_read_tokens": 18000,
                        "output_tokens": 400,
                    },
                    {
                        "step_index": 4,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "created_at": "2026-12-21T20:00:20Z",
                        "model": "gemini-4-carbon-medium",
                        "input_tokens": 3000,
                        "cache_read_tokens": 22000,
                        "output_tokens": 250,
                    },
                    {
                        "step_index": 5,
                        "source": "SYSTEM",
                        "type": "CHECKPOINT",
                        "status": "DONE",
                        "created_at": "2026-12-21T20:00:30Z",
                        "input_tokens": 1000,
                        "cache_read_tokens": 25000,
                        "output_tokens": 1200,
                    },
                    {
                        "step_index": 6,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "created_at": "2026-12-21T20:00:40Z",
                        "model": "gemini-4-carbon-high",
                        "usage": {
                            "input_tokens": 2000,
                            "cache_read_tokens": 10000,
                            "output_tokens": 300,
                        },
                    },
                ],
            )

            rc, out, err = _run_cli(
                ["--brain-dir", str(brain), "--conversation-id", "conv-multi", "--json"],
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(err, "")
            doc = json.loads(out)
            self.assertEqual(doc["status"], "ok")
            self.assertEqual(doc["turns"], 5)
            self.assertEqual(doc["uncached_input_tokens"], 28000)
            self.assertEqual(doc["cached_input_tokens"], 75000)
            self.assertEqual(doc["total_input_tokens"], 103000)
            self.assertEqual(doc["output_tokens"], 2750)
            self.assertAlmostEqual(doc["cache_hit_pct"], round(100.0 * 75000 / 103000, 2), places=2)
            # Latest turn is step 6 (2000 + 10000 = 12000), peak is step 5 (1000 + 25000 = 26000)
            self.assertEqual(doc["latest_context_tokens"], 12000)
            self.assertEqual(doc["peak_context_tokens"], 26000)
            # Turn 1 had cache_read_tokens=0 and input_tokens=18000 (<= 20000), so 0 cold reloads
            self.assertEqual(doc["cold_reload_turns"], 0)
            self.assertEqual(doc["cold_reload_share_pct"], 0.0)
            self.assertEqual(doc["warnings"], [])

            by_model = doc["by_model"]
            self.assertEqual(
                set(by_model.keys()),
                {"(system/checkpoint)", "gemini-4-carbon-high", "gemini-4-carbon-medium"},
            )
            self.assertEqual(by_model["gemini-4-carbon-high"]["turns"], 3)
            self.assertEqual(by_model["gemini-4-carbon-high"]["uncached_input_tokens"], 24000)
            self.assertEqual(by_model["gemini-4-carbon-high"]["cached_input_tokens"], 28000)
            self.assertEqual(by_model["gemini-4-carbon-high"]["output_tokens"], 1300)
            self.assertEqual(by_model["gemini-4-carbon-medium"]["uncached_input_tokens"], 3000)
            self.assertEqual(by_model["(system/checkpoint)"]["output_tokens"], 1200)

            rc_txt, out_txt, _ = _run_cli(["--brain-dir", str(brain), "--conversation-id", "conv-multi"])
            self.assertEqual(rc_txt, 0)
            self.assertIn("28,000 uncached + 75,000 cached", out_txt)
            self.assertIn("gemini-4-carbon-high", out_txt)
            self.assertIn("Advisories:              none", out_txt)

    def test_cold_reload_share_and_warning_trigger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = Path(td) / "brain"
            # Boundary check: 20,000 exact is NOT > 20,000, while 35,000 and 55,000 ARE > 20,000.
            _write_transcript(
                brain,
                "conv-orchestrator",
                [
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-neon-high",
                        "input_tokens": 20000,
                        "cache_read_tokens": 0,
                        "output_tokens": 500,
                    },
                    {
                        "step_index": 2,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-helium-high",
                        "input_tokens": 35000,
                        "cache_read_tokens": 0,
                        "output_tokens": 400,
                    },
                    {
                        "step_index": 3,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-helium-high",
                        "input_tokens": 5000,
                        "cache_read_tokens": 35000,
                        "output_tokens": 300,
                    },
                    {
                        "step_index": 4,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-neon-high",
                        "input_tokens": 55000,
                        "cache_read_tokens": 0,
                        "output_tokens": 700,
                    },
                ],
            )

            rc, out, err = _run_cli(
                ["--brain-dir", str(brain), "--conversation-id", "conv-orchestrator", "--json"],
            )
            self.assertEqual(rc, 0, err)
            doc = json.loads(out)
            # Total uncached = 20000 + 35000 + 5000 + 55000 = 115000
            # Cold reloads (>20000, cache=0) = 35000 + 55000 = 90000 across 2 turns
            self.assertEqual(doc["uncached_input_tokens"], 115000)
            self.assertEqual(doc["cold_reload_turns"], 2)
            self.assertEqual(doc["large_prompt_turns"], 3)
            self.assertEqual(doc["cold_reload_input_tokens"], 90000)
            self.assertAlmostEqual(doc["cold_reload_share_pct"], round(90000 * 100.0 / 115000, 2), places=2)
            self.assertIn("cold_reload_share_exceeded", doc["warning_codes"])
            self.assertTrue(any("Plan-Execute" in w for w in doc["warnings"]))

            # Raising warn threshold above 80% suppresses the cold-reload warning
            rc2, out2, _ = _run_cli(
                [
                    "--brain-dir",
                    str(brain),
                    "--conversation-id",
                    "conv-orchestrator",
                    "--cold-reload-warn-pct",
                    "85.0",
                    "--json",
                ],
            )
            self.assertEqual(rc2, 0)
            self.assertNotIn("cold_reload_share_exceeded", json.loads(out2)["warning_codes"])

    def test_context_threshold_rollover_advisory(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = Path(td) / "brain"
            tp = _write_transcript(
                brain,
                "conv-bloated",
                [
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-carbon-high",
                        "input_tokens": 18000,
                        "cache_read_tokens": 195000,
                        "output_tokens": 900,
                    },
                ],
            )
            rc, out, err = _run_cli(["--transcript-path", str(tp), "--json"])
            self.assertEqual(rc, 0, err)
            doc = json.loads(out)
            self.assertEqual(doc["latest_context_tokens"], 213000)
            self.assertIn("context_threshold_exceeded", doc["warning_codes"])
            self.assertTrue(
                any("Next-Session Handoff Prompt" in w and "/compact" in w for w in doc["warnings"])
            )

    def test_rolling_window_hours_and_days_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = Path(td) / "brain"
            ref_now = datetime(2026, 12, 21, 22, 0, 0, tzinfo=timezone.utc)

            _write_transcript(
                brain,
                "sess-2h",
                [
                    {
                        "model": "gemini-4-carbon-high",
                        "created_at": "2026-12-21T20:00:00Z",
                        "input_tokens": 10000,
                        "cache_read_tokens": 30000,
                        "output_tokens": 500,
                    }
                ],
            )
            _write_transcript(
                brain,
                "sess-10h",
                [
                    {
                        "model": "gemini-4-carbon-medium",
                        "created_at": "2026-12-21T12:00:00Z",
                        "input_tokens": 15000,
                        "cache_read_tokens": 45000,
                        "output_tokens": 700,
                    }
                ],
            )
            _write_transcript(
                brain,
                "sess-30h",
                [
                    {
                        "model": "gemini-4-carbon-high",
                        "created_at": "2026-12-20T16:00:00Z",
                        "input_tokens": 50000,
                        "cache_read_tokens": 100000,
                        "output_tokens": 2000,
                    }
                ],
            )
            # Entry without created_at falls back to file mtime
            mtime_recent = _write_transcript(
                brain,
                "sess-mtime-recent",
                [{"model": "gemini-4-carbon-high", "input_tokens": 4000, "cache_read_tokens": 8000, "output_tokens": 100}],
            )
            recent_epoch = datetime(2026, 12, 21, 21, 0, 0, tzinfo=timezone.utc).timestamp()
            os.utime(mtime_recent, (recent_epoch, recent_epoch))

            mtime_old = _write_transcript(
                brain,
                "sess-mtime-old",
                [{"model": "gemini-4-carbon-high", "input_tokens": 9000, "cache_read_tokens": 9000, "output_tokens": 100}],
            )
            old_epoch = datetime(2026, 12, 19, 12, 0, 0, tzinfo=timezone.utc).timestamp()
            os.utime(mtime_old, (old_epoch, old_epoch))

            rc_5h, out_5h, err_5h = _run_cli(
                ["--brain-dir", str(brain), "--hours", "5", "--json"],
                now=ref_now,
            )
            self.assertEqual(rc_5h, 0, err_5h)
            doc_5h = json.loads(out_5h)
            self.assertEqual(doc_5h["conversations_scanned"], 2)
            self.assertEqual(doc_5h["uncached_input_tokens"], 14000)
            self.assertEqual(doc_5h["cached_input_tokens"], 38000)
            self.assertEqual(doc_5h["output_tokens"], 600)

            rc_1d, out_1d, err_1d = _run_cli(
                ["--brain-dir", str(brain), "--days", "1", "--json"],
                now=ref_now,
            )
            self.assertEqual(rc_1d, 0, err_1d)
            doc_1d = json.loads(out_1d)
            self.assertEqual(doc_1d["conversations_scanned"], 3)
            self.assertEqual(doc_1d["uncached_input_tokens"], 29000)
            self.assertEqual(doc_1d["cached_input_tokens"], 83000)
            self.assertEqual(doc_1d["output_tokens"], 1300)

    def test_child_discovery_via_transcript_conversation_service_and_ls_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = Path(td) / "brain"
            _write_transcript(
                brain,
                "parent-root",
                [
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-carbon-high",
                        "input_tokens": 10000,
                        "cache_read_tokens": 20000,
                        "output_tokens": 500,
                    },
                    {
                        "step_index": 2,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "content": (
                            "Created At: 2026-12-21T22:00:00Z\nCompleted At: 2026-12-21T22:00:02Z\n"
                            '{"status":"added","name":"worker-1","conversation_id":"child-swarm-1"}'
                        ),
                    },
                    {
                        "step_index": 3,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "content": (
                            "Created At: 2026-12-21T22:00:03Z\nCompleted At: 2026-12-21T22:00:05Z\n"
                            "Created the following subagent:\n"
                            '{\n  "conversationId": "child-sub-2"\n}'
                        ),
                    },
                    # Decoy read_file output referencing an unrelated top-level session ID
                    {
                        "step_index": 4,
                        "source": "MODEL",
                        "type": "GENERIC",
                        "content": (
                            "Created At: 2026-12-21T22:00:06Z\nCompleted At: 2026-12-21T22:00:07Z\n"
                            'Showing lines 1-5 of 5\n1: {"conversationId": "unrelated-top"}'
                        ),
                    },
                ],
            )
            _write_transcript(
                brain,
                "child-swarm-1",
                [
                    {
                        "step_index": 0,
                        "source": "SYSTEM",
                        "type": "SYSTEM_MESSAGE",
                        "content": "[Message] sender=parent-root content=assigned",
                    },
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-carbon-medium",
                        "input_tokens": 5000,
                        "cache_read_tokens": 15000,
                        "output_tokens": 200,
                    },
                ],
            )
            _write_transcript(
                brain,
                "child-sub-2",
                [
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-carbon-medium",
                        "input_tokens": 3000,
                        "cache_read_tokens": 0,
                        "output_tokens": 150,
                    }
                ],
            )
            _write_transcript(
                brain,
                "child-ls-only-3",
                [
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-carbon-high",
                        "input_tokens": 4000,
                        "cache_read_tokens": 12000,
                        "output_tokens": 300,
                    }
                ],
            )
            _write_transcript(
                brain,
                "unrelated-top",
                [
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "model": "gemini-4-carbon-high",
                        "input_tokens": 99000,
                        "cache_read_tokens": 0,
                        "output_tokens": 999,
                    }
                ],
            )

            # 1. Transcript-only mode (no ANTIGRAVITY_LS_ADDRESS)
            rc_off, out_off, err_off = _run_cli(
                ["--brain-dir", str(brain), "--conversation-id", "parent-root", "--include-children", "--json"],
                env={},
            )
            self.assertEqual(rc_off, 0, err_off)
            doc_off = json.loads(out_off)
            self.assertEqual(doc_off["child_discovery_source"], "transcript_only")
            self.assertEqual(doc_off["conversations_scanned"], 3)
            self.assertEqual(doc_off["uncached_input_tokens"], 18000)

            # 2. Unreachable ANTIGRAVITY_LS_ADDRESS falls back gracefully to transcript-only
            sock_probe = HTTPServer(("127.0.0.1", 0), _FakeConversationServiceHandler)
            closed_port = sock_probe.server_address[1]
            sock_probe.server_close()

            rc_fb, out_fb, err_fb = _run_cli(
                [
                    "--brain-dir",
                    str(brain),
                    "--include-children",
                    "--ls-timeout",
                    "0.5",
                    "--json",
                ],
                env={
                    "ANTIGRAVITY_CONVERSATION_ID": "parent-root",
                    "ANTIGRAVITY_LS_ADDRESS": f"127.0.0.1:{closed_port}",
                    "ANTIGRAVITY_CSRF_TOKEN": "test-csrf-token",
                },
            )
            self.assertEqual(rc_fb, 0, err_fb)
            doc_fb = json.loads(out_fb)
            self.assertEqual(doc_fb["child_discovery_source"], "transcript_only")
            self.assertEqual(doc_fb["conversations_scanned"], 3)
            self.assertTrue(len(doc_fb["ls_warnings"]) >= 1)

            # 3. Live mock ConversationService discovers child-ls-only-3 and enriches metadata
            _FakeConversationServiceHandler.calls = []
            _FakeConversationServiceHandler.enable_list_conversations = True
            _FakeConversationServiceHandler.conversations = {
                "parent-root": {
                    "id": "parent-root",
                    "metadata": {"rootConversationId": "parent-root"},
                    "annotations": {"title": "SDLC Train Root"},
                    "state": {"runState": "RUN_STATE_RUNNING"},
                },
                "child-swarm-1": {
                    "id": "child-swarm-1",
                    "metadata": {"parentConversationId": "parent-root", "rootConversationId": "parent-root"},
                    "annotations": {"title": "Worker 1"},
                    "state": {"runState": "RUN_STATE_IDLE"},
                },
                "child-sub-2": {
                    "id": "child-sub-2",
                    "metadata": {"parentConversationId": "parent-root", "rootConversationId": "parent-root"},
                    "annotations": {},
                    "state": {"summary": "Subagent 2", "runState": "RUN_STATE_IDLE"},
                },
                "child-ls-only-3": {
                    "id": "child-ls-only-3",
                    "metadata": {"parentConversationId": "parent-root", "rootConversationId": "parent-root"},
                    "annotations": {"title": "Worker 3"},
                    "state": {"runState": "RUN_STATE_RUNNING"},
                },
                "unrelated-top": {
                    "id": "unrelated-top",
                    "metadata": {"rootConversationId": "unrelated-top"},
                    "annotations": {"title": "Other Tab"},
                    "state": {"runState": "RUN_STATE_IDLE"},
                },
            }
            server = HTTPServer(("127.0.0.1", 0), _FakeConversationServiceHandler)
            port = server.server_address[1]
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.01},
                daemon=True,
            )
            thread.start()
            try:
                rc_ls, out_ls, err_ls = _run_cli(
                    ["--brain-dir", str(brain), "--include-children", "--json"],
                    env={
                        "ANTIGRAVITY_CONVERSATION_ID": "parent-root",
                        "ANTIGRAVITY_LS_ADDRESS": f"127.0.0.1:{port}",
                        "ANTIGRAVITY_CSRF_TOKEN": "test-csrf-token",
                    },
                )
                # 4. GetConversation-only server (ListConversations 404) still discovers child-ls-only-3
                _FakeConversationServiceHandler.enable_list_conversations = False
                rc_gc, out_gc, err_gc = _run_cli(
                    ["--brain-dir", str(brain), "--include-children", "--json"],
                    env={
                        "ANTIGRAVITY_CONVERSATION_ID": "parent-root",
                        "ANTIGRAVITY_LS_ADDRESS": f"127.0.0.1:{port}",
                        "ANTIGRAVITY_CSRF_TOKEN": "test-csrf-token",
                    },
                )
            finally:
                _FakeConversationServiceHandler.enable_list_conversations = True
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

            self.assertEqual(rc_ls, 0, err_ls)
            doc_ls = json.loads(out_ls)
            self.assertEqual(doc_ls["child_discovery_source"], "conversation_service+transcript")
            self.assertEqual(doc_ls["conversations_scanned"], 4)
            self.assertEqual(doc_ls["uncached_input_tokens"], 22000)
            self.assertEqual(doc_ls["conversations"][0]["title"], "SDLC Train Root")

            self.assertEqual(rc_gc, 0, err_gc)
            doc_gc = json.loads(out_gc)
            self.assertEqual(doc_gc["conversations_scanned"], 4)
            self.assertEqual(doc_gc["uncached_input_tokens"], 22000)

    def test_malformed_jsonl_and_missing_explicit_targets_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            brain = Path(td) / "brain"
            missing_file = Path(td) / "does_not_exist.jsonl"

            rc_missing, _, err_missing = _run_cli(["--transcript-path", str(missing_file)])
            self.assertNotEqual(rc_missing, 0)
            self.assertIn("does not exist", err_missing)

            rc_cid, _, err_cid = _run_cli(["--brain-dir", str(brain), "--conversation-id", "no-such-conv"])
            self.assertNotEqual(rc_cid, 0)
            self.assertIn("does not exist", err_cid)

            rc_trav, _, err_trav = _run_cli(["--brain-dir", str(brain), "--conversation-id", "../escape"])
            self.assertNotEqual(rc_trav, 0)
            self.assertIn("Invalid conversation ID", err_trav)

            bad_path = _write_transcript(
                brain,
                "conv-corrupt",
                [
                    {"model": "gemini-4-carbon-high", "input_tokens": 5000, "cache_read_tokens": 10000, "output_tokens": 200},
                    "{corrupt json line",
                    "[1, 2, 3]",
                    {"model": "gemini-4-carbon-high", "input_tokens": -5, "cache_read_tokens": 0, "output_tokens": 10},
                ],
            )

            # Strict fail-closed default
            rc_bad, _, err_bad = _run_cli(["--transcript-path", str(bad_path)])
            self.assertNotEqual(rc_bad, 0)
            self.assertIn("conv-corrupt", err_bad)
            self.assertIn(":2:", err_bad)

            # Explicit --skip-malformed-lines surfaces exact malformed count & error details
            rc_skip, out_skip, err_skip = _run_cli(
                ["--transcript-path", str(bad_path), "--skip-malformed-lines", "--json"],
            )
            self.assertEqual(rc_skip, 0, err_skip)
            doc_skip = json.loads(out_skip)
            self.assertEqual(doc_skip["turns"], 1)
            self.assertEqual(doc_skip["uncached_input_tokens"], 5000)
            self.assertEqual(doc_skip["malformed_lines"], 3)
            self.assertEqual(len(doc_skip["malformed_errors"]), 3)

            # Invalid CLI threshold values fail closed
            rc_neg_h, _, err_neg_h = _run_cli(["--brain-dir", str(brain), "--hours", "0"])
            self.assertNotEqual(rc_neg_h, 0)
            self.assertIn("--hours", err_neg_h)

    def test_clean_skip_outside_antigravity_and_subprocess_cli_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            absent_brain = Path(td) / "no_antigravity_brain"

            # No explicit target + no env + absent brain_dir -> exit 0, status=skipped
            rc1, out1, err1 = _run_cli(["--brain-dir", str(absent_brain), "--json"], env={})
            self.assertEqual(rc1, 0, err1)
            self.assertEqual(json.loads(out1)["status"], "skipped")

            rc2, out2, err2 = _run_cli(["--brain-dir", str(absent_brain), "--hours", "5", "--json"], env={})
            self.assertEqual(rc2, 0, err2)
            self.assertEqual(json.loads(out2)["status"], "skipped")

            # Real subprocess CLI smoke test with stripped Antigravity env vars
            sub_env = {k: v for k, v in os.environ.items() if not k.startswith("ANTIGRAVITY_")}
            sub_env["ANTIGRAVITY_BRAIN_DIR"] = str(absent_brain)
            proc = subprocess.run(
                [sys.executable, str(_SCRIPT_PATH), "--hours", "5"],
                capture_output=True,
                text=True,
                env=sub_env,
                check=False,
                timeout=10.0,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("skipped", proc.stdout)


if __name__ == "__main__":
    unittest.main()
