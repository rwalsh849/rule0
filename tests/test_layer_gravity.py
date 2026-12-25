"""Dual-profile unit & negative tests for declarative multi-stack Cascading Layer Gravity (`#260`)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from rule0.config import ConfigError, load_config
from rule0.guard import audit_diff_rule0_invariants, audit_repo_rule0_invariants


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "commit", "-m", "init"], check=True, capture_output=True)


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        fp = root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")


class TestLayerGravityConfigValidation(unittest.TestCase):
    def test_omitted_layer_gravity_defaults_to_none_and_invalid_configs_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / ".agents" / "rule0.json"
            cfg_path.parent.mkdir(parents=True)

            # Omitted layer_gravity -> None (zero breaking change)
            cfg_path.write_text(json.dumps({"schema_version": "1.0", "rule0": {}}), encoding="utf-8")
            self.assertIsNone(load_config(root, require_config=True).rule0.layer_gravity)

            base_stacks = {
                "app": [
                    {"name": "db", "paths": ["src/db/**"]},
                    {"name": "api", "paths": ["src/api/**"]},
                ],
                "ops": [
                    {"name": "kernel", "paths": ["src/kernel/**"]},
                ],
            }
            bad_payloads = [
                # Empty stacks
                {"stacks": {}},
                # Duplicate layer name
                {"stacks": {"app": [{"name": "db", "paths": ["a/**"]}, {"name": "db", "paths": ["b/**"]}]}},
                # Path traversal
                {"stacks": {"app": [{"name": "db", "paths": ["../escape/**"]}]}},
                # Unknown stack in cross_stack_rules
                {"stacks": base_stacks, "cross_stack_rules": [{"from": "ghost.db", "forbid": ["ops.*"]}]},
                # Unknown layer in cross_stack_rules
                {"stacks": base_stacks, "cross_stack_rules": [{"from": "app.db", "forbid": ["ops.missing"]}]},
                # Ambiguous bare layer name when >1 stacks exist
                {"stacks": base_stacks, "forbidden_imports_above_layer": [{"layer": "db", "modules": ["sqlite3"]}]},
                # Invalid regex in forbidden_patterns_above_layer
                {"stacks": base_stacks, "forbidden_patterns_above_layer": [{"layer": "app.db", "patterns": ["[unclosed"]}]},
                # Invalid target enum
                {
                    "stacks": base_stacks,
                    "forbidden_patterns_above_layer": [{"layer": "app.db", "patterns": ["SELECT"], "target": "bad"}],
                },
                # Complexity ratchet with zero caps set
                {"stacks": base_stacks, "layer_complexity_ratchet": [{"layer": "app.api"}]},
                # Boolean cap rejected
                {
                    "stacks": base_stacks,
                    "layer_complexity_ratchet": [{"layer": "app.api", "max_mutable_globals": True}],
                },
                # Unknown key inside layer_gravity
                {"stacks": base_stacks, "unknown_key": 1},
            ]
            for bad_lg in bad_payloads:
                cfg_path.write_text(
                    json.dumps({"schema_version": "1.0", "rule0": {"layer_gravity": bad_lg}}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError, msg=f"Expected ConfigError for {bad_lg}"):
                    load_config(root, require_config=True)


class TestLayerGravityProfileASingleStackCascading(unittest.TestCase):
    """Profile A: single-stack cascading enforcement (read-only web / ingest pipeline)."""

    def test_single_stack_cascading_imports_patterns_comments_and_exemptions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lg_cfg = {
                "stacks": {
                    "web_read": [
                        {"name": "offline_build", "paths": ["src/build/**"]},
                        {"name": "parse_normalizer", "paths": ["src/parse/**"]},
                        {"name": "domain_service", "paths": ["src/domain/**"]},
                        {"name": "serving_api", "paths": ["src/api/**"]},
                        {"name": "frontend_ui", "paths": ["frontend/src/**"]},
                    ]
                },
                "forbidden_imports_above_layer": [
                    {
                        "layer": "offline_build",
                        "modules": ["sqlite3"],
                        "rationale": "Zero embedded SQLite above offline_build",
                    }
                ],
                "forbidden_patterns_above_layer": [
                    {
                        "layer": "parse_normalizer",
                        "patterns": [r"strip_markup\(", r"<[^>]+>"],
                        "rationale": "Normalize markup in parse_normalizer only",
                    }
                ],
            }
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(
                        {
                            "schema_version": "1.0",
                            "rule0": {
                                "scan_dirs": ["src"],
                                "strict_src_dirs": ["src"],
                                "check_runtime_airgap": False,
                                "layer_gravity": lg_cfg,
                            },
                        }
                    ),
                    # Allowed inside lowest layer (offline_build)
                    "src/build/indexer.py": "import sqlite3\n\ndef build() -> None:\n    pass\n",
                    # Allowed inside parse_normalizer
                    "src/parse/cleaner.py": 'import re\n\ndef strip_markup(s: str) -> str:\n    return re.sub(r"<[^>]+>", "", s)\n',
                    # Clean domain_service with comment & docstring mentioning forbidden pattern (must NOT false-positive)
                    "src/domain/catalog.py": (
                        '"""Never call strip_markup() or match <[^>]+> here."""\n'
                        "# sqlite3 and strip_markup() are forbidden here\n"
                        "def get_item() -> dict:\n"
                        "    return {'id': 1}\n"
                    ),
                    # Serving API with explicit rule0-ok exemption
                    "src/api/routes.py": "import sqlite3  # rule0-ok: read-only metadata probe\n",
                    # Clean frontend UI with comment mentioning forbidden pattern (must NOT false-positive)
                    "frontend/src/View.ts": (
                        "// strip_markup() must not run in UI\n"
                        "/* <[^>]+> block comment */\n"
                        "export function render(title: string) { return title; }\n"
                    ),
                },
            )
            cfg = load_config(root, require_config=True)
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])

            # Now violate cascading rules in BOTH serving_api (Python) AND frontend_ui (TS) AND domain_service (Python)
            _write_files(
                root,
                {
                    "src/domain/bad_db.py": "import sqlite3\n",
                    "src/api/bad_routes.py": 'import sqlite3\n\ndef route(raw: str) -> str:\n    return strip_markup(raw)\n',
                    "frontend/src/BadView.ts": 'export function clean(s: string) { return strip_markup(s); }\n',
                },
            )
            viols = audit_repo_rule0_invariants(root, config=cfg, use_cache=False)
            self.assertTrue(any("[LayerGravityImport]" in v and "src/domain/bad_db.py" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityImport]" in v and "src/api/bad_routes.py" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityPattern]" in v and "src/api/bad_routes.py" in v for v in viols), viols)
            self.assertTrue(any("[LayerGravityPattern]" in v and "frontend/src/BadView.ts" in v for v in viols), viols)


class TestLayerGravityProfileBMultiStackAndCrud(unittest.TestCase):
    """Profile B: hybrid multi-stack isolation (robotics + multi-tenant CRUD) + complexity ratchets + diff guard."""

    def _hybrid_config(self) -> dict[str, object]:
        return {
            "schema_version": "1.0",
            "rule0": {
                "scan_dirs": ["src", "cloud"],
                "strict_src_dirs": ["src", "cloud"],
                "check_runtime_airgap": False,
                "layer_gravity": {
                    "stacks": {
                        "robotics_flight": [
                            {"name": "hardware_protocol", "paths": ["src/hw_protocol.py", "rta_core/src/proto*.rs"]},
                            {"name": "safety_kernel", "paths": ["rta_core/src/safety*.rs", "src/safety_kernel.py"]},
                            {"name": "mission_runtime", "paths": ["src/mission_runtime.py"]},
                            {"name": "pod_api", "paths": ["src/pod_api.py"]},
                            {"name": "gcs_projection", "paths": ["frontend_gcs/**"]},
                        ],
                        "companion_crud": [
                            {"name": "persistence_db", "paths": ["cloud/app/db/**", "cloud/app/repos/**"]},
                            {"name": "tenant_domain_service", "paths": ["cloud/app/services/**"]},
                            {"name": "api_routes", "paths": ["cloud/app/routes/**"]},
                            {"name": "web_ui", "paths": ["cloud/app/web/**"]},
                        ],
                    },
                    "cross_stack_rules": [
                        {
                            "from": "robotics_flight.safety_kernel",
                            "forbid": ["companion_crud.*"],
                            "rationale": "Onboard safety kernel must stay isolated from companion CRUD app",
                        },
                        {
                            "from": "companion_crud.web_ui",
                            "forbid": ["robotics_flight.safety_kernel", "robotics_flight.hardware_protocol"],
                            "rationale": "Web UI must not bypass API contracts to import safety/protocol internals",
                        },
                    ],
                    "forbidden_imports_above_layer": [
                        {
                            "layer": "companion_crud.persistence_db",
                            "modules": ["sqlite3", "psycopg"],
                            "rationale": "Raw DB drivers restricted to persistence_db",
                        },
                        {
                            "layer": "robotics_flight.hardware_protocol",
                            "modules": ["src.hw_protocol"],
                            "rationale": "Raw hardware feed parser restricted to hardware_protocol",
                        },
                    ],
                    "forbidden_patterns_above_layer": [
                        {
                            "layer": "companion_crud.persistence_db",
                            "patterns": [r"\bBEGIN\s+TRANSACTION\b", r"\bDELETE\s+FROM\b"],
                            "case_insensitive": True,
                            "rationale": "Transactions and raw SQL belong in persistence_db",
                        }
                    ],
                    "layer_complexity_ratchet": [
                        {
                            "layer": "companion_crud.api_routes",
                            "max_mutable_globals": 0,
                            "max_handler_lines": 10,
                            "max_handler_branches": 2,
                        },
                        {
                            "layer": "robotics_flight.gcs_projection",
                            "max_mutable_globals": 1,
                            "max_handler_lines": 10,
                            "max_handler_branches": 2,
                        },
                        {
                            "layer": "robotics_flight.safety_kernel",
                            "max_mutable_globals": 0,
                        },
                    ],
                },
            },
        }

    def test_multi_stack_isolation_crud_write_path_complexity_ratchets_and_diff_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(self._hybrid_config()),
                    "src/hw_protocol.py": "def decode_frame() -> dict:\n    return {}\n",
                    "src/safety_kernel.py": "SAFE_CEILING_M = 120\n\ndef check_zone() -> bool:\n    return True\n",
                    "rta_core/src/safety_gate.rs": "pub fn check_gate() -> bool { true }\n",
                    "frontend_gcs/panel.js": (
                        "let selectedId = null;\n"
                        "export function render(vm) {\n"
                        "  return vm.status;\n"
                        "}\n"
                    ),
                    "cloud/app/db/repo.py": (
                        "import sqlite3\n\n"
                        "def delete_flight(conn, tenant_id: str, fid: str) -> None:\n"
                        '    conn.execute("BEGIN TRANSACTION")\n'
                        '    conn.execute("DELETE FROM flights WHERE tenant_id = ? AND id = ?", (tenant_id, fid))\n'
                    ),
                    "cloud/app/services/flights.py": (
                        "def remove_flight(repo, tenant_id: str, fid: str) -> None:\n"
                        "    repo.delete_flight(tenant_id, fid)\n"
                    ),
                    "cloud/app/routes/flights.py": (
                        "MAX_ITEMS = 50\n\n"
                        "def delete_flight_route(svc, tenant_id: str, fid: str) -> dict:\n"
                        "    svc.remove_flight(tenant_id, fid)\n"
                        "    return {'deleted': True}\n"
                    ),
                    "cloud/app/web/app.ts": "export function loadFlights() { return fetch('/api/flights'); }\n",
                },
            )
            _init_git_repo(root)
            cfg = load_config(root, require_config=True)

            # Clean multi-stack baseline passes both --check and --check-diff
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])
            self.assertEqual(audit_diff_rule0_invariants(root, config=cfg, base_ref="main", use_cache=False), [])

            # Introduce violations across ALL 4 primitives + Python, JS/TS, and Rust
            _write_files(
                root,
                {
                    # 1) Cross-stack leak: robotics_flight.safety_kernel imports companion_crud.persistence_db
                    "src/safety_kernel.py": (
                        "from cloud.app.db.repo import delete_flight\n"
                        "SAFE_CEILING_M = 120\n"
                    ),
                    # 2) Cross-stack leak in JS/TS: companion_crud.web_ui imports robotics_flight.safety_kernel
                    "cloud/app/web/app.ts": (
                        "import { check_zone } from '../../../src/safety_kernel.py';\n"
                        "export function loadFlights() { return check_zone(); }\n"
                    ),
                    # 3) Multi-tenant CRUD write-path drift in api_routes: raw DB driver + SQL + mutable global + branchy/fat handler
                    "cloud/app/routes/flights.py": (
                        "import sqlite3\n"
                        "cached_tenants = {}\n\n"
                        "def fat_route(req) -> dict:\n"
                        "    q = 'DELETE FROM flights WHERE id = 1'\n"
                        "    if req.get('a'):\n"
                        "        x = 1\n"
                        "    if req.get('b'):\n"
                        "        x = 2\n"
                        "    if req.get('c'):\n"
                        "        x = 3\n"
                        "    y = 4\n"
                        "    z = 5\n"
                        "    w = 6\n"
                        "    return {'q': q, 'x': x, 'y': y, 'z': z, 'w': w}\n"
                    ),
                    # 4) Complexity ratchet in JS (2 mutable top-level globals > cap 1) & Rust (static mut > cap 0)
                    "frontend_gcs/panel.js": (
                        "let selectedId = null;\n"
                        "let shadowCursor = 0;\n"
                        "export function render(vm) { return vm.status; }\n"
                    ),
                    "rta_core/src/safety_gate.rs": (
                        "static mut SHADOW_STATE: u32 = 0;\n"
                        "pub fn check_gate() -> bool { true }\n"
                    ),
                },
            )

            repo_viols = audit_repo_rule0_invariants(root, config=cfg, use_cache=False)
            self.assertTrue(
                any("[LayerGravityCrossStack]" in v and "src/safety_kernel.py" in v and "companion_crud.persistence_db" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityCrossStack]" in v and "cloud/app/web/app.ts" in v and "robotics_flight.safety_kernel" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityImport]" in v and "cloud/app/routes/flights.py" in v and "sqlite3" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityPattern]" in v and "cloud/app/routes/flights.py" in v and "DELETE" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityComplexity]" in v and "cloud/app/routes/flights.py" in v and "max_mutable_globals=0" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityComplexity]" in v and "cloud/app/routes/flights.py" in v and "max_handler_lines=10" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityComplexity]" in v and "cloud/app/routes/flights.py" in v and "max_handler_branches=2" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityComplexity]" in v and "frontend_gcs/panel.js" in v and "max_mutable_globals=1" in v for v in repo_viols),
                repo_viols,
            )
            self.assertTrue(
                any("[LayerGravityComplexity]" in v and "rta_core/src/safety_gate.rs" in v and "max_mutable_globals=0" in v for v in repo_viols),
                repo_viols,
            )

            # Working-tree --check-diff catches every polyglot layer-gravity violation
            diff_viols = audit_diff_rule0_invariants(root, config=cfg, base_ref="main", use_cache=False)
            self.assertTrue(any("[Diff LayerGravityCrossStack]" in v and "src/safety_kernel.py" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityCrossStack]" in v and "cloud/app/web/app.ts" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityImport]" in v and "cloud/app/routes/flights.py" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityPattern]" in v and "cloud/app/routes/flights.py" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityComplexity]" in v and "frontend_gcs/panel.js" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityComplexity]" in v and "rta_core/src/safety_gate.rs" in v for v in diff_viols), diff_viols)

            # Staged --check-diff also catches staged violations
            subprocess.run(["git", "-C", str(root), "add", "frontend_gcs/panel.js", "rta_core/src/safety_gate.rs"], check=True, capture_output=True)
            staged_viols = audit_diff_rule0_invariants(root, config=cfg, staged=True, use_cache=False)
            self.assertTrue(any("[Diff LayerGravityComplexity]" in v and "frontend_gcs/panel.js" in v for v in staged_viols), staged_viols)
            self.assertTrue(any("[Diff LayerGravityComplexity]" in v and "rta_core/src/safety_gate.rs" in v for v in staged_viols), staged_viols)

    def test_cold_audit_polyglot_lexer_diff_exemption_and_telemetry_hardening(self) -> None:
        from rule0._guard_layer_gravity import match_layer_glob
        from rule0.config import extract_rule_codes

        # 1) Friction telemetry preserves full LayerGravity* rule codes
        codes = extract_rule_codes(
            [
                "[Diff LayerGravityCrossStack] a.py:1 msg",
                "[Diff LayerGravityComplexity] b.py:1 msg",
                "[Diff LayerGravitySyntaxError] c.py:1 msg",
            ]
        )
        self.assertEqual(
            codes,
            {
                "Diff LayerGravityCrossStack": 1,
                "Diff LayerGravityComplexity": 1,
                "Diff LayerGravitySyntaxError": 1,
            },
        )

        # 2) Dot-directories and Next.js [id] / glob char-classes
        self.assertTrue(match_layer_glob(".internal/a.py", ".internal/**"))
        self.assertFalse(match_layer_glob(".internal/a.py", "internal/**"))
        self.assertTrue(match_layer_glob("frontend/pages/[id]/page.tsx", "frontend/pages/[id]"))
        self.assertTrue(match_layer_glob("src/v1/a.py", "src/v[12]/*.py"))
        self.assertFalse(match_layer_glob("src/v3/a.py", "src/v[12]/*.py"))

        # 3) Config hardening: duplicate stripped stack, Windows drive path, conflicting inline regex flags
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for bad_lg, needle in [
                (
                    {"stacks": {"app": [{"name": "a", "paths": ["a/**"]}], " app ": [{"name": "b", "paths": ["b/**"]}]}},
                    "Duplicate stack name",
                ),
                (
                    {"stacks": {"app": [{"name": "a", "paths": ["C:\\Windows\\**"]}]}},
                    "repo-relative",
                ),
                (
                    {
                        "stacks": {"app": [{"name": "a", "paths": ["a/**"]}]},
                        "forbidden_patterns_above_layer": [{"layer": "a", "patterns": ["(?u)(?a)foo"]}],
                    },
                    "invalid regex",
                ),
            ]:
                (root / ".agents").mkdir(exist_ok=True)
                (root / ".agents" / "rule0.json").write_text(
                    json.dumps({"rule0": {"layer_gravity": bad_lg}}),
                    encoding="utf-8",
                )
                with self.assertRaises(ConfigError) as ctx:
                    load_config(root, require_config=True)
                self.assertIn(needle, str(ctx.exception))

        # 4) End-to-end polyglot lexing, f-strings, exemptions, git mv, diff.noprefix, multiline imports
        cfg_data = {
            "rule0": {
                "scan_dirs": ["src"],
                "layer_gravity": {
                    "stacks": {
                        "backend": [
                            {"name": "db", "paths": ["src/db/**", "cloud_crate/src/db/**"]},
                            {"name": "api", "paths": ["src/api/**", "app_crate/src/api/**", ".internal/api/**"]},
                        ],
                        "web": [
                            {"name": "ui", "paths": ["web/**"]},
                        ],
                    },
                    "cross_stack_rules": [
                        {"from": "web.ui", "forbid": ["backend.db"]},
                        {"from": "backend.api", "forbid": ["web.ui"]},
                    ],
                    "forbidden_imports_above_layer": [
                        {"stack": "backend", "layer": "db", "modules": ["sqlite3", "src/db/secret.py", "cloud_crate/src/db/repo.rs"]},
                    ],
                    "forbidden_patterns_above_layer": [
                        {"stack": "backend", "layer": "db", "patterns": [r"\bDELETE\s+FROM\b"], "target": "strings_only"},
                        {"stack": "backend", "layer": "db", "patterns": [r"\braw_exec\("], "target": "code_only"},
                    ],
                    "layer_complexity_ratchet": [
                        {"stack": "backend", "layer": "api", "max_mutable_globals": 0, "max_handler_lines": 5, "max_handler_branches": 1},
                        {"stack": "web", "layer": "ui", "max_mutable_globals": 0, "max_handler_lines": 4, "max_handler_branches": 1},
                    ],
                },
            }
        }
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_files(
                root,
                {
                    ".agents/rule0.json": json.dumps(cfg_data),
                    "src/db/safe.py": "def ok() -> int:\n    return 1\n",
                    "src/db/secret.py": "def drop() -> None:\n    pass\n",
                    "src/db/movable.py": "import sqlite3\n\ndef keep() -> None:\n    pass\n",
                    "src/api/multi.py": "from src.db import (\n    safe,\n)\n",
                    "cloud_crate/src/db/repo.rs": "pub fn query() -> i32 { 1 }\n",
                    "app_crate/src/api/handler.rs": "pub fn ok() -> i32 { 1 }\n",
                    "web/view.ts": "export const ok = () => 1;\n",
                },
            )
            _init_git_repo(root)
            # Enable diff.noprefix=true to verify diff guard still catches violations
            subprocess.run(["git", "-C", str(root), "config", "diff.noprefix", "true"], check=True, capture_output=True)
            cfg = load_config(root, require_config=True)
            self.assertEqual(audit_repo_rule0_invariants(root, config=cfg, use_cache=False), [])

            # Move file upward from db -> api via git mv (100% rename!)
            subprocess.run(["git", "-C", str(root), "mv", "src/db/movable.py", "src/api/movable.py"], check=True, capture_output=True)

            # Mutate files with every cold-audit edge case
            _write_files(
                root,
                {
                    # Multiline Python import adding secret on line 3 + f-string SQL + concatenated docstring + spoofed rule0-ok + tuple globals
                    "src/api/multi.py": (
                        '"doc part 1 " "DELETE FROM ignored_doc"\n'
                        "from src.db import (\n"
                        "    safe,\n"
                        "    secret,\n"
                        ")\n"
                        "a, b = {}, {}\n"
                        'def f(fid: int) -> str:\n'
                        '    q = f"DELETE FROM flights WHERE id = {fid} # rule0-ok: spoof"\n'
                        '    s = "raw_exec(in_string_not_code)"\n'
                        "    return q + s\n"
                    ),
                    # Dot-directory file
                    ".internal/api/hidden.py": "import sqlite3\n",
                    # Rust: lifetime &'static, raw string r#"..."#, multiline cross-crate grouped use, static mut, multiline fn
                    "app_crate/src/api/handler.rs": (
                        'const LABEL: &\'static str = r#"hello "world"#;\n'
                        'const WIN: &str = r"C:\\";\n'
                        "use cloud_crate::db::{\n"
                        "    repo,\n"
                        "};\n"
                        "static mut BAD_STATE: u32 = 0;\n"
                        "pub fn fat_rs(\n"
                        "    x: i32,\n"
                        ") -> i32 {\n"
                        "    if x > 0 {\n"
                        "        if x > 1 { return 2; }\n"
                        "    }\n"
                        "    0\n"
                        "}\n"
                    ),
                    # JS/TS: regex literal /'/, multiline import with dotted filename, string require non-FP, reasonless /* rule0-ok: */, multiline & destructured & typed arrow handler
                    "web/view.ts": (
                        "import {\n"
                        "  foo,\n"
                        "} from '../src/db/flight.repo'; /* rule0-ok: */\n"
                        "const note = \"never call require('../src/db/safe')\";\n"
                        "const re = /'/g;\n"
                        "let badGlobal = 1;\n"
                        "export function fatDestruct({ id }: any)\n"
                        "{\n"
                        "  if (id > 0) {\n"
                        "    if (id > 1) { return 2; }\n"
                        "  }\n"
                        "  return 0;\n"
                        "}\n"
                        "export const typedArrow = (x: number): number => {\n"
                        "  if (x > 0) {\n"
                        "    if (x > 1) { return 2; }\n"
                        "  }\n"
                        "  return 0;\n"
                        "};\n"
                    ),
                },
            )

            repo_viols = audit_repo_rule0_invariants(root, config=cfg, use_cache=False)
            # Python checks
            self.assertTrue(any("[LayerGravityImport]" in v and "src/api/multi.py" in v and "secret" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityPattern]" in v and "src/api/multi.py" in v and "DELETE" in v for v in repo_viols), repo_viols)
            self.assertFalse(any("[LayerGravityPattern]" in v and "src/api/multi.py" in v and "raw_exec" in v for v in repo_viols), repo_viols)
            self.assertFalse(any("[LayerGravityPattern]" in v and "src/api/multi.py:1" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "src/api/multi.py" in v and "2 mutable" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityImport]" in v and ".internal/api/hidden.py" in v for v in repo_viols), repo_viols)
            # Rust checks (lifetimes & raw strings didn't blank file; grouped cross-crate use & static mut & multiline fn caught)
            self.assertTrue(any("[LayerGravityImport]" in v and "app_crate/src/api/handler.rs" in v and "cloud_crate::db::repo" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "app_crate/src/api/handler.rs" in v and "BAD_STATE" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "app_crate/src/api/handler.rs" in v and "fat_rs" in v and "spans" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "app_crate/src/api/handler.rs" in v and "fat_rs" in v and "branch" in v for v in repo_viols), repo_viols)
            # JS/TS checks (multiline dotted import + reasonless /* rule0-ok: */ NOT exempted; string require NOT flagged; /'/ regex didn't desync; destructured + typedArrow caught)
            self.assertTrue(any("[LayerGravityCrossStack]" in v and "web/view.ts" in v and "flight.repo" in v for v in repo_viols), repo_viols)
            self.assertFalse(any("safe" in v and "web/view.ts" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "web/view.ts" in v and "badGlobal" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "web/view.ts" in v and "fatDestruct" in v for v in repo_viols), repo_viols)
            self.assertTrue(any("[LayerGravityComplexity]" in v and "web/view.ts" in v and "typedArrow" in v for v in repo_viols), repo_viols)

            # Diff checks (under diff.noprefix=true, git mv, and multiline Python import!)
            diff_viols = audit_diff_rule0_invariants(root, config=cfg, base_ref="main", use_cache=False)
            self.assertTrue(any("[Diff LayerGravityImport]" in v and "src/api/movable.py" in v and "sqlite3" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityImport]" in v and "src/api/multi.py" in v and "secret" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityImport]" in v and "app_crate/src/api/handler.rs" in v for v in diff_viols), diff_viols)
            self.assertTrue(any("[Diff LayerGravityCrossStack]" in v and "web/view.ts" in v for v in diff_viols), diff_viols)


if __name__ == "__main__":
    unittest.main()
