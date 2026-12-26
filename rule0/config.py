"""Fail-closed per-repository configuration loader for `.agents/rule0.json` / `.rule0.json`.

Pure Python standard library (`0s` startup in hooks, Git hooks, CI, and remote sandboxes).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shlex
import string
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

CONFIG_CANDIDATE_RELPATHS: Tuple[str, ...] = (
    ".agents/rule0.json",
    ".rule0.json",
)

DEFAULT_SKIP_DIRS: Tuple[str, ...] = (
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    ".local_env",
    ".pytest_cache",
    ".mypy_cache",
    ".next",
    "dist",
    "build",
    "data",
    "experiments",
    "models",
)

DEFAULT_AUTO_PARAM_NAMES: Tuple[str, ...] = (
    "mode",
    "device",
    "backend",
    "provider",
    "source",
    "engine",
    "platform",
    "profile",
    "arch",
)

DEFAULT_DATA_CORRUPTION_EXCEPTIONS: Tuple[str, ...] = (
    "JSONDecodeError",
    "json.JSONDecodeError",
    "sqlite3.Error",
    "struct.error",
    "zlib.error",
)

DEFAULT_WATCH_PATHS: Tuple[str, ...] = (
    "src",
    "scripts",
    "backend",
    "frontend/src",
    "rule0",
    "AGENTS.md",
    ".agents",
    "docs/agents",
)

DEFAULT_VENV_CANDIDATES: Tuple[str, ...] = (
    ".venv",
    ".local_env/venv",
    "backend/.venv",
)

DEFAULT_FORBIDDEN_RUNTIME_PREFIXES: Tuple[str, ...] = (
    ".rule0/",
    ".agents/",
    "docs/agents/",
)

DEFAULT_MAGIC_NUMBER_EXEMPT_LITERALS: Tuple[int | float, ...] = (-1, 0, 1, 2, 100)

VALID_RATCHET_CATEGORIES: Tuple[str, ...] = (
    "broad_except",
    "silent_swallower",
    "auto_default",
    "private_import",
    "hardcoded_path",
    "runtime_airgap",
    "subprocess_timeout",
)

DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS: Tuple[str, ...] = ("**/__init__.py",)
DEFAULT_SPEC_SOURCE_EXTENSIONS: Tuple[str, ...] = (".py",)
VALID_TRACKER_BACKENDS: Tuple[str, ...] = ("github", "local", "custom")
VALID_SPEC_WORKFLOW_MODES: Tuple[str, ...] = ("iterative", "spec_first")
VALID_COLD_AUDIT_SCOPES: Tuple[str, ...] = ("every_diff", "default_branch_and_train")
VALID_WORKER_VERIFY_MODES: Tuple[str, ...] = ("full", "targeted")

FRICTION_LOG_FILENAME = "rule0_friction.jsonl"
VALID_FRICTION_SOURCES: Tuple[str, ...] = ("pre_tool_use", "stop", "pre_commit", "ci", "manual")
VALID_FRICTION_TOOLS: Tuple[str, ...] = ("guard", "spec", "test_audit", "review_pack")
VALID_FRICTION_OUTCOMES: Tuple[str, ...] = ("pass", "block", "fail")
_SAFE_RULE_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,30}(?: [A-Za-z][A-Za-z0-9_-]{0,32}){0,3}$")
PLUGIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,48}$")
_LEADING_CODE_TAG_RE = re.compile(r"^\[([A-Za-z][A-Za-z0-9_ -]{1,40})\]")
_FIXED_VIOLATION_PREFIXES: Tuple[str, ...] = (
    "DIFF VIOLATION: ",
    "SPEC VIOLATION: ",
    "STATIC VIOLATION: ",
    "BUDGET VIOLATION: ",
    "VIOLATION: ",
    "- ",
)


class ConfigError(ValueError):
    """Raised fail-closed when a repository's Rule 0 configuration is invalid or unreadable."""


def safe_finite_float(val: Any) -> Optional[float]:
    """Convert non-bool int/float to finite float, returning None on non-finite or OverflowError."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    return num if math.isfinite(num) else None


def _require_str(raw: Any, field_name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(raw, str):
        raise ConfigError(f"Config field {field_name!r} must be a string, got {type(raw).__name__}")
    val = raw.strip()
    if not allow_empty and not val:
        raise ConfigError(f"Config field {field_name!r} must be a non-empty string")
    return val


def _require_bool(raw: Any, field_name: str) -> bool:
    if not isinstance(raw, bool):
        raise ConfigError(f"Config field {field_name!r} must be a boolean, got {type(raw).__name__}")
    return raw


def _require_int(raw: Any, field_name: str, *, minimum: int = 1) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ConfigError(f"Config field {field_name!r} must be an integer, got {type(raw).__name__}")
    if raw < minimum:
        raise ConfigError(f"Config field {field_name!r} must be >= {minimum}, got {raw}")
    return raw


def _require_str_tuple(raw: Any, field_name: str) -> Tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) and item.strip() for item in raw):
        raise ConfigError(f"Config field {field_name!r} must be a list of non-empty strings")
    return tuple(item.strip() for item in raw)


def _require_mapping(raw: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError(f"Config field {field_name!r} must be a JSON object, got {type(raw).__name__}")
    return raw


_LAYER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
VALID_LAYER_PATTERN_TARGETS: Tuple[str, ...] = ("code_and_strings", "code_only", "strings_only")


@dataclass(frozen=True)
class LayerDef:
    """Single named layer inside a `rule0.layer_gravity` stack (ordered lowest -> highest)."""

    name: str
    paths: Tuple[str, ...]


@dataclass(frozen=True)
class CrossStackRule:
    """Explicit forbidden import boundary between distinct stacks (`from` -> `forbid`)."""

    source: str
    forbid: Tuple[str, ...]
    rationale: str = ""


@dataclass(frozen=True)
class ForbiddenImportsAboveLayerRule:
    """Per-stack cascading import rule restricting `modules` to `stack.layer` or lower."""

    stack: str
    layer: str
    modules: Tuple[str, ...]
    rationale: str = ""


@dataclass(frozen=True)
class ForbiddenPatternsAboveLayerRule:
    """Per-stack cascading comment/docstring-aware pattern rule restricted to `stack.layer` or lower."""

    stack: str
    layer: str
    patterns: Tuple[str, ...]
    rationale: str = ""
    case_insensitive: bool = False
    target: str = "code_and_strings"


@dataclass(frozen=True)
class LayerComplexityRatchetRule:
    """One-way brownfield complexity cap targeting a single `stack.layer`."""

    stack: str
    layer: str
    max_mutable_globals: Optional[int] = None
    max_handler_lines: Optional[int] = None
    max_handler_branches: Optional[int] = None
    max_file_lines: Optional[int] = None


@dataclass(frozen=True)
class LayerGravityConfig:
    """Declarative multi-stack Cascading Layer Gravity configuration (`rule0.layer_gravity`, `#260`)."""

    stacks: Dict[str, Tuple[LayerDef, ...]] = field(default_factory=dict)
    cross_stack_rules: Tuple[CrossStackRule, ...] = ()
    forbidden_imports_above_layer: Tuple[ForbiddenImportsAboveLayerRule, ...] = ()
    forbidden_patterns_above_layer: Tuple[ForbiddenPatternsAboveLayerRule, ...] = ()
    layer_complexity_ratchet: Tuple[LayerComplexityRatchetRule, ...] = ()


@dataclass(frozen=True)
class Rule0Config:
    """Declarative Rule 0 AST/diff/hook policy for a single repository."""

    scan_dirs: Tuple[str, ...] = ("src", "scripts")
    strict_src_dirs: Tuple[str, ...] = ("src",)
    watch_paths: Tuple[str, ...] = DEFAULT_WATCH_PATHS
    skip_dirs: Tuple[str, ...] = DEFAULT_SKIP_DIRS
    agents_md_max_bytes: int = 24000
    auto_param_names: Tuple[str, ...] = DEFAULT_AUTO_PARAM_NAMES
    data_corruption_exceptions: Tuple[str, ...] = DEFAULT_DATA_CORRUPTION_EXCEPTIONS
    check_broad_except: bool = True
    check_data_swallowers: bool = True
    check_auto_defaults: bool = True
    check_private_imports: bool = True
    allow_intra_package_private_imports: bool = False
    check_hardcoded_paths_in_src: bool = True
    check_runtime_airgap: bool = True
    check_dockerignore_airgap: bool = False
    forbidden_runtime_prefixes: Tuple[str, ...] = DEFAULT_FORBIDDEN_RUNTIME_PREFIXES
    min_python_version: Tuple[int, int] = (3, 12)
    check_inline_vocab_in_diff: bool = False
    inline_vocab_min_items: int = 12
    check_magic_numbers_in_diff: bool = False
    magic_number_exempt_literals: Tuple[int | float, ...] = DEFAULT_MAGIC_NUMBER_EXEMPT_LITERALS
    enforce_pr_integration_guard: bool = True
    enforce_dependabot_gate: bool = True
    enforce_cross_repo_leak_guard: bool = True
    private_repo_tokens: Tuple[str, ...] = ()
    use_ast_cache: bool = True
    extra_checks_module: Optional[str] = None
    plugin_modules: Tuple[str, ...] = ()
    extra_check_commands: Tuple[Tuple[str, ...], ...] = ()
    extra_check_command_timeout_seconds: int = 60
    required_governance_files: Tuple[str, ...] = ()
    domain_probes_doc: str = "docs/agents/DOMAIN_PROBES.md"
    locked_clean_paths: Tuple[str, ...] = ()
    ratchet_caps: Dict[str, int] = field(default_factory=dict)
    mutating_release_patterns: Tuple[str, ...] = ()
    full_sweep_patterns: Tuple[str, ...] = ()
    check_subprocess_timeout: bool = False
    max_module_lines: Optional[int] = None
    friction_telemetry: bool = False
    friction_thrash_threshold: int = 5
    friction_thrash_window_minutes: int = 15
    context_compact_hint_tokens: int = 200000
    context_cold_reload_hint_min_count: int = 3
    cold_audit_scope: str = "every_diff"
    cold_audit_min_changed_lines: int = 0
    layer_gravity: Optional[LayerGravityConfig] = None


@dataclass(frozen=True)
class QueueConfig:
    """Declarative GitHub Issues queue / subsystem isolation metadata."""

    area_labels: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    seam_files: Tuple[str, ...] = ()
    needed_context_choices: Tuple[str, ...] = ("local_data", "gpu", "cloud_infra", "decision")
    bootstrap_commands: Dict[str, str] = field(default_factory=dict)
    integration_branch: str = "integrate/train"
    drift_cap_prs: int = 15
    tracker_backend: str = "github"
    local_queue_relpath: str = ".agents/local_queue.jsonl"
    tracker_module: Optional[str] = None
    enforce_issue_claim_on_push: bool = False


@dataclass(frozen=True)
class TrainConfig:
    """Declarative rolling integration train (`poweruser train`, companion `rwalsh849/rule0-poweruser`) settings."""

    base_branch: str = "integrate/train"
    drift_cap_prs: int = 15
    compileall_targets: Tuple[str, ...] = ("src", "scripts")
    pytest_extra_args: Tuple[str, ...] = ()
    pytest_env: Dict[str, str] = field(default_factory=dict)
    xdist_workers: int = 0
    guard_script: Optional[str] = None
    queue_script: Optional[str] = None
    test_command: Optional[Tuple[str, ...]] = None
    extra_validation_commands: Tuple[Tuple[str, ...], ...] = ()
    pr_refspec_template: str = "pull/{pr}/head"
    worker_verify_mode: str = "full"


@dataclass(frozen=True)
class WorktreeConfig:
    """Declarative worktree teardown & session bootstrap settings."""

    protected_branches: Tuple[str, ...] = ("main",)
    safe_sandbox_entries: Tuple[str, ...] = ("data", ".pytest_cache", ".env.local", "__pycache__")
    sandbox_marker_paths: Tuple[str, ...] = (".env.local", "data/dev")
    reparse_unlink_relpaths: Tuple[str, ...] = ()
    build_purge_relpaths: Tuple[str, ...] = ()
    pre_clean_command: Optional[Tuple[str, ...]] = None
    extra_orphan_roots: Tuple[str, ...] = ()
    harness_state_dir: Optional[str] = None
    env_summary_keys: Tuple[str, ...] = ()
    bootstrap_hint_posix: str = ""
    bootstrap_hint_windows: str = ""
    remote_sandbox_env_marker: Optional[str] = None
    remote_sandbox_escalation_note: str = ""
    auto_sync_fresh_worktree: bool = False
    default_branch: Optional[str] = None


@dataclass(frozen=True)
class LedgerConfig:
    """Declarative experiment ledger defaults."""

    default_ledger_relpath: str = "experiments/ledger.jsonl"
    default_markdown_relpath: str = "experiments/LEDGER.md"
    vault_root_env_var: str = "RULE0_CHECKPOINT_VAULT_ROOT"
    mlflow_uri_env_var: str = "RULE0_MLFLOW_TRACKING_URI"
    provenance_watch_paths: Tuple[str, ...] = ("src", "scripts", "backend")
    require_split_audit_for_promoted: bool = False
    check_prf1_consistency: bool = True
    split_audit_legacy_run_ids: Tuple[str, ...] = ()
    split_audit_required_phases: Tuple[str, ...] = ()
    split_audit_exempt_phases: Tuple[str, ...] = ()
    split_audit_required_run_kinds: Tuple[str, ...] = ()
    split_audit_exempt_run_kinds: Tuple[str, ...] = ()
    jump_warning_pp: float = 20.0
    require_env_provenance_for_promoted: bool = False
    forbid_dirty_tree_for_promoted: bool = False
    env_world_watch_paths: Tuple[str, ...] = ()


@dataclass(frozen=True)
class SpecConfig:
    """Declarative Spec-Driven Iterative Development (SDID) settings."""

    spec_dir: str = "spec"
    pending_dir: str = "spec/pending"
    ledger_paths: Tuple[str, ...] = ()
    enforce_graph_imports: bool = False
    enforce_declared_depends_on: bool = False
    enforce_module_coverage: bool = False
    enforce_unique_module_ownership: bool = False
    enforce_polyglot_roots: bool = False
    enforce_promotion_sdid_gate: bool = False
    module_coverage_ignore_globs: Tuple[str, ...] = DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS
    require_spec_touch_on_new_module: bool = False
    source_extensions: Tuple[str, ...] = DEFAULT_SPEC_SOURCE_EXTENSIONS
    hazards_dir: Optional[str] = None
    workflow_mode: str = "iterative"
    spec_first_tiers: Tuple[str, ...] = ()
    unspecd_node_cap: Optional[int] = None
    spec_first_legacy_nodes: Tuple[str, ...] = ()
    enforce_pre_edit_context: Optional[bool] = None


VALID_TEST_RUNNERS: Tuple[str, ...] = ("auto", "unittest", "pytest")
VALID_CODE_DIFF_TEST_POLICIES: Tuple[str, ...] = ("off", "advise", "enforce")


@dataclass(frozen=True)
class TestAuditConfig:
    """Declarative unit-test timing budget, regression ratchet, and static inefficiency settings."""

    test_dirs: Tuple[str, ...] = ("tests",)
    unittest_pattern: str = "test_*.py"
    runner: str = "auto"
    code_diff_test_policy: str = "off"
    code_diff_test_exempt_globs: Tuple[str, ...] = ()
    mutation_workers: int = 1
    max_total_seconds: Optional[float] = None
    max_test_seconds: Optional[float] = None
    top_n: int = 10
    check_sleep_calls: bool = True
    max_sleep_seconds: float = 0.2
    max_subprocesses_per_test: int = 12
    junit_xml_paths: Tuple[str, ...] = ()
    baseline_path: Optional[str] = None
    max_regression_pct: float = 25.0
    min_regression_delta_seconds: float = 0.25
    exempt_tests: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ProjectConfig:
    """Top-level parsed repository configuration."""

    schema_version: str = "1.0"
    repo_name: str = ""
    github_repo: str = ""
    venv_candidates: Tuple[str, ...] = DEFAULT_VENV_CANDIDATES
    rule0: Rule0Config = field(default_factory=Rule0Config)
    queue: QueueConfig = field(default_factory=QueueConfig)
    train: TrainConfig = field(default_factory=TrainConfig)
    worktree: WorktreeConfig = field(default_factory=WorktreeConfig)
    ledger: LedgerConfig = field(default_factory=LedgerConfig)
    spec: SpecConfig = field(default_factory=SpecConfig)
    test_audit: TestAuditConfig = field(default_factory=TestAuditConfig)
    plugins: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    config_path: Optional[Path] = None


_KNOWN_TOP_KEYS = frozenset(
    {
        "schema_version",
        "repo_name",
        "github_repo",
        "venv_candidates",
        "rule0",
        "queue",
        "train",
        "worktree",
        "ledger",
        "spec",
        "test_audit",
        "plugins",
    }
)
_KNOWN_RULE0_KEYS = frozenset(
    {
        "scan_dirs",
        "strict_src_dirs",
        "watch_paths",
        "skip_dirs",
        "agents_md_max_bytes",
        "auto_param_names",
        "data_corruption_exceptions",
        "check_broad_except",
        "check_data_swallowers",
        "check_auto_defaults",
        "check_private_imports",
        "allow_intra_package_private_imports",
        "check_hardcoded_paths_in_src",
        "check_runtime_airgap",
        "check_dockerignore_airgap",
        "forbidden_runtime_prefixes",
        "min_python_version",
        "check_inline_vocab_in_diff",
        "inline_vocab_min_items",
        "check_magic_numbers_in_diff",
        "magic_number_exempt_literals",
        "enforce_pr_integration_guard",
        "enforce_dependabot_gate",
        "enforce_cross_repo_leak_guard",
        "private_repo_tokens",
        "use_ast_cache",
        "extra_checks_module",
        "plugin_modules",
        "extra_check_commands",
        "extra_check_command_timeout_seconds",
        "required_governance_files",
        "domain_probes_doc",
        "locked_clean_paths",
        "ratchet_caps",
        "mutating_release_patterns",
        "full_sweep_patterns",
        "check_subprocess_timeout",
        "max_module_lines",
        "friction_telemetry",
        "friction_thrash_threshold",
        "friction_thrash_window_minutes",
        "context_compact_hint_tokens",
        "context_cold_reload_hint_min_count",
        "cold_audit_scope",
        "cold_audit_min_changed_lines",
        "layer_gravity",
    }
)
_KNOWN_QUEUE_KEYS = frozenset(
    {
        "area_labels",
        "seam_files",
        "needed_context_choices",
        "bootstrap_commands",
        "integration_branch",
        "drift_cap_prs",
        "tracker_backend",
        "local_queue_relpath",
        "tracker_module",
        "enforce_issue_claim_on_push",
    }
)
_KNOWN_TRAIN_KEYS = frozenset(
    {
        "base_branch",
        "drift_cap_prs",
        "compileall_targets",
        "pytest_extra_args",
        "pytest_env",
        "xdist_workers",
        "guard_script",
        "queue_script",
        "test_command",
        "extra_validation_commands",
        "pr_refspec_template",
        "worker_verify_mode",
    }
)
_KNOWN_WORKTREE_KEYS = frozenset(
    {
        "protected_branches",
        "safe_sandbox_entries",
        "sandbox_marker_paths",
        "reparse_unlink_relpaths",
        "build_purge_relpaths",
        "pre_clean_command",
        "extra_orphan_roots",
        "harness_state_dir",
        "env_summary_keys",
        "bootstrap_hint_posix",
        "bootstrap_hint_windows",
        "remote_sandbox_env_marker",
        "remote_sandbox_escalation_note",
        "auto_sync_fresh_worktree",
        "default_branch",
    }
)
_KNOWN_LEDGER_KEYS = frozenset(
    {
        "default_ledger_relpath",
        "default_markdown_relpath",
        "vault_root_env_var",
        "mlflow_uri_env_var",
        "provenance_watch_paths",
        "require_split_audit_for_promoted",
        "check_prf1_consistency",
        "split_audit_legacy_run_ids",
        "split_audit_required_phases",
        "split_audit_exempt_phases",
        "split_audit_required_run_kinds",
        "split_audit_exempt_run_kinds",
        "jump_warning_pp",
        "require_env_provenance_for_promoted",
        "forbid_dirty_tree_for_promoted",
        "env_world_watch_paths",
    }
)
_KNOWN_SPEC_KEYS = frozenset(
    {
        "spec_dir",
        "pending_dir",
        "ledger_paths",
        "enforce_graph_imports",
        "enforce_declared_depends_on",
        "enforce_module_coverage",
        "enforce_unique_module_ownership",
        "enforce_polyglot_roots",
        "enforce_promotion_sdid_gate",
        "module_coverage_ignore_globs",
        "require_spec_touch_on_new_module",
        "source_extensions",
        "hazards_dir",
        "workflow_mode",
        "spec_first_tiers",
        "unspecd_node_cap",
        "spec_first_legacy_nodes",
        "enforce_pre_edit_context",
    }
)
_KNOWN_TEST_AUDIT_KEYS = frozenset(
    {
        "test_dirs",
        "unittest_pattern",
        "runner",
        "code_diff_test_policy",
        "code_diff_test_exempt_globs",
        "mutation_workers",
        "max_total_seconds",
        "max_test_seconds",
        "top_n",
        "check_sleep_calls",
        "max_sleep_seconds",
        "max_subprocesses_per_test",
        "junit_xml_paths",
        "baseline_path",
        "max_regression_pct",
        "min_regression_delta_seconds",
        "exempt_tests",
    }
)


def _reject_unknown_keys(
    raw: Mapping[str, Any],
    allowed: frozenset[str],
    section: str,
    *,
    hint: str = "",
) -> None:
    unknown = sorted(set(raw.keys()) - allowed)
    if unknown:
        suffix = f" {hint}" if hint else ""
        raise ConfigError(f"Unknown key(s) in {section}: {unknown}{suffix}")


def find_config_path(repo_root: Path) -> Optional[Path]:
    """Return the first existing config manifest under ``repo_root``, or None."""
    root = Path(repo_root).resolve()
    for rel in CONFIG_CANDIDATE_RELPATHS:
        cand = root / rel
        if cand.is_file():
            return cand
    return None


def _parse_min_python_version(raw: Any) -> Tuple[int, int]:
    if (
        not isinstance(raw, list)
        or len(raw) != 2
        or any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in raw)
        or int(raw[0]) < 3
    ):
        raise ConfigError(
            "Config field 'rule0.min_python_version' must be a 2-element integer list [major, minor] with major >= 3"
        )
    return (int(raw[0]), int(raw[1]))


def _parse_extra_check_commands(raw: Any) -> Tuple[Tuple[str, ...], ...]:
    if not isinstance(raw, list):
        raise ConfigError(
            f"Config field 'rule0.extra_check_commands' must be a list of argv string lists, got {type(raw).__name__}"
        )
    commands: List[Tuple[str, ...]] = []
    for idx, entry in enumerate(raw):
        if not isinstance(entry, list) or not entry:
            raise ConfigError(
                f"Config field 'rule0.extra_check_commands[{idx}]' must be a non-empty list of non-empty strings"
            )
        argv: List[str] = []
        for tok_idx, tok in enumerate(entry):
            if not isinstance(tok, str) or not tok.strip():
                raise ConfigError(
                    f"Config field 'rule0.extra_check_commands[{idx}][{tok_idx}]' must be a non-empty string"
                )
            argv.append(tok.strip())
        commands.append(tuple(argv))
    return tuple(commands)


def _parse_source_extensions(raw: Any) -> Tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise ConfigError(
            "Config field 'spec.source_extensions' must be a non-empty list of file extensions starting with '.'"
        )
    out: List[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, str):
            raise ConfigError(
                f"Config field 'spec.source_extensions[{idx}]' must be a string, got {type(item).__name__}"
            )
        ext = item.strip().lower()
        if (
            len(ext) < 2
            or not ext.startswith(".")
            or any(ch.isspace() for ch in ext)
            or "/" in ext
            or "\\" in ext
        ):
            raise ConfigError(
                f"Config field 'spec.source_extensions[{idx}]' must be a valid extension like '.py' or '.ts', got {item!r}"
            )
        if ext not in seen:
            seen.add(ext)
            out.append(ext)
    return tuple(out)


def _parse_ratchet_caps(raw: Any) -> Dict[str, int]:
    mapping = _require_mapping(raw, "rule0.ratchet_caps")
    allowed = frozenset(VALID_RATCHET_CATEGORIES)
    out: Dict[str, int] = {}
    for k, v in mapping.items():
        if not isinstance(k, str) or k not in allowed:
            raise ConfigError(
                f"Unknown ratchet category {k!r} in 'rule0.ratchet_caps' (allowed: {sorted(allowed)})"
            )
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ConfigError(
                f"Config field 'rule0.ratchet_caps.{k}' must be a non-negative integer, got {v!r}"
            )
        out[k] = int(v)
    return out


def _parse_plugin_modules(raw: Any) -> Tuple[str, ...]:
    items = _require_str_tuple(raw, "rule0.plugin_modules")
    out: List[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(items):
        if "\x00" in item:
            raise ConfigError(f"Config field 'rule0.plugin_modules[{idx}]' must not contain NUL bytes")
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def _parse_plugins_section(raw: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not PLUGIN_NAME_RE.fullmatch(key):
            raise ConfigError(
                f"Invalid plugin name {key!r} in 'plugins' (must match {PLUGIN_NAME_RE.pattern})"
            )
        if not isinstance(val, dict):
            raise ConfigError(
                f"Config field 'plugins.{key}' must be a JSON object, got {type(val).__name__}"
            )
        out[key] = dict(val)
    return out


def _parse_numeric_literal_tuple(value: Any, field_name: str) -> Tuple[int | float, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"{field_name} must be a list of finite numbers, got {type(value).__name__}")
    out: List[int | float] = []
    seen: set[int | float] = set()
    for idx, item in enumerate(value):
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ConfigError(f"{field_name}[{idx}] must be a finite int or float, got {item!r}")
        if isinstance(item, float) and not math.isfinite(item):
            raise ConfigError(f"{field_name}[{idx}] must be finite, got {item!r}")
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def _parse_layer_ref(
    raw_entry: Mapping[str, Any],
    stacks: Mapping[str, Tuple[LayerDef, ...]],
    field_name: str,
) -> Tuple[str, str]:
    raw_layer = _require_str(raw_entry.get("layer"), f"{field_name}.layer")
    if "stack" in raw_entry and raw_entry["stack"] is not None:
        stack_name = _require_str(raw_entry["stack"], f"{field_name}.stack")
        layer_name = raw_layer
    elif "." in raw_layer:
        stack_name, layer_name = raw_layer.split(".", 1)
        stack_name = stack_name.strip()
        layer_name = layer_name.strip()
    elif len(stacks) == 1:
        stack_name = next(iter(stacks))
        layer_name = raw_layer
    else:
        raise ConfigError(
            f"{field_name}.layer {raw_layer!r} must specify '<stack>.<layer>' (or set 'stack') "
            f"when multiple stacks are declared ({sorted(stacks)})"
        )
    if stack_name not in stacks:
        raise ConfigError(f"{field_name}: unknown stack {stack_name!r}; declared stacks: {sorted(stacks)}")
    valid_layers = [ld.name for ld in stacks[stack_name]]
    if layer_name not in valid_layers:
        raise ConfigError(
            f"{field_name}: unknown layer {layer_name!r} in stack {stack_name!r}; declared layers: {valid_layers}"
        )
    return stack_name, layer_name


def _validate_cross_stack_spec(
    raw_spec: Any,
    stacks: Mapping[str, Tuple[LayerDef, ...]],
    field_name: str,
) -> str:
    spec = _require_str(raw_spec, field_name)
    if "." not in spec:
        raise ConfigError(f"{field_name} {spec!r} must match '<stack>.<layer>' or '<stack>.*'")
    stack_name, layer_part = spec.split(".", 1)
    if stack_name not in stacks:
        raise ConfigError(f"{field_name}: unknown stack {stack_name!r}; declared stacks: {sorted(stacks)}")
    if layer_part != "*":
        valid_layers = [ld.name for ld in stacks[stack_name]]
        if layer_part not in valid_layers:
            raise ConfigError(
                f"{field_name}: unknown layer {layer_part!r} in stack {stack_name!r}; declared layers: {valid_layers}"
            )
    return spec


def _parse_layer_gravity(raw: Any) -> LayerGravityConfig:
    obj = _require_mapping(raw, "rule0.layer_gravity")
    _reject_unknown_keys(
        obj,
        frozenset(
            {
                "stacks",
                "cross_stack_rules",
                "forbidden_imports_above_layer",
                "forbidden_patterns_above_layer",
                "layer_complexity_ratchet",
            }
        ),
        "rule0.layer_gravity",
    )
    raw_stacks = _require_mapping(obj.get("stacks"), "rule0.layer_gravity.stacks")
    if not raw_stacks:
        raise ConfigError("Config field 'rule0.layer_gravity.stacks' must define at least one named stack")
    stacks: Dict[str, Tuple[LayerDef, ...]] = {}
    for st_key, raw_layers in raw_stacks.items():
        st_name = _require_str(st_key, "rule0.layer_gravity.stacks key")
        if not _LAYER_NAME_RE.match(st_name):
            raise ConfigError(
                f"Config field 'rule0.layer_gravity.stacks' key {st_name!r} must match {_LAYER_NAME_RE.pattern}"
            )
        if st_name in stacks:
            raise ConfigError(f"Duplicate stack name {st_name!r} in 'rule0.layer_gravity.stacks'")
        if not isinstance(raw_layers, list) or not raw_layers:
            raise ConfigError(
                f"Config field 'rule0.layer_gravity.stacks.{st_name}' must be a non-empty list of layer definitions"
            )
        parsed_layers: List[LayerDef] = []
        seen_names: set[str] = set()
        for idx, item in enumerate(raw_layers):
            lctx = f"rule0.layer_gravity.stacks.{st_name}[{idx}]"
            lmap = _require_mapping(item, lctx)
            _reject_unknown_keys(lmap, frozenset({"name", "paths"}), lctx)
            lname = _require_str(lmap.get("name"), f"{lctx}.name")
            if not _LAYER_NAME_RE.match(lname):
                raise ConfigError(f"{lctx}.name {lname!r} must match {_LAYER_NAME_RE.pattern}")
            if lname in seen_names:
                raise ConfigError(f"Duplicate layer name {lname!r} in stack {st_name!r}")
            seen_names.add(lname)
            paths = _require_str_tuple(lmap.get("paths"), f"{lctx}.paths")
            if not paths:
                raise ConfigError(f"{lctx}.paths must be a non-empty list of repo-relative paths/globs")
            for p_item in paths:
                norm_p = p_item.replace("\\", "/")
                if (
                    Path(p_item).is_absolute()
                    or norm_p.startswith("/")
                    or re.match(r"^[A-Za-z]:", norm_p)
                    or ".." in Path(norm_p).parts
                ):
                    raise ConfigError(f"{lctx}.paths must contain repo-relative paths without '..', got {p_item!r}")
            parsed_layers.append(LayerDef(name=lname, paths=paths))
        stacks[st_name] = tuple(parsed_layers)

    cross_rules: List[CrossStackRule] = []
    if "cross_stack_rules" in obj:
        raw_cs = obj["cross_stack_rules"]
        if not isinstance(raw_cs, list):
            raise ConfigError("Config field 'rule0.layer_gravity.cross_stack_rules' must be a list")
        for idx, item in enumerate(raw_cs):
            cctx = f"rule0.layer_gravity.cross_stack_rules[{idx}]"
            cmap = _require_mapping(item, cctx)
            _reject_unknown_keys(cmap, frozenset({"from", "forbid", "rationale"}), cctx)
            src = _validate_cross_stack_spec(cmap.get("from"), stacks, f"{cctx}.from")
            raw_forbid = _require_str_tuple(cmap.get("forbid"), f"{cctx}.forbid")
            if not raw_forbid:
                raise ConfigError(f"{cctx}.forbid must be a non-empty list")
            forbid_specs = tuple(
                _validate_cross_stack_spec(f_item, stacks, f"{cctx}.forbid[{fi}]")
                for fi, f_item in enumerate(raw_forbid)
            )
            rat = _require_str(cmap["rationale"], f"{cctx}.rationale", allow_empty=True) if "rationale" in cmap else ""
            cross_rules.append(CrossStackRule(source=src, forbid=forbid_specs, rationale=rat))

    imp_rules: List[ForbiddenImportsAboveLayerRule] = []
    if "forbidden_imports_above_layer" in obj:
        raw_imp = obj["forbidden_imports_above_layer"]
        if not isinstance(raw_imp, list):
            raise ConfigError("Config field 'rule0.layer_gravity.forbidden_imports_above_layer' must be a list")
        for idx, item in enumerate(raw_imp):
            ictx = f"rule0.layer_gravity.forbidden_imports_above_layer[{idx}]"
            imap = _require_mapping(item, ictx)
            _reject_unknown_keys(imap, frozenset({"stack", "layer", "modules", "rationale"}), ictx)
            st_name, l_name = _parse_layer_ref(imap, stacks, ictx)
            mods = _require_str_tuple(imap.get("modules"), f"{ictx}.modules")
            if not mods:
                raise ConfigError(f"{ictx}.modules must be a non-empty list")
            rat = _require_str(imap["rationale"], f"{ictx}.rationale", allow_empty=True) if "rationale" in imap else ""
            imp_rules.append(ForbiddenImportsAboveLayerRule(stack=st_name, layer=l_name, modules=mods, rationale=rat))

    pat_rules: List[ForbiddenPatternsAboveLayerRule] = []
    if "forbidden_patterns_above_layer" in obj:
        raw_pat = obj["forbidden_patterns_above_layer"]
        if not isinstance(raw_pat, list):
            raise ConfigError("Config field 'rule0.layer_gravity.forbidden_patterns_above_layer' must be a list")
        for idx, item in enumerate(raw_pat):
            pctx = f"rule0.layer_gravity.forbidden_patterns_above_layer[{idx}]"
            pmap = _require_mapping(item, pctx)
            _reject_unknown_keys(
                pmap, frozenset({"stack", "layer", "patterns", "rationale", "case_insensitive", "target"}), pctx
            )
            st_name, l_name = _parse_layer_ref(pmap, stacks, pctx)
            pats = _require_str_tuple(pmap.get("patterns"), f"{pctx}.patterns")
            if not pats:
                raise ConfigError(f"{pctx}.patterns must be a non-empty list")
            rat = _require_str(pmap["rationale"], f"{pctx}.rationale", allow_empty=True) if "rationale" in pmap else ""
            ci = _require_bool(pmap["case_insensitive"], f"{pctx}.case_insensitive") if "case_insensitive" in pmap else False
            tgt = _require_str(pmap["target"], f"{pctx}.target") if "target" in pmap else "code_and_strings"
            if tgt not in VALID_LAYER_PATTERN_TARGETS:
                raise ConfigError(f"{pctx}.target must be one of {VALID_LAYER_PATTERN_TARGETS}, got {tgt!r}")
            pat_flags = re.IGNORECASE if ci else 0
            for pi, pat_str in enumerate(pats):
                try:
                    re.compile(pat_str, pat_flags)
                except (re.error, ValueError) as exc:
                    raise ConfigError(f"{pctx}.patterns[{pi}] invalid regex {pat_str!r}: {exc}") from exc
            pat_rules.append(
                ForbiddenPatternsAboveLayerRule(
                    stack=st_name,
                    layer=l_name,
                    patterns=pats,
                    rationale=rat,
                    case_insensitive=ci,
                    target=tgt,
                )
            )

    cx_rules: List[LayerComplexityRatchetRule] = []
    if "layer_complexity_ratchet" in obj:
        raw_cx = obj["layer_complexity_ratchet"]
        if not isinstance(raw_cx, list):
            raise ConfigError("Config field 'rule0.layer_gravity.layer_complexity_ratchet' must be a list")
        for idx, item in enumerate(raw_cx):
            rctx = f"rule0.layer_gravity.layer_complexity_ratchet[{idx}]"
            rmap = _require_mapping(item, rctx)
            _reject_unknown_keys(
                rmap,
                frozenset(
                    {"stack", "layer", "max_mutable_globals", "max_handler_lines", "max_handler_branches", "max_file_lines"}
                ),
                rctx,
            )
            st_name, l_name = _parse_layer_ref(rmap, stacks, rctx)
            mmg = (
                _require_int(rmap["max_mutable_globals"], f"{rctx}.max_mutable_globals", minimum=0)
                if rmap.get("max_mutable_globals") is not None
                else None
            )
            mhl = (
                _require_int(rmap["max_handler_lines"], f"{rctx}.max_handler_lines", minimum=1)
                if rmap.get("max_handler_lines") is not None
                else None
            )
            mhb = (
                _require_int(rmap["max_handler_branches"], f"{rctx}.max_handler_branches", minimum=0)
                if rmap.get("max_handler_branches") is not None
                else None
            )
            mfl = (
                _require_int(rmap["max_file_lines"], f"{rctx}.max_file_lines", minimum=1)
                if rmap.get("max_file_lines") is not None
                else None
            )
            if mmg is None and mhl is None and mhb is None and mfl is None:
                raise ConfigError(
                    f"{rctx} must declare at least one cap "
                    "(max_mutable_globals, max_handler_lines, max_handler_branches, or max_file_lines)"
                )
            cx_rules.append(
                LayerComplexityRatchetRule(
                    stack=st_name,
                    layer=l_name,
                    max_mutable_globals=mmg,
                    max_handler_lines=mhl,
                    max_handler_branches=mhb,
                    max_file_lines=mfl,
                )
            )

    return LayerGravityConfig(
        stacks=stacks,
        cross_stack_rules=tuple(cross_rules),
        forbidden_imports_above_layer=tuple(imp_rules),
        forbidden_patterns_above_layer=tuple(pat_rules),
        layer_complexity_ratchet=tuple(cx_rules),
    )


def _parse_rule0_section(raw: Mapping[str, Any]) -> Rule0Config:
    _reject_unknown_keys(raw, _KNOWN_RULE0_KEYS, "rule0")
    defaults = Rule0Config()
    extra_mod = raw.get("extra_checks_module")
    if extra_mod is not None:
        extra_mod = _require_str(extra_mod, "rule0.extra_checks_module")
    max_mod_lines: Optional[int] = None
    if raw.get("max_module_lines") is not None:
        max_mod_lines = _require_int(raw["max_module_lines"], "rule0.max_module_lines", minimum=50)
    cold_audit_scope = (
        _require_str(raw["cold_audit_scope"], "rule0.cold_audit_scope")
        if "cold_audit_scope" in raw
        else defaults.cold_audit_scope
    )
    if cold_audit_scope not in VALID_COLD_AUDIT_SCOPES:
        raise ConfigError(
            f"Config field 'rule0.cold_audit_scope' must be one of {VALID_COLD_AUDIT_SCOPES}, got {cold_audit_scope!r}"
        )
    return Rule0Config(
        scan_dirs=_require_str_tuple(raw["scan_dirs"], "rule0.scan_dirs")
        if "scan_dirs" in raw
        else defaults.scan_dirs,
        strict_src_dirs=_require_str_tuple(raw["strict_src_dirs"], "rule0.strict_src_dirs")
        if "strict_src_dirs" in raw
        else defaults.strict_src_dirs,
        watch_paths=_require_str_tuple(raw["watch_paths"], "rule0.watch_paths")
        if "watch_paths" in raw
        else defaults.watch_paths,
        skip_dirs=_require_str_tuple(raw["skip_dirs"], "rule0.skip_dirs")
        if "skip_dirs" in raw
        else defaults.skip_dirs,
        agents_md_max_bytes=_require_int(raw["agents_md_max_bytes"], "rule0.agents_md_max_bytes", minimum=1024)
        if "agents_md_max_bytes" in raw
        else defaults.agents_md_max_bytes,
        auto_param_names=_require_str_tuple(raw["auto_param_names"], "rule0.auto_param_names")
        if "auto_param_names" in raw
        else defaults.auto_param_names,
        data_corruption_exceptions=_require_str_tuple(
            raw["data_corruption_exceptions"], "rule0.data_corruption_exceptions"
        )
        if "data_corruption_exceptions" in raw
        else defaults.data_corruption_exceptions,
        check_broad_except=_require_bool(raw["check_broad_except"], "rule0.check_broad_except")
        if "check_broad_except" in raw
        else defaults.check_broad_except,
        check_data_swallowers=_require_bool(raw["check_data_swallowers"], "rule0.check_data_swallowers")
        if "check_data_swallowers" in raw
        else defaults.check_data_swallowers,
        check_auto_defaults=_require_bool(raw["check_auto_defaults"], "rule0.check_auto_defaults")
        if "check_auto_defaults" in raw
        else defaults.check_auto_defaults,
        check_private_imports=_require_bool(raw["check_private_imports"], "rule0.check_private_imports")
        if "check_private_imports" in raw
        else defaults.check_private_imports,
        allow_intra_package_private_imports=_require_bool(
            raw["allow_intra_package_private_imports"], "rule0.allow_intra_package_private_imports"
        )
        if "allow_intra_package_private_imports" in raw
        else defaults.allow_intra_package_private_imports,
        check_hardcoded_paths_in_src=_require_bool(
            raw["check_hardcoded_paths_in_src"], "rule0.check_hardcoded_paths_in_src"
        )
        if "check_hardcoded_paths_in_src" in raw
        else defaults.check_hardcoded_paths_in_src,
        check_runtime_airgap=_require_bool(raw["check_runtime_airgap"], "rule0.check_runtime_airgap")
        if "check_runtime_airgap" in raw
        else defaults.check_runtime_airgap,
        check_dockerignore_airgap=_require_bool(raw["check_dockerignore_airgap"], "rule0.check_dockerignore_airgap")
        if "check_dockerignore_airgap" in raw
        else defaults.check_dockerignore_airgap,
        forbidden_runtime_prefixes=_require_str_tuple(
            raw["forbidden_runtime_prefixes"], "rule0.forbidden_runtime_prefixes"
        )
        if "forbidden_runtime_prefixes" in raw
        else defaults.forbidden_runtime_prefixes,
        min_python_version=_parse_min_python_version(raw["min_python_version"])
        if "min_python_version" in raw
        else defaults.min_python_version,
        check_inline_vocab_in_diff=_require_bool(
            raw["check_inline_vocab_in_diff"], "rule0.check_inline_vocab_in_diff"
        )
        if "check_inline_vocab_in_diff" in raw
        else defaults.check_inline_vocab_in_diff,
        inline_vocab_min_items=_require_int(raw["inline_vocab_min_items"], "rule0.inline_vocab_min_items", minimum=2)
        if "inline_vocab_min_items" in raw
        else defaults.inline_vocab_min_items,
        check_magic_numbers_in_diff=_require_bool(
            raw["check_magic_numbers_in_diff"], "rule0.check_magic_numbers_in_diff"
        )
        if "check_magic_numbers_in_diff" in raw
        else defaults.check_magic_numbers_in_diff,
        magic_number_exempt_literals=_parse_numeric_literal_tuple(
            raw["magic_number_exempt_literals"], "rule0.magic_number_exempt_literals"
        )
        if "magic_number_exempt_literals" in raw
        else defaults.magic_number_exempt_literals,
        enforce_pr_integration_guard=_require_bool(
            raw["enforce_pr_integration_guard"], "rule0.enforce_pr_integration_guard"
        )
        if "enforce_pr_integration_guard" in raw
        else defaults.enforce_pr_integration_guard,
        enforce_dependabot_gate=_require_bool(raw["enforce_dependabot_gate"], "rule0.enforce_dependabot_gate")
        if "enforce_dependabot_gate" in raw
        else defaults.enforce_dependabot_gate,
        enforce_cross_repo_leak_guard=_require_bool(
            raw["enforce_cross_repo_leak_guard"], "rule0.enforce_cross_repo_leak_guard"
        )
        if "enforce_cross_repo_leak_guard" in raw
        else defaults.enforce_cross_repo_leak_guard,
        private_repo_tokens=_require_str_tuple(raw["private_repo_tokens"], "rule0.private_repo_tokens")
        if "private_repo_tokens" in raw
        else defaults.private_repo_tokens,
        use_ast_cache=_require_bool(raw["use_ast_cache"], "rule0.use_ast_cache")
        if "use_ast_cache" in raw
        else defaults.use_ast_cache,
        extra_checks_module=extra_mod,
        plugin_modules=_parse_plugin_modules(raw["plugin_modules"])
        if "plugin_modules" in raw
        else defaults.plugin_modules,
        extra_check_commands=_parse_extra_check_commands(raw["extra_check_commands"])
        if "extra_check_commands" in raw
        else defaults.extra_check_commands,
        extra_check_command_timeout_seconds=_require_int(
            raw["extra_check_command_timeout_seconds"],
            "rule0.extra_check_command_timeout_seconds",
            minimum=1,
        )
        if "extra_check_command_timeout_seconds" in raw
        else defaults.extra_check_command_timeout_seconds,
        required_governance_files=_require_str_tuple(
            raw["required_governance_files"], "rule0.required_governance_files"
        )
        if "required_governance_files" in raw
        else defaults.required_governance_files,
        domain_probes_doc=_require_str(raw["domain_probes_doc"], "rule0.domain_probes_doc")
        if "domain_probes_doc" in raw
        else defaults.domain_probes_doc,
        locked_clean_paths=_require_str_tuple(raw["locked_clean_paths"], "rule0.locked_clean_paths")
        if "locked_clean_paths" in raw
        else defaults.locked_clean_paths,
        ratchet_caps=_parse_ratchet_caps(raw["ratchet_caps"])
        if "ratchet_caps" in raw
        else dict(defaults.ratchet_caps),
        mutating_release_patterns=_require_str_tuple(
            raw["mutating_release_patterns"], "rule0.mutating_release_patterns"
        )
        if "mutating_release_patterns" in raw
        else defaults.mutating_release_patterns,
        full_sweep_patterns=_require_str_tuple(raw["full_sweep_patterns"], "rule0.full_sweep_patterns")
        if "full_sweep_patterns" in raw
        else defaults.full_sweep_patterns,
        check_subprocess_timeout=_require_bool(raw["check_subprocess_timeout"], "rule0.check_subprocess_timeout")
        if "check_subprocess_timeout" in raw
        else defaults.check_subprocess_timeout,
        max_module_lines=max_mod_lines,
        friction_telemetry=_require_bool(raw["friction_telemetry"], "rule0.friction_telemetry")
        if "friction_telemetry" in raw
        else defaults.friction_telemetry,
        friction_thrash_threshold=_require_int(
            raw["friction_thrash_threshold"], "rule0.friction_thrash_threshold", minimum=1
        )
        if "friction_thrash_threshold" in raw
        else defaults.friction_thrash_threshold,
        friction_thrash_window_minutes=_require_int(
            raw["friction_thrash_window_minutes"], "rule0.friction_thrash_window_minutes", minimum=1
        )
        if "friction_thrash_window_minutes" in raw
        else defaults.friction_thrash_window_minutes,
        context_compact_hint_tokens=_require_int(
            raw["context_compact_hint_tokens"], "rule0.context_compact_hint_tokens", minimum=0
        )
        if "context_compact_hint_tokens" in raw
        else defaults.context_compact_hint_tokens,
        context_cold_reload_hint_min_count=_require_int(
            raw["context_cold_reload_hint_min_count"], "rule0.context_cold_reload_hint_min_count", minimum=0
        )
        if "context_cold_reload_hint_min_count" in raw
        else defaults.context_cold_reload_hint_min_count,
        cold_audit_scope=cold_audit_scope,
        cold_audit_min_changed_lines=_require_int(
            raw["cold_audit_min_changed_lines"], "rule0.cold_audit_min_changed_lines", minimum=0
        )
        if "cold_audit_min_changed_lines" in raw
        else defaults.cold_audit_min_changed_lines,
        layer_gravity=_parse_layer_gravity(raw["layer_gravity"])
        if raw.get("layer_gravity") is not None
        else defaults.layer_gravity,
    )


def _parse_queue_section(raw: Mapping[str, Any]) -> QueueConfig:
    _reject_unknown_keys(raw, _KNOWN_QUEUE_KEYS, "queue")
    defaults = QueueConfig()
    area_labels: Dict[str, Tuple[str, ...]] = {}
    if "area_labels" in raw:
        raw_areas = _require_mapping(raw["area_labels"], "queue.area_labels")
        for label, globs in raw_areas.items():
            label_s = _require_str(label, "queue.area_labels key")
            area_labels[label_s] = _require_str_tuple(globs, f"queue.area_labels[{label_s!r}]")
    bootstrap_commands: Dict[str, str] = {}
    if "bootstrap_commands" in raw:
        raw_boot = _require_mapping(raw["bootstrap_commands"], "queue.bootstrap_commands")
        for k, v in raw_boot.items():
            bootstrap_commands[_require_str(k, "queue.bootstrap_commands key")] = _require_str(
                v, f"queue.bootstrap_commands[{k!r}]"
            )
    tracker_backend = (
        _require_str(raw["tracker_backend"], "queue.tracker_backend")
        if "tracker_backend" in raw
        else defaults.tracker_backend
    )
    if tracker_backend not in VALID_TRACKER_BACKENDS:
        raise ConfigError(
            f"Config field 'queue.tracker_backend' must be one of {VALID_TRACKER_BACKENDS}, got {tracker_backend!r}"
        )
    local_queue_relpath = (
        _require_str(raw["local_queue_relpath"], "queue.local_queue_relpath")
        if "local_queue_relpath" in raw
        else defaults.local_queue_relpath
    )
    tracker_module = raw.get("tracker_module")
    if tracker_module is not None:
        tracker_module = _require_str(tracker_module, "queue.tracker_module")
    if tracker_backend == "custom" and not tracker_module:
        raise ConfigError(
            "Config field 'queue.tracker_backend' == 'custom' requires non-empty 'queue.tracker_module'"
        )
    return QueueConfig(
        area_labels=area_labels,
        seam_files=_require_str_tuple(raw["seam_files"], "queue.seam_files")
        if "seam_files" in raw
        else defaults.seam_files,
        needed_context_choices=_require_str_tuple(raw["needed_context_choices"], "queue.needed_context_choices")
        if "needed_context_choices" in raw
        else defaults.needed_context_choices,
        bootstrap_commands=bootstrap_commands,
        integration_branch=_require_str(raw["integration_branch"], "queue.integration_branch")
        if "integration_branch" in raw
        else defaults.integration_branch,
        drift_cap_prs=_require_int(raw["drift_cap_prs"], "queue.drift_cap_prs", minimum=1)
        if "drift_cap_prs" in raw
        else defaults.drift_cap_prs,
        tracker_backend=tracker_backend,
        local_queue_relpath=local_queue_relpath,
        tracker_module=tracker_module,
        enforce_issue_claim_on_push=_require_bool(
            raw["enforce_issue_claim_on_push"], "queue.enforce_issue_claim_on_push"
        )
        if "enforce_issue_claim_on_push" in raw
        else defaults.enforce_issue_claim_on_push,
    )


def _parse_extra_validation_commands(raw: Any) -> Tuple[Tuple[str, ...], ...]:
    if not isinstance(raw, list):
        raise ConfigError(
            f"Config field 'train.extra_validation_commands' must be a list of argv arrays or strings, "
            f"got {type(raw).__name__}"
        )
    out: List[Tuple[str, ...]] = []
    for idx, entry in enumerate(raw):
        if isinstance(entry, list):
            if not entry or not all(isinstance(tok, str) and tok.strip() for tok in entry):
                raise ConfigError(
                    f"Config field 'train.extra_validation_commands[{idx}]' must be a non-empty list of non-empty strings"
                )
            out.append(tuple(tok.strip() for tok in entry))
        elif isinstance(entry, str):
            try:
                tokens = shlex.split(entry)
            except ValueError as exc:
                raise ConfigError(
                    f"Config field 'train.extra_validation_commands[{idx}]' could not be tokenized: {exc}"
                ) from exc
            if not tokens:
                raise ConfigError(
                    f"Config field 'train.extra_validation_commands[{idx}]' must not be empty"
                )
            out.append(tuple(tokens))
        else:
            raise ConfigError(
                f"Config field 'train.extra_validation_commands[{idx}]' must be a list of strings or a string, "
                f"got {type(entry).__name__}"
            )
    return tuple(out)


def _parse_pr_refspec_template(raw: Any) -> str:
    val = _require_str(raw, "train.pr_refspec_template")
    if "{pr}" not in val:
        raise ConfigError(
            f"Config field 'train.pr_refspec_template' must contain '{{pr}}' placeholder, got {val!r}"
        )
    if (
        any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in val)
        or ".." in val
        or ":" in val
        or val.startswith("/")
        or val.endswith("/")
    ):
        raise ConfigError(
            f"Config field 'train.pr_refspec_template' contains invalid ref characters: {val!r}"
        )
    try:
        parsed_fields = list(string.Formatter().parse(val))
    except ValueError as exc:
        raise ConfigError(f"Config field 'train.pr_refspec_template' has invalid format syntax: {exc}") from exc
    saw_pr = False
    for _lit, field_name, format_spec, conversion in parsed_fields:
        if field_name is None:
            continue
        if field_name != "pr" or format_spec or conversion:
            raise ConfigError(
                f"Config field 'train.pr_refspec_template' may only use plain '{{pr}}' placeholder, got {val!r}"
            )
        saw_pr = True
    if not saw_pr:
        raise ConfigError(
            f"Config field 'train.pr_refspec_template' must contain '{{pr}}' placeholder, got {val!r}"
        )
    return val


def _parse_train_section(raw: Mapping[str, Any]) -> TrainConfig:
    _reject_unknown_keys(raw, _KNOWN_TRAIN_KEYS, "train")
    defaults = TrainConfig()
    pytest_env: Dict[str, str] = {}
    if "pytest_env" in raw:
        raw_env = _require_mapping(raw["pytest_env"], "train.pytest_env")
        for k, v in raw_env.items():
            pytest_env[_require_str(k, "train.pytest_env key")] = _require_str(
                v, f"train.pytest_env[{k!r}]", allow_empty=True
            )
    guard_script = raw.get("guard_script")
    if guard_script is not None:
        guard_script = _require_str(guard_script, "train.guard_script")
    queue_script = raw.get("queue_script")
    if queue_script is not None:
        queue_script = _require_str(queue_script, "train.queue_script")
    test_command: Optional[Tuple[str, ...]] = None
    if raw.get("test_command") is not None:
        parsed_tc = _require_str_tuple(raw["test_command"], "train.test_command")
        if not parsed_tc:
            raise ConfigError("Config field 'train.test_command' must be non-empty when set")
        test_command = parsed_tc
    worker_verify_mode = (
        _require_str(raw["worker_verify_mode"], "train.worker_verify_mode")
        if "worker_verify_mode" in raw
        else defaults.worker_verify_mode
    )
    if worker_verify_mode not in VALID_WORKER_VERIFY_MODES:
        raise ConfigError(
            f"Config field 'train.worker_verify_mode' must be one of {VALID_WORKER_VERIFY_MODES}, got {worker_verify_mode!r}"
        )
    return TrainConfig(
        base_branch=_require_str(raw["base_branch"], "train.base_branch")
        if "base_branch" in raw
        else defaults.base_branch,
        drift_cap_prs=_require_int(raw["drift_cap_prs"], "train.drift_cap_prs", minimum=1)
        if "drift_cap_prs" in raw
        else defaults.drift_cap_prs,
        compileall_targets=_require_str_tuple(raw["compileall_targets"], "train.compileall_targets")
        if "compileall_targets" in raw
        else defaults.compileall_targets,
        pytest_extra_args=_require_str_tuple(raw["pytest_extra_args"], "train.pytest_extra_args")
        if "pytest_extra_args" in raw
        else defaults.pytest_extra_args,
        pytest_env=pytest_env,
        xdist_workers=_require_int(raw["xdist_workers"], "train.xdist_workers", minimum=0)
        if "xdist_workers" in raw
        else defaults.xdist_workers,
        guard_script=guard_script,
        queue_script=queue_script,
        test_command=test_command,
        extra_validation_commands=_parse_extra_validation_commands(raw["extra_validation_commands"])
        if "extra_validation_commands" in raw
        else defaults.extra_validation_commands,
        pr_refspec_template=_parse_pr_refspec_template(raw["pr_refspec_template"])
        if "pr_refspec_template" in raw
        else defaults.pr_refspec_template,
        worker_verify_mode=worker_verify_mode,
    )


def _parse_worktree_section(raw: Mapping[str, Any]) -> WorktreeConfig:
    _reject_unknown_keys(raw, _KNOWN_WORKTREE_KEYS, "worktree")
    defaults = WorktreeConfig()
    pre_clean = raw.get("pre_clean_command")
    if pre_clean is not None:
        pre_clean = _require_str_tuple(pre_clean, "worktree.pre_clean_command")
    state_dir = raw.get("harness_state_dir")
    if state_dir is not None:
        state_dir = _require_str(state_dir, "worktree.harness_state_dir")
    remote_marker = raw.get("remote_sandbox_env_marker")
    if remote_marker is not None:
        remote_marker = _require_str(remote_marker, "worktree.remote_sandbox_env_marker")
    default_branch: Optional[str] = None
    if raw.get("default_branch") is not None:
        raw_br = _require_str(raw["default_branch"], "worktree.default_branch")
        clean_br = raw_br.removeprefix("origin/").removeprefix("refs/heads/").strip()
        if not clean_br:
            raise ConfigError(
                f"Config field 'worktree.default_branch' must contain a non-empty branch name, got {raw_br!r}"
            )
        default_branch = clean_br
    return WorktreeConfig(
        protected_branches=_require_str_tuple(raw["protected_branches"], "worktree.protected_branches")
        if "protected_branches" in raw
        else defaults.protected_branches,
        safe_sandbox_entries=_require_str_tuple(raw["safe_sandbox_entries"], "worktree.safe_sandbox_entries")
        if "safe_sandbox_entries" in raw
        else defaults.safe_sandbox_entries,
        sandbox_marker_paths=_require_str_tuple(raw["sandbox_marker_paths"], "worktree.sandbox_marker_paths")
        if "sandbox_marker_paths" in raw
        else defaults.sandbox_marker_paths,
        reparse_unlink_relpaths=_require_str_tuple(
            raw["reparse_unlink_relpaths"], "worktree.reparse_unlink_relpaths"
        )
        if "reparse_unlink_relpaths" in raw
        else defaults.reparse_unlink_relpaths,
        build_purge_relpaths=_require_str_tuple(raw["build_purge_relpaths"], "worktree.build_purge_relpaths")
        if "build_purge_relpaths" in raw
        else defaults.build_purge_relpaths,
        pre_clean_command=pre_clean,
        extra_orphan_roots=_require_str_tuple(raw["extra_orphan_roots"], "worktree.extra_orphan_roots")
        if "extra_orphan_roots" in raw
        else defaults.extra_orphan_roots,
        harness_state_dir=state_dir,
        env_summary_keys=_require_str_tuple(raw["env_summary_keys"], "worktree.env_summary_keys")
        if "env_summary_keys" in raw
        else defaults.env_summary_keys,
        bootstrap_hint_posix=_require_str(raw["bootstrap_hint_posix"], "worktree.bootstrap_hint_posix", allow_empty=True)
        if "bootstrap_hint_posix" in raw
        else defaults.bootstrap_hint_posix,
        bootstrap_hint_windows=_require_str(
            raw["bootstrap_hint_windows"], "worktree.bootstrap_hint_windows", allow_empty=True
        )
        if "bootstrap_hint_windows" in raw
        else defaults.bootstrap_hint_windows,
        remote_sandbox_env_marker=remote_marker,
        remote_sandbox_escalation_note=_require_str(
            raw["remote_sandbox_escalation_note"], "worktree.remote_sandbox_escalation_note", allow_empty=True
        )
        if "remote_sandbox_escalation_note" in raw
        else defaults.remote_sandbox_escalation_note,
        auto_sync_fresh_worktree=_require_bool(raw["auto_sync_fresh_worktree"], "worktree.auto_sync_fresh_worktree")
        if "auto_sync_fresh_worktree" in raw
        else defaults.auto_sync_fresh_worktree,
        default_branch=default_branch,
    )


def _reject_bad_json_constant(const_str: str) -> Any:
    raise ConfigError(f"Non-finite JSON constant forbidden in Rule 0 config: {const_str!r}")


def _parse_ledger_section(raw: Mapping[str, Any]) -> LedgerConfig:
    _reject_unknown_keys(
        raw,
        _KNOWN_LEDGER_KEYS,
        "ledger",
        hint=(
            "Plugin-owned SDID settings belong under 'plugins.sdid.ledger' "
            "in .agents/rule0.json or in .agents/sdid.json."
        ),
    )
    defaults = LedgerConfig()
    jump_pp = defaults.jump_warning_pp
    if "jump_warning_pp" in raw:
        raw_jump = raw["jump_warning_pp"]
        parsed_jump = safe_finite_float(raw_jump)
        if parsed_jump is None or parsed_jump < 1.0:
            raise ConfigError(
                f"Config field 'ledger.jump_warning_pp' must be a finite number >= 1, got {raw_jump!r}"
            )
        jump_pp = parsed_jump
    req_phases = (
        _require_str_tuple(raw["split_audit_required_phases"], "ledger.split_audit_required_phases")
        if "split_audit_required_phases" in raw
        else defaults.split_audit_required_phases
    )
    exempt_phases = (
        _require_str_tuple(raw["split_audit_exempt_phases"], "ledger.split_audit_exempt_phases")
        if "split_audit_exempt_phases" in raw
        else defaults.split_audit_exempt_phases
    )
    overlap_phases = sorted(set(req_phases) & set(exempt_phases))
    if overlap_phases:
        raise ConfigError(
            "Config fields 'ledger.split_audit_required_phases' and 'ledger.split_audit_exempt_phases' "
            f"must be disjoint; overlapping phase(s): {overlap_phases}"
        )
    req_run_kinds = (
        _require_str_tuple(raw["split_audit_required_run_kinds"], "ledger.split_audit_required_run_kinds")
        if "split_audit_required_run_kinds" in raw
        else defaults.split_audit_required_run_kinds
    )
    exempt_run_kinds = (
        _require_str_tuple(raw["split_audit_exempt_run_kinds"], "ledger.split_audit_exempt_run_kinds")
        if "split_audit_exempt_run_kinds" in raw
        else defaults.split_audit_exempt_run_kinds
    )
    overlap_kinds = sorted(set(req_run_kinds) & set(exempt_run_kinds))
    if overlap_kinds:
        raise ConfigError(
            "Config fields 'ledger.split_audit_required_run_kinds' and 'ledger.split_audit_exempt_run_kinds' "
            f"must be disjoint; overlapping run_kind(s): {overlap_kinds}"
        )
    return LedgerConfig(
        default_ledger_relpath=_require_str(raw["default_ledger_relpath"], "ledger.default_ledger_relpath")
        if "default_ledger_relpath" in raw
        else defaults.default_ledger_relpath,
        default_markdown_relpath=_require_str(raw["default_markdown_relpath"], "ledger.default_markdown_relpath")
        if "default_markdown_relpath" in raw
        else defaults.default_markdown_relpath,
        vault_root_env_var=_require_str(raw["vault_root_env_var"], "ledger.vault_root_env_var")
        if "vault_root_env_var" in raw
        else defaults.vault_root_env_var,
        mlflow_uri_env_var=_require_str(raw["mlflow_uri_env_var"], "ledger.mlflow_uri_env_var")
        if "mlflow_uri_env_var" in raw
        else defaults.mlflow_uri_env_var,
        provenance_watch_paths=_require_str_tuple(raw["provenance_watch_paths"], "ledger.provenance_watch_paths")
        if "provenance_watch_paths" in raw
        else defaults.provenance_watch_paths,
        require_split_audit_for_promoted=_require_bool(
            raw["require_split_audit_for_promoted"], "ledger.require_split_audit_for_promoted"
        )
        if "require_split_audit_for_promoted" in raw
        else defaults.require_split_audit_for_promoted,
        check_prf1_consistency=_require_bool(
            raw["check_prf1_consistency"], "ledger.check_prf1_consistency"
        )
        if "check_prf1_consistency" in raw
        else defaults.check_prf1_consistency,
        split_audit_legacy_run_ids=_require_str_tuple(
            raw["split_audit_legacy_run_ids"], "ledger.split_audit_legacy_run_ids"
        )
        if "split_audit_legacy_run_ids" in raw
        else defaults.split_audit_legacy_run_ids,
        split_audit_required_phases=req_phases,
        split_audit_exempt_phases=exempt_phases,
        split_audit_required_run_kinds=req_run_kinds,
        split_audit_exempt_run_kinds=exempt_run_kinds,
        jump_warning_pp=jump_pp,
        require_env_provenance_for_promoted=_require_bool(
            raw["require_env_provenance_for_promoted"], "ledger.require_env_provenance_for_promoted"
        )
        if "require_env_provenance_for_promoted" in raw
        else defaults.require_env_provenance_for_promoted,
        forbid_dirty_tree_for_promoted=_require_bool(
            raw["forbid_dirty_tree_for_promoted"], "ledger.forbid_dirty_tree_for_promoted"
        )
        if "forbid_dirty_tree_for_promoted" in raw
        else defaults.forbid_dirty_tree_for_promoted,
        env_world_watch_paths=_require_str_tuple(
            raw["env_world_watch_paths"], "ledger.env_world_watch_paths"
        )
        if "env_world_watch_paths" in raw
        else defaults.env_world_watch_paths,
    )


def _parse_spec_section(raw: Mapping[str, Any]) -> SpecConfig:
    _reject_unknown_keys(
        raw,
        _KNOWN_SPEC_KEYS,
        "spec",
        hint=(
            "Plugin-owned SDID settings (e.g. external_contracts_lock, enforce_logic_first_decisions, "
            "probe_dirs, boundary_schemas) belong under 'plugins.sdid.spec' in .agents/rule0.json "
            "or in .agents/sdid.json."
        ),
    )
    defaults = SpecConfig()
    hazards_dir: Optional[str] = None
    if raw.get("hazards_dir") is not None:
        hazards_dir = _require_str(raw["hazards_dir"], "spec.hazards_dir")
    workflow_mode = (
        _require_str(raw["workflow_mode"], "spec.workflow_mode")
        if "workflow_mode" in raw
        else defaults.workflow_mode
    )
    if workflow_mode not in VALID_SPEC_WORKFLOW_MODES:
        raise ConfigError(
            f"Config field 'spec.workflow_mode' must be one of {VALID_SPEC_WORKFLOW_MODES}, got {workflow_mode!r}"
        )
    spec_first_tiers = (
        _require_str_tuple(raw["spec_first_tiers"], "spec.spec_first_tiers")
        if "spec_first_tiers" in raw
        else defaults.spec_first_tiers
    )
    unspecd_node_cap: Optional[int] = None
    if raw.get("unspecd_node_cap") is not None:
        unspecd_node_cap = _require_int(raw["unspecd_node_cap"], "spec.unspecd_node_cap", minimum=0)
    spec_first_legacy_nodes: Tuple[str, ...] = defaults.spec_first_legacy_nodes
    if "spec_first_legacy_nodes" in raw:
        raw_legacy = _require_str_tuple(raw["spec_first_legacy_nodes"], "spec.spec_first_legacy_nodes")
        dedup_legacy: List[str] = []
        seen_legacy: set[str] = set()
        for item in raw_legacy:
            if item not in seen_legacy:
                seen_legacy.add(item)
                dedup_legacy.append(item)
        spec_first_legacy_nodes = tuple(dedup_legacy)
    enforce_pre_edit_context: Optional[bool] = None
    if "enforce_pre_edit_context" in raw and raw["enforce_pre_edit_context"] is not None:
        enforce_pre_edit_context = _require_bool(
            raw["enforce_pre_edit_context"], "spec.enforce_pre_edit_context"
        )
    return SpecConfig(
        spec_dir=_require_str(raw["spec_dir"], "spec.spec_dir")
        if "spec_dir" in raw
        else defaults.spec_dir,
        pending_dir=_require_str(raw["pending_dir"], "spec.pending_dir")
        if "pending_dir" in raw
        else defaults.pending_dir,
        ledger_paths=_require_str_tuple(raw["ledger_paths"], "spec.ledger_paths")
        if "ledger_paths" in raw
        else defaults.ledger_paths,
        enforce_graph_imports=_require_bool(raw["enforce_graph_imports"], "spec.enforce_graph_imports")
        if "enforce_graph_imports" in raw
        else defaults.enforce_graph_imports,
        enforce_declared_depends_on=_require_bool(
            raw["enforce_declared_depends_on"], "spec.enforce_declared_depends_on"
        )
        if "enforce_declared_depends_on" in raw
        else defaults.enforce_declared_depends_on,
        enforce_module_coverage=_require_bool(raw["enforce_module_coverage"], "spec.enforce_module_coverage")
        if "enforce_module_coverage" in raw
        else defaults.enforce_module_coverage,
        enforce_unique_module_ownership=_require_bool(
            raw["enforce_unique_module_ownership"], "spec.enforce_unique_module_ownership"
        )
        if "enforce_unique_module_ownership" in raw
        else defaults.enforce_unique_module_ownership,
        enforce_polyglot_roots=_require_bool(raw["enforce_polyglot_roots"], "spec.enforce_polyglot_roots")
        if "enforce_polyglot_roots" in raw
        else defaults.enforce_polyglot_roots,
        enforce_promotion_sdid_gate=_require_bool(
            raw["enforce_promotion_sdid_gate"], "spec.enforce_promotion_sdid_gate"
        )
        if "enforce_promotion_sdid_gate" in raw
        else defaults.enforce_promotion_sdid_gate,
        module_coverage_ignore_globs=_require_str_tuple(
            raw["module_coverage_ignore_globs"], "spec.module_coverage_ignore_globs"
        )
        if "module_coverage_ignore_globs" in raw
        else defaults.module_coverage_ignore_globs,
        require_spec_touch_on_new_module=_require_bool(
            raw["require_spec_touch_on_new_module"], "spec.require_spec_touch_on_new_module"
        )
        if "require_spec_touch_on_new_module" in raw
        else defaults.require_spec_touch_on_new_module,
        source_extensions=_parse_source_extensions(raw["source_extensions"])
        if "source_extensions" in raw
        else defaults.source_extensions,
        hazards_dir=hazards_dir,
        workflow_mode=workflow_mode,
        spec_first_tiers=spec_first_tiers,
        unspecd_node_cap=unspecd_node_cap,
        spec_first_legacy_nodes=spec_first_legacy_nodes,
        enforce_pre_edit_context=enforce_pre_edit_context,
    )


def _parse_test_audit_section(raw: Mapping[str, Any]) -> TestAuditConfig:
    _reject_unknown_keys(raw, _KNOWN_TEST_AUDIT_KEYS, "test_audit")
    defaults = TestAuditConfig()

    def _opt_pos_float(key: str) -> Optional[float]:
        if key not in raw or raw[key] is None:
            return None
        val = raw[key]
        parsed = safe_finite_float(val)
        if parsed is None or parsed <= 0.0:
            raise ConfigError(
                f"Config field 'test_audit.{key}' must be a finite number > 0 (or null), got {val!r}"
            )
        return parsed

    def _non_neg_float(key: str, default: float) -> float:
        if key not in raw:
            return default
        val = raw[key]
        parsed = safe_finite_float(val)
        if parsed is None or parsed < 0.0:
            raise ConfigError(
                f"Config field 'test_audit.{key}' must be a finite number >= 0, got {val!r}"
            )
        return parsed

    def _pos_int(key: str, default: int) -> int:
        if key not in raw:
            return default
        val = raw[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise ConfigError(f"Config field 'test_audit.{key}' must be an integer >= 1, got {val!r}")
        return int(val)

    baseline_path: Optional[str] = None
    if "baseline_path" in raw and raw["baseline_path"] is not None:
        baseline_path = _require_str(raw["baseline_path"], "test_audit.baseline_path")

    runner = defaults.runner
    if "runner" in raw:
        runner = _require_str(raw["runner"], "test_audit.runner").lower()
        if runner not in VALID_TEST_RUNNERS:
            raise ConfigError(
                f"Config field 'test_audit.runner' must be one of {VALID_TEST_RUNNERS}, got {raw['runner']!r}"
            )

    code_diff_test_policy = defaults.code_diff_test_policy
    if "code_diff_test_policy" in raw:
        code_diff_test_policy = _require_str(raw["code_diff_test_policy"], "test_audit.code_diff_test_policy").lower()
        if code_diff_test_policy not in VALID_CODE_DIFF_TEST_POLICIES:
            raise ConfigError(
                f"Config field 'test_audit.code_diff_test_policy' must be one of "
                f"{VALID_CODE_DIFF_TEST_POLICIES}, got {raw['code_diff_test_policy']!r}"
            )

    return TestAuditConfig(
        test_dirs=_require_str_tuple(raw["test_dirs"], "test_audit.test_dirs")
        if "test_dirs" in raw
        else defaults.test_dirs,
        unittest_pattern=_require_str(raw["unittest_pattern"], "test_audit.unittest_pattern")
        if "unittest_pattern" in raw
        else defaults.unittest_pattern,
        runner=runner,
        code_diff_test_policy=code_diff_test_policy,
        code_diff_test_exempt_globs=_require_str_tuple(
            raw["code_diff_test_exempt_globs"], "test_audit.code_diff_test_exempt_globs"
        )
        if "code_diff_test_exempt_globs" in raw
        else defaults.code_diff_test_exempt_globs,
        mutation_workers=_pos_int("mutation_workers", defaults.mutation_workers),
        max_total_seconds=_opt_pos_float("max_total_seconds"),
        max_test_seconds=_opt_pos_float("max_test_seconds"),
        top_n=_pos_int("top_n", defaults.top_n),
        check_sleep_calls=_require_bool(raw["check_sleep_calls"], "test_audit.check_sleep_calls")
        if "check_sleep_calls" in raw
        else defaults.check_sleep_calls,
        max_sleep_seconds=_non_neg_float("max_sleep_seconds", defaults.max_sleep_seconds),
        max_subprocesses_per_test=_pos_int("max_subprocesses_per_test", defaults.max_subprocesses_per_test),
        junit_xml_paths=_require_str_tuple(raw["junit_xml_paths"], "test_audit.junit_xml_paths")
        if "junit_xml_paths" in raw
        else defaults.junit_xml_paths,
        baseline_path=baseline_path,
        max_regression_pct=_non_neg_float("max_regression_pct", defaults.max_regression_pct),
        min_regression_delta_seconds=_non_neg_float(
            "min_regression_delta_seconds", defaults.min_regression_delta_seconds
        ),
        exempt_tests=_require_str_tuple(raw["exempt_tests"], "test_audit.exempt_tests")
        if "exempt_tests" in raw
        else defaults.exempt_tests,
    )


def load_config(
    repo_root: Path,
    *,
    config_path: Optional[Path] = None,
    require_config: bool = False,
) -> ProjectConfig:
    """Load and validate a repository's Rule 0 configuration (fail-closed on corrupt/unknown fields).

    When ``config_path`` is omitted and neither ``.agents/rule0.json`` nor ``.rule0.json``
    exists:
      - If ``require_config=True``, raises ``ConfigError``.
      - Otherwise returns conservative defaults scoped to ``repo_root``.
    """
    root = Path(repo_root).resolve()
    resolved_path = Path(config_path).resolve() if config_path is not None else find_config_path(root)
    if resolved_path is None:
        if require_config:
            raise ConfigError(
                f"No Rule 0 config found under {root} (expected one of {CONFIG_CANDIDATE_RELPATHS})"
            )
        return ProjectConfig(repo_name=root.name)
    if not resolved_path.is_file():
        raise ConfigError(f"Explicit Rule 0 config file does not exist: {resolved_path}")

    try:
        raw_text = resolved_path.read_text(encoding="utf-8")
        raw_doc = json.loads(raw_text, parse_constant=_reject_bad_json_constant)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to parse Rule 0 config {resolved_path}: {exc}") from exc

    doc = _require_mapping(raw_doc, "root")
    _reject_unknown_keys(doc, _KNOWN_TOP_KEYS, "root")

    schema_version = _require_str(doc.get("schema_version", "1.0"), "schema_version")
    if schema_version != "1.0":
        raise ConfigError(f"Unsupported Rule 0 config schema_version {schema_version!r}; expected '1.0'")

    repo_name = (
        _require_str(doc["repo_name"], "repo_name")
        if "repo_name" in doc
        else root.name
    )
    github_repo = (
        _require_str(doc["github_repo"], "github_repo", allow_empty=True)
        if "github_repo" in doc
        else ""
    )
    venv_candidates = (
        _require_str_tuple(doc["venv_candidates"], "venv_candidates")
        if "venv_candidates" in doc
        else DEFAULT_VENV_CANDIDATES
    )

    rule0_cfg = (
        _parse_rule0_section(_require_mapping(doc["rule0"], "rule0"))
        if "rule0" in doc
        else Rule0Config()
    )
    queue_cfg = (
        _parse_queue_section(_require_mapping(doc["queue"], "queue"))
        if "queue" in doc
        else QueueConfig()
    )
    train_cfg = (
        _parse_train_section(_require_mapping(doc["train"], "train"))
        if "train" in doc
        else TrainConfig()
    )
    worktree_cfg = (
        _parse_worktree_section(_require_mapping(doc["worktree"], "worktree"))
        if "worktree" in doc
        else WorktreeConfig()
    )
    ledger_cfg = (
        _parse_ledger_section(_require_mapping(doc["ledger"], "ledger"))
        if "ledger" in doc
        else LedgerConfig()
    )
    spec_cfg = (
        _parse_spec_section(_require_mapping(doc["spec"], "spec"))
        if "spec" in doc
        else SpecConfig()
    )
    test_audit_cfg = (
        _parse_test_audit_section(_require_mapping(doc["test_audit"], "test_audit"))
        if "test_audit" in doc
        else TestAuditConfig()
    )
    plugins_cfg = (
        _parse_plugins_section(_require_mapping(doc["plugins"], "plugins"))
        if "plugins" in doc
        else {}
    )

    return ProjectConfig(
        schema_version=schema_version,
        repo_name=repo_name,
        github_repo=github_repo,
        venv_candidates=venv_candidates,
        rule0=rule0_cfg,
        queue=queue_cfg,
        train=train_cfg,
        worktree=worktree_cfg,
        ledger=ledger_cfg,
        spec=spec_cfg,
        test_audit=test_audit_cfg,
        plugins=plugins_cfg,
        config_path=resolved_path,
    )


def is_friction_telemetry_enabled(config: Optional[ProjectConfig] = None) -> bool:
    """Return True only when opted in via config or ``RULE0_FRICTION_TELEMETRY=1``."""
    if os.environ.get("RULE0_FRICTION_TELEMETRY") == "1":
        return True
    return bool(config is not None and config.rule0.friction_telemetry)


def infer_friction_source(default: str = "manual") -> str:
    """Resolve friction event source from ``RULE0_FRICTION_SOURCE``, ``CI``, or ``default``."""
    raw = os.environ.get("RULE0_FRICTION_SOURCE", "").strip()
    if raw in VALID_FRICTION_SOURCES:
        return raw
    if os.environ.get("CI"):
        return "ci"
    return default if default in VALID_FRICTION_SOURCES else "manual"


def resolve_friction_log_path(repo_root: Path) -> Optional[Path]:
    """Resolve ``<common_gitdir>/rule0_friction.jsonl`` safely for repos and linked worktrees."""
    root = Path(repo_root)
    if not root.exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--git-common-dir"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    raw_dir = proc.stdout.strip()
    if not raw_dir:
        return None
    git_dir = Path(raw_dir)
    git_dir = git_dir.resolve() if git_dir.is_absolute() else (root / git_dir).resolve()
    if not git_dir.is_dir():
        return None
    return git_dir / FRICTION_LOG_FILENAME


def resolve_friction_branch(repo_root: Path) -> str:
    """Return current Git branch name for friction metadata, or ``'unknown'``."""
    root = Path(repo_root)
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=5.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"
    if proc.returncode != 0:
        return "unknown"
    name = proc.stdout.strip()
    return name[:128] if name else "unknown"


def _sanitize_rule_code(raw: str, *, fallback: str = "unspecified") -> str:
    cleaned = " ".join(str(raw).strip().split())
    if cleaned and _SAFE_RULE_CODE_RE.match(cleaned):
        return cleaned
    return fallback


def extract_rule_codes(
    messages: Sequence[str],
    *,
    default_code: str = "unspecified",
) -> Dict[str, int]:
    """Extract metadata-only ``[RuleCode]`` counts without retaining message bodies."""
    counts: Dict[str, int] = {}
    fallback = _sanitize_rule_code(default_code, fallback="unspecified")
    for raw_msg in messages:
        text = str(raw_msg).lstrip()
        for prefix in _FIXED_VIOLATION_PREFIXES:
            if text.startswith(prefix):
                text = text[len(prefix) :].lstrip()
                break
        match = _LEADING_CODE_TAG_RE.match(text)
        code = _sanitize_rule_code(match.group(1), fallback=fallback) if match else fallback
        counts[code] = counts.get(code, 0) + 1
    return counts


def record_friction_event(
    repo_root: Path,
    *,
    source: str,
    tool: str,
    outcome: str,
    codes: Optional[Mapping[str, int]] = None,
    messages: Optional[Sequence[str]] = None,
    default_code: str = "unspecified",
    branch: Optional[str] = None,
    config: Optional[ProjectConfig] = None,
    ts: Optional[str] = None,
) -> bool:
    """Append one metadata-only JSONL record to ``<common_gitdir>/rule0_friction.jsonl`` if opted in.

    Zero subprocess calls and zero disk I/O when disabled. Never records raw shell commands,
    file contents, source diffs, or credentials.
    """
    if not is_friction_telemetry_enabled(config):
        return False
    if source not in VALID_FRICTION_SOURCES:
        raise ValueError(f"Invalid friction source {source!r}; expected one of {VALID_FRICTION_SOURCES}")
    if tool not in VALID_FRICTION_TOOLS:
        raise ValueError(f"Invalid friction tool {tool!r}; expected one of {VALID_FRICTION_TOOLS}")
    if outcome not in VALID_FRICTION_OUTCOMES:
        raise ValueError(f"Invalid friction outcome {outcome!r}; expected one of {VALID_FRICTION_OUTCOMES}")

    log_path = resolve_friction_log_path(repo_root)
    if log_path is None:
        return False

    safe_codes: Dict[str, int] = {}
    if codes:
        for raw_k, raw_v in codes.items():
            if isinstance(raw_v, bool) or not isinstance(raw_v, int) or raw_v <= 0:
                continue
            key = _sanitize_rule_code(raw_k, fallback="unspecified")
            safe_codes[key] = safe_codes.get(key, 0) + raw_v
    if messages:
        for key, cnt in extract_rule_codes(messages, default_code=default_code).items():
            safe_codes[key] = safe_codes.get(key, 0) + cnt

    branch_name = (branch or "").strip()[:128] or resolve_friction_branch(repo_root)
    timestamp = ts.strip() if ts and ts.strip() else datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    record: Dict[str, Any] = {
        "ts": timestamp,
        "branch": branch_name,
        "source": source,
        "tool": tool,
        "outcome": outcome,
        "codes": dict(sorted(safe_codes.items())),
    }
    raw_model = os.environ.get("RULE0_MODEL", "").strip()
    if raw_model:
        record["model"] = raw_model[:128]

    line_bytes = (json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n").encode("utf-8")
    try:
        fd = os.open(str(log_path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, line_bytes)
        finally:
            os.close(fd)
    except OSError:
        return False
    return True
