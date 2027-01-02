"""Fail-closed per-repository configuration loader for `.agents/rule0.json` / `.rule0.json`.

Pure Python standard library (`0s` startup in hooks, Git hooks, CI, and remote sandboxes).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from pathlib import Path
import re
from typing import Any, Dict, Mapping, Optional, Tuple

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

DEFAULT_GUARD_MODULE_GLOBS: Tuple[str, ...] = (
    "scripts/rule0_*checks*.py",
    "scripts/*_guard*.py",
)

VALID_RATCHET_CATEGORIES: Tuple[str, ...] = (
    "broad_except",
    "silent_swallower",
    "auto_default",
    "private_import",
    "hardcoded_path",
    "runtime_airgap",
    "subprocess_timeout",
    "unsafe_path_strip",
    "signal_handler_base_exception",
    "function_complexity",
)

DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS: Tuple[str, ...] = ("**/__init__.py",)
DEFAULT_SPEC_SOURCE_EXTENSIONS: Tuple[str, ...] = (".py",)
VALID_TRACKER_BACKENDS: Tuple[str, ...] = ("github", "local", "custom")
VALID_SPEC_WORKFLOW_MODES: Tuple[str, ...] = ("iterative", "spec_first")
VALID_COLD_AUDIT_SCOPES: Tuple[str, ...] = ("every_diff", "default_branch_and_train")
VALID_COLD_AUDIT_POLICIES: Tuple[str, ...] = ("off", "advise", "enforce")
VALID_WORKER_VERIFY_MODES: Tuple[str, ...] = ("full", "targeted")

FRICTION_LOG_FILENAME = "rule0_friction.jsonl"
VALID_FRICTION_SOURCES: Tuple[str, ...] = ("pre_tool_use", "stop", "pre_commit", "pre_push", "ci", "manual", "cold_audit")
VALID_FRICTION_TOOLS: Tuple[str, ...] = ("guard", "spec", "test_audit", "review_pack", "cold_audit")
VALID_FRICTION_OUTCOMES: Tuple[str, ...] = ("pass", "block", "fail", "advisory")
SAFE_RULE_CODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,30}(?: [A-Za-z][A-Za-z0-9_-]{0,32}){0,3}$")
PLUGIN_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,48}$")
LEADING_CODE_TAG_RE = re.compile(r"^\[([A-Za-z][A-Za-z0-9_ -]{1,40})\]")
FIXED_VIOLATION_PREFIXES: Tuple[str, ...] = (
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


def require_str(raw: Any, field_name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(raw, str):
        raise ConfigError(f"Config field {field_name!r} must be a string, got {type(raw).__name__}")
    val = raw.strip()
    if not allow_empty and not val:
        raise ConfigError(f"Config field {field_name!r} must be a non-empty string")
    return val


def require_bool(raw: Any, field_name: str) -> bool:
    if not isinstance(raw, bool):
        raise ConfigError(f"Config field {field_name!r} must be a boolean, got {type(raw).__name__}")
    return raw


def require_int(raw: Any, field_name: str, *, minimum: int = 1) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ConfigError(f"Config field {field_name!r} must be an integer, got {type(raw).__name__}")
    if raw < minimum:
        raise ConfigError(f"Config field {field_name!r} must be >= {minimum}, got {raw}")
    return raw


def require_float(
    raw: Any,
    field_name: str,
    *,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
    exclusive_minimum: bool = False,
) -> float:
    num = safe_finite_float(raw)
    if num is None:
        raise ConfigError(f"Config field {field_name!r} must be a finite number, got {raw!r}")
    if minimum is not None:
        if exclusive_minimum:
            if num <= minimum:
                raise ConfigError(f"Config field {field_name!r} must be > {minimum}, got {raw}")
        elif num < minimum:
            raise ConfigError(f"Config field {field_name!r} must be >= {minimum}, got {raw}")
    if maximum is not None and num > maximum:
        raise ConfigError(f"Config field {field_name!r} must be <= {maximum}, got {raw}")
    return num


def require_str_tuple(raw: Any, field_name: str) -> Tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) and item.strip() for item in raw):
        raise ConfigError(f"Config field {field_name!r} must be a list of non-empty strings")
    return tuple(item.strip() for item in raw)


def require_mapping(raw: Any, field_name: str) -> Mapping[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigError(f"Config field {field_name!r} must be a JSON object, got {type(raw).__name__}")
    return raw


LAYER_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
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
class BundleManifestConfig:
    """Declarative curated tarball/zip bundle manifest for static import-closure auditing (`#364`)."""

    name: str
    files: Tuple[str, ...] = ()
    files_symbol: Optional[str] = None
    empty_inits: Tuple[str, ...] = ()
    empty_inits_symbol: Optional[str] = None
    include_globs: Tuple[str, ...] = ()
    exclude_globs: Tuple[str, ...] = ()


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
    enforce_public_issue_author_guard: bool = True
    trusted_issue_authors: Tuple[str, ...] = ()
    enforce_public_pr_author_guard: bool = True
    trusted_pr_authors: Tuple[str, ...] = ()
    use_ast_cache: bool = True
    extra_checks_module: Optional[str] = None
    plugin_modules: Tuple[str, ...] = ()
    extra_check_commands: Tuple[Tuple[str, ...], ...] = ()
    extra_check_command_timeout_seconds: int = 60
    required_governance_files: Tuple[str, ...] = ()
    domain_probes_doc: str = "docs/agents/DOMAIN_PROBES.md"
    locked_clean_paths: Tuple[str, ...] = ()
    ratchet_caps: Dict[str, int] = field(default_factory=dict)
    accepted_advice: Dict[str, str] = field(default_factory=dict)
    mutating_release_patterns: Tuple[str, ...] = ()
    full_sweep_patterns: Tuple[str, ...] = ()
    check_subprocess_timeout: bool = False
    max_module_lines: Optional[int] = None
    max_function_lines: Optional[int] = None
    max_cyclomatic_complexity: Optional[int] = None
    guard_module_globs: Tuple[str, ...] = DEFAULT_GUARD_MODULE_GLOBS
    guard_max_function_lines: Optional[int] = None
    guard_max_cyclomatic_complexity: Optional[int] = None
    friction_telemetry: bool = False
    friction_thrash_threshold: int = 5
    friction_thrash_window_minutes: int = 15
    context_compact_hint_tokens: int = 200000
    context_cold_reload_hint_min_count: int = 3
    context_cache_hit_warn_floor: float = 0.60
    context_cache_hit_warm_floor: float = 0.90
    context_idle_ttl_minutes: float = 10.0
    context_cached_token_weight: float = 0.10
    context_advisory_cooldown_turns: int = 5
    cold_audit_scope: str = "every_diff"
    cold_audit_min_changed_lines: int = 0
    cold_audit_policy: str = "off"
    cold_audit_min_prod_loc: int = 200
    cold_audit_trigger_globs: Tuple[str, ...] = ()
    check_unsafe_path_strip: bool = False
    check_signal_handler_base_exception: bool = False
    check_workflow_version_pins: bool = False
    private_package_prefix: Optional[str] = None
    forbid_public_pypi_publish: bool = False
    check_package_import_closure: bool = False
    bundle_manifests: Tuple[BundleManifestConfig, ...] = ()
    pre_read_hook: bool = False
    check_java_guard: bool = False
    layer_gravity: Optional[LayerGravityConfig] = None


DEPRECATED_QUEUE_DEFAULTS: Dict[str, Any] = {
    "area_labels": {},
    "seam_files": (),
    "needed_context_choices": ("local_data", "gpu", "cloud_infra", "decision"),
    "bootstrap_commands": {},
    "drift_cap_prs": 15,
    "local_queue_relpath": ".agents/local_queue.jsonl",
    "tracker_module": None,
}
DEPRECATED_TRAIN_DEFAULTS: Dict[str, Any] = {
    "drift_cap_prs": 15,
    "compileall_targets": ("src", "scripts"),
    "pytest_extra_args": (),
    "pytest_env": {},
    "xdist_workers": 0,
    "guard_script": None,
    "queue_script": None,
    "test_command": None,
    "extra_validation_commands": (),
    "pr_refspec_template": "pull/{pr}/head",
}
DEPRECATED_WORKTREE_DEFAULTS: Dict[str, Any] = {
    "safe_sandbox_entries": ("data", ".pytest_cache", ".env.local", "__pycache__"),
    "sandbox_marker_paths": (".env.local", "data/dev"),
    "reparse_unlink_relpaths": (),
    "build_purge_relpaths": (),
    "pre_clean_command": None,
    "extra_orphan_roots": (),
    "harness_state_dir": None,
    "env_summary_keys": (),
    "bootstrap_hint_posix": "",
    "bootstrap_hint_windows": "",
    "remote_sandbox_env_marker": None,
    "remote_sandbox_escalation_note": "",
    "auto_sync_fresh_worktree": False,
}


@dataclass(frozen=True)
class QueueConfig:
    """Core issue-claim & integration-branch subset (`#286`); full Level-3 queue config lives in `rule0-poweruser`."""

    integration_branch: str = "integrate/train"
    tracker_backend: str = "github"
    enforce_issue_claim_on_push: bool = False
    extra: Dict[str, Any] = field(default_factory=dict)

    def __getattr__(self, name: str) -> Any:
        if name in DEPRECATED_QUEUE_DEFAULTS:
            if name in self.extra:
                return self.extra[name]
            default = DEPRECATED_QUEUE_DEFAULTS[name]
            return dict(default) if isinstance(default, dict) else default
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")


@dataclass(frozen=True)
class TrainConfig:
    """Core integration-train branch & worker verify mode (`#286`); full Level-3 train config lives in `rule0-poweruser`."""

    base_branch: str = "integrate/train"
    worker_verify_mode: str = "full"
    extra: Dict[str, Any] = field(default_factory=dict)

    def __getattr__(self, name: str) -> Any:
        if name in DEPRECATED_TRAIN_DEFAULTS:
            if name in self.extra:
                return self.extra[name]
            default = DEPRECATED_TRAIN_DEFAULTS[name]
            return dict(default) if isinstance(default, dict) else default
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")


@dataclass(frozen=True)
class WorktreeConfig:
    """Core protected/default branch settings (`#286`); full Level-3 worktree config lives in `rule0-poweruser`."""

    protected_branches: Tuple[str, ...] = ("main",)
    default_branch: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def __getattr__(self, name: str) -> Any:
        if name in DEPRECATED_WORKTREE_DEFAULTS:
            if name in self.extra:
                return self.extra[name]
            default = DEPRECATED_WORKTREE_DEFAULTS[name]
            return dict(default) if isinstance(default, dict) else default
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")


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
class ScorecardConfig:
    """Declarative S5 production-escape observability settings (`scorecard` section)."""

    prod_escape_labels: Tuple[str, ...] = ("escape:prod",)
    deploy_tag_pattern: Optional[str] = None
    incident_log_path: Optional[str] = ".agents/prod_incidents.jsonl"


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
    scorecard: ScorecardConfig = field(default_factory=ScorecardConfig)
    plugins: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    config_path: Optional[Path] = None


KNOWN_TOP_KEYS = frozenset(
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
        "scorecard",
        "plugins",
    }
)
KNOWN_RULE0_KEYS = frozenset(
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
        "enforce_public_issue_author_guard",
        "trusted_issue_authors",
        "enforce_public_pr_author_guard",
        "trusted_pr_authors",
        "use_ast_cache",
        "extra_checks_module",
        "plugin_modules",
        "extra_check_commands",
        "extra_check_command_timeout_seconds",
        "required_governance_files",
        "domain_probes_doc",
        "locked_clean_paths",
        "ratchet_caps",
        "accepted_advice",
        "mutating_release_patterns",
        "full_sweep_patterns",
        "check_subprocess_timeout",
        "max_module_lines",
        "max_function_lines",
        "max_cyclomatic_complexity",
        "guard_module_globs",
        "guard_max_function_lines",
        "guard_max_cyclomatic_complexity",
        "friction_telemetry",
        "friction_thrash_threshold",
        "friction_thrash_window_minutes",
        "context_compact_hint_tokens",
        "context_cold_reload_hint_min_count",
        "context_cache_hit_warn_floor",
        "context_cache_hit_warm_floor",
        "context_idle_ttl_minutes",
        "context_cached_token_weight",
        "context_advisory_cooldown_turns",
        "cold_audit_scope",
        "cold_audit_min_changed_lines",
        "cold_audit_policy",
        "cold_audit_min_prod_loc",
        "cold_audit_trigger_globs",
        "check_unsafe_path_strip",
        "check_signal_handler_base_exception",
        "check_workflow_version_pins",
        "private_package_prefix",
        "forbid_public_pypi_publish",
        "check_package_import_closure",
        "bundle_manifests",
        "pre_read_hook",
        "check_java_guard",
        "layer_gravity",
    }
)
CORE_QUEUE_KEYS = frozenset({"integration_branch", "tracker_backend", "enforce_issue_claim_on_push"})
DEPRECATED_QUEUE_KEYS = frozenset(
    {
        "area_labels",
        "seam_files",
        "needed_context_choices",
        "bootstrap_commands",
        "drift_cap_prs",
        "local_queue_relpath",
        "tracker_module",
    }
)
KNOWN_QUEUE_KEYS = CORE_QUEUE_KEYS | DEPRECATED_QUEUE_KEYS

CORE_TRAIN_KEYS = frozenset({"base_branch", "worker_verify_mode"})
DEPRECATED_TRAIN_KEYS = frozenset(
    {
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
    }
)
KNOWN_TRAIN_KEYS = CORE_TRAIN_KEYS | DEPRECATED_TRAIN_KEYS

CORE_WORKTREE_KEYS = frozenset({"protected_branches", "default_branch"})
DEPRECATED_WORKTREE_KEYS = frozenset(
    {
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
    }
)
KNOWN_WORKTREE_KEYS = CORE_WORKTREE_KEYS | DEPRECATED_WORKTREE_KEYS
KNOWN_LEDGER_KEYS = frozenset(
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
KNOWN_SPEC_KEYS = frozenset(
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
KNOWN_TEST_AUDIT_KEYS = frozenset(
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


KNOWN_SCORECARD_KEYS = frozenset(
    {
        "prod_escape_labels",
        "deploy_tag_pattern",
        "incident_log_path",
    }
)


def reject_unknown_keys(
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

