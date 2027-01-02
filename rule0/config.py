"""Fail-closed per-repository configuration loader for `.agents/rule0.json` / `.rule0.json`.

Pure Python standard library (`0s` startup in hooks, Git hooks, CI, and remote sandboxes).
Dataclass models/constants live in `rule0._config_models`, Layer Gravity parsing in
`rule0._config_layer_gravity`, and friction telemetry in `rule0._config_friction`.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess  # noqa: F401 — preserved for callers/tests patching rule0.config.subprocess.run
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from rule0._config_models import (
    BundleManifestConfig as BundleManifestConfig,
    CONFIG_CANDIDATE_RELPATHS as CONFIG_CANDIDATE_RELPATHS,
    ConfigError as ConfigError,
    CrossStackRule as CrossStackRule,
    DEFAULT_AUTO_PARAM_NAMES as DEFAULT_AUTO_PARAM_NAMES,
    DEFAULT_DATA_CORRUPTION_EXCEPTIONS as DEFAULT_DATA_CORRUPTION_EXCEPTIONS,
    DEFAULT_FORBIDDEN_RUNTIME_PREFIXES as DEFAULT_FORBIDDEN_RUNTIME_PREFIXES,
    DEFAULT_MAGIC_NUMBER_EXEMPT_LITERALS as DEFAULT_MAGIC_NUMBER_EXEMPT_LITERALS,
    DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS as DEFAULT_MODULE_COVERAGE_IGNORE_GLOBS,
    DEFAULT_SKIP_DIRS as DEFAULT_SKIP_DIRS,
    DEFAULT_SPEC_SOURCE_EXTENSIONS as DEFAULT_SPEC_SOURCE_EXTENSIONS,
    DEFAULT_VENV_CANDIDATES as DEFAULT_VENV_CANDIDATES,
    DEFAULT_WATCH_PATHS as DEFAULT_WATCH_PATHS,
    FRICTION_LOG_FILENAME as FRICTION_LOG_FILENAME,
    ForbiddenImportsAboveLayerRule as ForbiddenImportsAboveLayerRule,
    ForbiddenPatternsAboveLayerRule as ForbiddenPatternsAboveLayerRule,
    KNOWN_LEDGER_KEYS as _KNOWN_LEDGER_KEYS,
    KNOWN_QUEUE_KEYS as _KNOWN_QUEUE_KEYS,
    KNOWN_RULE0_KEYS as _KNOWN_RULE0_KEYS,
    KNOWN_SCORECARD_KEYS as _KNOWN_SCORECARD_KEYS,
    KNOWN_SPEC_KEYS as _KNOWN_SPEC_KEYS,
    KNOWN_TEST_AUDIT_KEYS as _KNOWN_TEST_AUDIT_KEYS,
    KNOWN_TOP_KEYS as _KNOWN_TOP_KEYS,
    KNOWN_TRAIN_KEYS as _KNOWN_TRAIN_KEYS,
    KNOWN_WORKTREE_KEYS as _KNOWN_WORKTREE_KEYS,
    LayerComplexityRatchetRule as LayerComplexityRatchetRule,
    LayerDef as LayerDef,
    LayerGravityConfig as LayerGravityConfig,
    LedgerConfig as LedgerConfig,
    PLUGIN_NAME_RE as PLUGIN_NAME_RE,
    ProjectConfig as ProjectConfig,
    QueueConfig as QueueConfig,
    Rule0Config as Rule0Config,
    ScorecardConfig as ScorecardConfig,
    SpecConfig as SpecConfig,
    TestAuditConfig as TestAuditConfig,
    TrainConfig as TrainConfig,
    VALID_CODE_DIFF_TEST_POLICIES as VALID_CODE_DIFF_TEST_POLICIES,
    VALID_COLD_AUDIT_POLICIES as VALID_COLD_AUDIT_POLICIES,
    VALID_COLD_AUDIT_SCOPES as VALID_COLD_AUDIT_SCOPES,
    VALID_FRICTION_OUTCOMES as VALID_FRICTION_OUTCOMES,
    VALID_FRICTION_SOURCES as VALID_FRICTION_SOURCES,
    VALID_FRICTION_TOOLS as VALID_FRICTION_TOOLS,
    VALID_LAYER_PATTERN_TARGETS as VALID_LAYER_PATTERN_TARGETS,
    VALID_RATCHET_CATEGORIES as VALID_RATCHET_CATEGORIES,
    VALID_SPEC_WORKFLOW_MODES as VALID_SPEC_WORKFLOW_MODES,
    VALID_TEST_RUNNERS as VALID_TEST_RUNNERS,
    VALID_TRACKER_BACKENDS as VALID_TRACKER_BACKENDS,
    VALID_WORKER_VERIFY_MODES as VALID_WORKER_VERIFY_MODES,
    WorktreeConfig as WorktreeConfig,
    DEPRECATED_QUEUE_KEYS as _DEPRECATED_QUEUE_KEYS,
    DEPRECATED_TRAIN_KEYS as _DEPRECATED_TRAIN_KEYS,
    DEPRECATED_WORKTREE_KEYS as _DEPRECATED_WORKTREE_KEYS,
    reject_unknown_keys as _reject_unknown_keys,
    require_bool as _require_bool,
    require_float as _require_float,
    require_int as _require_int,
    require_mapping as _require_mapping,
    require_str as _require_str,
    require_str_tuple as _require_str_tuple,
    safe_finite_float as safe_finite_float,
)
from rule0._config_layer_gravity import (
    parse_layer_gravity as _parse_layer_gravity,
    parse_numeric_literal_tuple as _parse_numeric_literal_tuple,
)
from rule0._config_friction import (
    extract_rule_codes as extract_rule_codes,
    infer_friction_source as infer_friction_source,
    is_friction_telemetry_enabled as is_friction_telemetry_enabled,
    record_friction_event as record_friction_event,
    resolve_friction_branch as resolve_friction_branch,
    resolve_friction_log_path as resolve_friction_log_path,
)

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


def _parse_accepted_advice(raw: Any) -> Dict[str, str]:
    mapping = _require_mapping(raw, "rule0.accepted_advice")
    out: Dict[str, str] = {}
    for k, v in mapping.items():
        key = str(k).strip()
        if not key:
            raise ConfigError("Keys in 'rule0.accepted_advice' must be non-empty advice IDs")
        if not isinstance(v, str) or not v.strip():
            raise ConfigError(
                f"Config field 'rule0.accepted_advice.{key}' must be a non-empty rationale string, got {v!r}"
            )
        out[key] = v.strip()
    return out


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


def _parse_scorecard_section(raw: Mapping[str, Any]) -> ScorecardConfig:
    _reject_unknown_keys(raw, _KNOWN_SCORECARD_KEYS, "scorecard")
    defaults = ScorecardConfig()
    labels = (
        _require_str_tuple(raw["prod_escape_labels"], "scorecard.prod_escape_labels")
        if "prod_escape_labels" in raw
        else defaults.prod_escape_labels
    )
    deploy_pat: Optional[str] = defaults.deploy_tag_pattern
    if "deploy_tag_pattern" in raw and raw["deploy_tag_pattern"] is not None:
        deploy_pat = _require_str(raw["deploy_tag_pattern"], "scorecard.deploy_tag_pattern")
        try:
            re.compile(deploy_pat)
        except re.error as exc:
            raise ConfigError(f"Invalid regex in scorecard.deploy_tag_pattern {deploy_pat!r}: {exc}") from exc
    inc_path: Optional[str] = defaults.incident_log_path
    if "incident_log_path" in raw and raw["incident_log_path"] is not None:
        inc_path = _require_str(raw["incident_log_path"], "scorecard.incident_log_path")
    return ScorecardConfig(
        prod_escape_labels=labels,
        deploy_tag_pattern=deploy_pat,
        incident_log_path=inc_path,
    )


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





_KNOWN_BUNDLE_MANIFEST_KEYS = frozenset(
    {"name", "files", "files_symbol", "empty_inits", "empty_inits_symbol", "include_globs", "exclude_globs"}
)


def _parse_bundle_manifests(raw: Any) -> Tuple[BundleManifestConfig, ...]:
    if not isinstance(raw, list):
        raise ConfigError(f"Config field 'rule0.bundle_manifests' must be a list of objects, got {type(raw).__name__}")
    out: List[BundleManifestConfig] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(raw):
        ctx = f"rule0.bundle_manifests[{idx}]"
        if not isinstance(entry, Mapping):
            raise ConfigError(f"Config field '{ctx}' must be a JSON object, got {type(entry).__name__}")
        _reject_unknown_keys(entry, _KNOWN_BUNDLE_MANIFEST_KEYS, ctx)
        if "name" not in entry:
            raise ConfigError(f"Config field '{ctx}.name' is required")
        name = _require_str(entry["name"], f"{ctx}.name")
        if name in seen_names:
            raise ConfigError(f"Duplicate bundle manifest name in rule0.bundle_manifests: {name!r}")
        seen_names.add(name)
        files = _require_str_tuple(entry["files"], f"{ctx}.files") if "files" in entry else ()
        files_symbol = (
            _require_str(entry["files_symbol"], f"{ctx}.files_symbol")
            if entry.get("files_symbol") is not None
            else None
        )
        empty_inits = _require_str_tuple(entry["empty_inits"], f"{ctx}.empty_inits") if "empty_inits" in entry else ()
        empty_inits_symbol = (
            _require_str(entry["empty_inits_symbol"], f"{ctx}.empty_inits_symbol")
            if entry.get("empty_inits_symbol") is not None
            else None
        )
        include_globs = (
            _require_str_tuple(entry["include_globs"], f"{ctx}.include_globs") if "include_globs" in entry else ()
        )
        exclude_globs = (
            _require_str_tuple(entry["exclude_globs"], f"{ctx}.exclude_globs") if "exclude_globs" in entry else ()
        )
        if not (files or files_symbol or include_globs):
            raise ConfigError(
                f"Config field '{ctx}' ({name!r}) must specify at least one of 'files', 'files_symbol', or 'include_globs'"
            )
        out.append(
            BundleManifestConfig(
                name=name,
                files=files,
                files_symbol=files_symbol,
                empty_inits=empty_inits,
                empty_inits_symbol=empty_inits_symbol,
                include_globs=include_globs,
                exclude_globs=exclude_globs,
            )
        )
    return tuple(out)


def _parse_rule0_section(raw: Mapping[str, Any]) -> Rule0Config:
    _reject_unknown_keys(raw, _KNOWN_RULE0_KEYS, "rule0")
    defaults = Rule0Config()
    extra_mod = raw.get("extra_checks_module")
    if extra_mod is not None:
        extra_mod = _require_str(extra_mod, "rule0.extra_checks_module")
    private_pkg_prefix = raw.get("private_package_prefix")
    if private_pkg_prefix is not None:
        private_pkg_prefix = _require_str(private_pkg_prefix, "rule0.private_package_prefix")
        if any(ch.isspace() for ch in private_pkg_prefix):
            raise ConfigError(
                f"Config field 'rule0.private_package_prefix' must not contain whitespace, got {private_pkg_prefix!r}"
            )
    max_mod_lines: Optional[int] = None
    if raw.get("max_module_lines") is not None:
        max_mod_lines = _require_int(raw["max_module_lines"], "rule0.max_module_lines", minimum=50)
    max_fn_lines: Optional[int] = None
    if raw.get("max_function_lines") is not None:
        max_fn_lines = _require_int(raw["max_function_lines"], "rule0.max_function_lines", minimum=10)
    max_cc: Optional[int] = None
    if raw.get("max_cyclomatic_complexity") is not None:
        max_cc = _require_int(raw["max_cyclomatic_complexity"], "rule0.max_cyclomatic_complexity", minimum=2)
    guard_max_fn_lines: Optional[int] = None
    if raw.get("guard_max_function_lines") is not None:
        guard_max_fn_lines = _require_int(raw["guard_max_function_lines"], "rule0.guard_max_function_lines", minimum=10)
    guard_max_cc: Optional[int] = None
    if raw.get("guard_max_cyclomatic_complexity") is not None:
        guard_max_cc = _require_int(
            raw["guard_max_cyclomatic_complexity"], "rule0.guard_max_cyclomatic_complexity", minimum=2
        )
    cold_audit_scope = (
        _require_str(raw["cold_audit_scope"], "rule0.cold_audit_scope")
        if "cold_audit_scope" in raw
        else defaults.cold_audit_scope
    )
    if cold_audit_scope not in VALID_COLD_AUDIT_SCOPES:
        raise ConfigError(
            f"Config field 'rule0.cold_audit_scope' must be one of {VALID_COLD_AUDIT_SCOPES}, got {cold_audit_scope!r}"
        )
    cold_audit_policy = (
        _require_str(raw["cold_audit_policy"], "rule0.cold_audit_policy")
        if "cold_audit_policy" in raw
        else defaults.cold_audit_policy
    )
    if cold_audit_policy not in VALID_COLD_AUDIT_POLICIES:
        raise ConfigError(
            f"Config field 'rule0.cold_audit_policy' must be one of {VALID_COLD_AUDIT_POLICIES}, got {cold_audit_policy!r}"
        )
    context_cache_hit_warn_floor = (
        _require_float(
            raw["context_cache_hit_warn_floor"],
            "rule0.context_cache_hit_warn_floor",
            minimum=0.0,
            maximum=1.0,
            exclusive_minimum=True,
        )
        if "context_cache_hit_warn_floor" in raw
        else defaults.context_cache_hit_warn_floor
    )
    context_cache_hit_warm_floor = (
        _require_float(
            raw["context_cache_hit_warm_floor"],
            "rule0.context_cache_hit_warm_floor",
            minimum=0.0,
            maximum=1.0,
            exclusive_minimum=True,
        )
        if "context_cache_hit_warm_floor" in raw
        else defaults.context_cache_hit_warm_floor
    )
    if context_cache_hit_warm_floor < context_cache_hit_warn_floor:
        raise ConfigError(
            "Config field 'rule0.context_cache_hit_warm_floor' "
            f"({context_cache_hit_warm_floor}) must be >= 'rule0.context_cache_hit_warn_floor' ({context_cache_hit_warn_floor})"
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
        enforce_public_issue_author_guard=_require_bool(
            raw["enforce_public_issue_author_guard"], "rule0.enforce_public_issue_author_guard"
        )
        if "enforce_public_issue_author_guard" in raw
        else defaults.enforce_public_issue_author_guard,
        trusted_issue_authors=_require_str_tuple(raw["trusted_issue_authors"], "rule0.trusted_issue_authors")
        if "trusted_issue_authors" in raw
        else defaults.trusted_issue_authors,
        enforce_public_pr_author_guard=_require_bool(
            raw["enforce_public_pr_author_guard"], "rule0.enforce_public_pr_author_guard"
        )
        if "enforce_public_pr_author_guard" in raw
        else defaults.enforce_public_pr_author_guard,
        trusted_pr_authors=_require_str_tuple(raw["trusted_pr_authors"], "rule0.trusted_pr_authors")
        if "trusted_pr_authors" in raw
        else defaults.trusted_pr_authors,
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
        accepted_advice=_parse_accepted_advice(raw["accepted_advice"])
        if "accepted_advice" in raw
        else dict(defaults.accepted_advice),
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
        max_function_lines=max_fn_lines,
        max_cyclomatic_complexity=max_cc,
        guard_module_globs=_require_str_tuple(raw["guard_module_globs"], "rule0.guard_module_globs")
        if "guard_module_globs" in raw
        else defaults.guard_module_globs,
        guard_max_function_lines=guard_max_fn_lines,
        guard_max_cyclomatic_complexity=guard_max_cc,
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
        context_cache_hit_warn_floor=context_cache_hit_warn_floor,
        context_cache_hit_warm_floor=context_cache_hit_warm_floor,
        context_idle_ttl_minutes=_require_float(
            raw["context_idle_ttl_minutes"],
            "rule0.context_idle_ttl_minutes",
            minimum=0.0,
            maximum=1440.0,
        )
        if "context_idle_ttl_minutes" in raw
        else defaults.context_idle_ttl_minutes,
        context_cached_token_weight=_require_float(
            raw["context_cached_token_weight"],
            "rule0.context_cached_token_weight",
            minimum=0.0,
            maximum=1.0,
        )
        if "context_cached_token_weight" in raw
        else defaults.context_cached_token_weight,
        context_advisory_cooldown_turns=_require_int(
            raw["context_advisory_cooldown_turns"], "rule0.context_advisory_cooldown_turns", minimum=0
        )
        if "context_advisory_cooldown_turns" in raw
        else defaults.context_advisory_cooldown_turns,
        cold_audit_scope=cold_audit_scope,
        cold_audit_min_changed_lines=_require_int(
            raw["cold_audit_min_changed_lines"], "rule0.cold_audit_min_changed_lines", minimum=0
        )
        if "cold_audit_min_changed_lines" in raw
        else defaults.cold_audit_min_changed_lines,
        cold_audit_policy=cold_audit_policy,
        cold_audit_min_prod_loc=_require_int(
            raw["cold_audit_min_prod_loc"], "rule0.cold_audit_min_prod_loc", minimum=1
        )
        if "cold_audit_min_prod_loc" in raw
        else defaults.cold_audit_min_prod_loc,
        cold_audit_trigger_globs=_require_str_tuple(
            raw["cold_audit_trigger_globs"], "rule0.cold_audit_trigger_globs"
        )
        if "cold_audit_trigger_globs" in raw
        else defaults.cold_audit_trigger_globs,
        check_unsafe_path_strip=_require_bool(
            raw["check_unsafe_path_strip"], "rule0.check_unsafe_path_strip"
        )
        if "check_unsafe_path_strip" in raw
        else defaults.check_unsafe_path_strip,
        check_signal_handler_base_exception=_require_bool(
            raw["check_signal_handler_base_exception"], "rule0.check_signal_handler_base_exception"
        )
        if "check_signal_handler_base_exception" in raw
        else defaults.check_signal_handler_base_exception,
        check_workflow_version_pins=_require_bool(
            raw["check_workflow_version_pins"], "rule0.check_workflow_version_pins"
        )
        if "check_workflow_version_pins" in raw
        else defaults.check_workflow_version_pins,
        private_package_prefix=private_pkg_prefix,
        forbid_public_pypi_publish=_require_bool(
            raw["forbid_public_pypi_publish"], "rule0.forbid_public_pypi_publish"
        )
        if "forbid_public_pypi_publish" in raw
        else defaults.forbid_public_pypi_publish,
        check_package_import_closure=_require_bool(
            raw["check_package_import_closure"], "rule0.check_package_import_closure"
        )
        if "check_package_import_closure" in raw
        else defaults.check_package_import_closure,
        bundle_manifests=_parse_bundle_manifests(raw["bundle_manifests"])
        if "bundle_manifests" in raw
        else defaults.bundle_manifests,
        pre_read_hook=_require_bool(raw["pre_read_hook"], "rule0.pre_read_hook")
        if "pre_read_hook" in raw
        else defaults.pre_read_hook,
        check_java_guard=_require_bool(raw["check_java_guard"], "rule0.check_java_guard")
        if "check_java_guard" in raw
        else defaults.check_java_guard,
        layer_gravity=_parse_layer_gravity(raw["layer_gravity"])
        if raw.get("layer_gravity") is not None
        else defaults.layer_gravity,
    )


def _parse_queue_section(raw: Mapping[str, Any]) -> QueueConfig:
    _reject_unknown_keys(raw, _KNOWN_QUEUE_KEYS, "queue")
    defaults = QueueConfig()
    tracker_backend = (
        _require_str(raw["tracker_backend"], "queue.tracker_backend")
        if "tracker_backend" in raw
        else defaults.tracker_backend
    )
    if tracker_backend not in VALID_TRACKER_BACKENDS:
        raise ConfigError(
            f"Config field 'queue.tracker_backend' must be one of {VALID_TRACKER_BACKENDS}, got {tracker_backend!r}"
        )
    extra = {k: raw[k] for k in sorted(raw) if k in _DEPRECATED_QUEUE_KEYS}
    return QueueConfig(
        integration_branch=_require_str(raw["integration_branch"], "queue.integration_branch")
        if "integration_branch" in raw
        else defaults.integration_branch,
        tracker_backend=tracker_backend,
        enforce_issue_claim_on_push=_require_bool(
            raw["enforce_issue_claim_on_push"], "queue.enforce_issue_claim_on_push"
        )
        if "enforce_issue_claim_on_push" in raw
        else defaults.enforce_issue_claim_on_push,
        extra=extra,
    )


def _parse_train_section(raw: Mapping[str, Any]) -> TrainConfig:
    _reject_unknown_keys(raw, _KNOWN_TRAIN_KEYS, "train")
    defaults = TrainConfig()
    worker_verify_mode = (
        _require_str(raw["worker_verify_mode"], "train.worker_verify_mode")
        if "worker_verify_mode" in raw
        else defaults.worker_verify_mode
    )
    if worker_verify_mode not in VALID_WORKER_VERIFY_MODES:
        raise ConfigError(
            f"Config field 'train.worker_verify_mode' must be one of {VALID_WORKER_VERIFY_MODES}, got {worker_verify_mode!r}"
        )
    extra = {k: raw[k] for k in sorted(raw) if k in _DEPRECATED_TRAIN_KEYS}
    return TrainConfig(
        base_branch=_require_str(raw["base_branch"], "train.base_branch")
        if "base_branch" in raw
        else defaults.base_branch,
        worker_verify_mode=worker_verify_mode,
        extra=extra,
    )


def _parse_worktree_section(raw: Mapping[str, Any]) -> WorktreeConfig:
    _reject_unknown_keys(raw, _KNOWN_WORKTREE_KEYS, "worktree")
    defaults = WorktreeConfig()
    default_branch: Optional[str] = None
    if raw.get("default_branch") is not None:
        raw_br = _require_str(raw["default_branch"], "worktree.default_branch")
        clean_br = raw_br.removeprefix("origin/").removeprefix("refs/heads/").strip()
        if not clean_br:
            raise ConfigError(
                f"Config field 'worktree.default_branch' must contain a non-empty branch name, got {raw_br!r}"
            )
        default_branch = clean_br
    extra = {k: raw[k] for k in sorted(raw) if k in _DEPRECATED_WORKTREE_KEYS}
    return WorktreeConfig(
        protected_branches=_require_str_tuple(raw["protected_branches"], "worktree.protected_branches")
        if "protected_branches" in raw
        else defaults.protected_branches,
        default_branch=default_branch,
        extra=extra,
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
    plugins_cfg = (
        _parse_plugins_section(_require_mapping(doc["plugins"], "plugins"))
        if "plugins" in doc
        else {}
    )
    pu_overlay = plugins_cfg.get("poweruser") if isinstance(plugins_cfg.get("poweruser"), dict) else {}

    def _merge_poweruser_section(sec_name: str, known_keys: frozenset[str]) -> Dict[str, Any]:
        merged: Dict[str, Any] = {}
        if sec_name in doc:
            merged.update(_require_mapping(doc[sec_name], sec_name))
        raw_sub = pu_overlay.get(sec_name)
        if isinstance(raw_sub, Mapping):
            for k, v in raw_sub.items():
                if k in known_keys:
                    merged[k] = v
        return merged

    queue_merged = _merge_poweruser_section("queue", _KNOWN_QUEUE_KEYS)
    train_merged = _merge_poweruser_section("train", _KNOWN_TRAIN_KEYS)
    worktree_merged = _merge_poweruser_section("worktree", _KNOWN_WORKTREE_KEYS)

    queue_cfg = _parse_queue_section(queue_merged) if queue_merged else QueueConfig()
    train_cfg = _parse_train_section(train_merged) if train_merged else TrainConfig()
    worktree_cfg = _parse_worktree_section(worktree_merged) if worktree_merged else WorktreeConfig()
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
    scorecard_cfg = (
        _parse_scorecard_section(_require_mapping(doc["scorecard"], "scorecard"))
        if "scorecard" in doc
        else ScorecardConfig()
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
        scorecard=scorecard_cfg,
        plugins=plugins_cfg,
        config_path=resolved_path,
    )


def build_canonical_git_diff_cmd(
    repo_root: Path,
    diff_args: Sequence[str],
    *,
    allow_renames: bool = False,
) -> List[str]:
    """Build a canonical `git diff` argv immune to user `diff.*` / `core.quotepath` overrides."""
    extra = [str(a) for a in diff_args]
    cmd: List[str] = [
        "git",
        "-C",
        str(repo_root),
        "-c",
        "core.quotepath=false",
        "-c",
        "color.ui=false",
        "-c",
        "color.diff=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
    ]
    if not allow_renames:
        cmd.extend(["-c", "diff.renames=false"])
    cmd.append("diff")
    if "--no-color" not in extra:
        cmd.append("--no-color")
    if "--no-ext-diff" not in extra:
        cmd.append("--no-ext-diff")
    if not allow_renames and "--no-renames" not in extra:
        cmd.append("--no-renames")
    cmd.extend(extra)
    return cmd


GIT_EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
GIT_EMPTY_TREE_SHA256 = "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321"
GIT_EMPTY_TREE_SHAS: Tuple[str, ...] = (GIT_EMPTY_TREE_SHA, GIT_EMPTY_TREE_SHA256)


def resolve_git_head_or_empty_tree(repo_root: Path) -> str:
    """Return ``HEAD`` when commits exist, or the repo's empty-tree SHA strictly on an unborn-HEAD repo.

    Returns ``HEAD`` for non-git directories, detached/corrupt ``HEAD``, or broken refs so callers fail closed.
    """
    try:
        head_proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if head_proc.returncode == 0:
            return "HEAD"
        wt_proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if wt_proc.returncode != 0 or wt_proc.stdout.strip() != "true":
            return "HEAD"
        # Require a valid symbolic branch ref (`refs/heads/...`) whose branch ref truly does not
        # exist yet (exit code 1), rejecting detached/corrupt HEAD or corrupt ref/object states.
        sym_proc = subprocess.run(
            ["git", "-C", str(repo_root), "symbolic-ref", "--quiet", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        sym_ref = sym_proc.stdout.strip()
        if sym_proc.returncode != 0 or not sym_ref.startswith("refs/heads/"):
            return "HEAD"
        ref_proc = subprocess.run(
            ["git", "-C", str(repo_root), "show-ref", "--verify", "--quiet", sym_ref],
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        if ref_proc.returncode != 1:
            return "HEAD"
        empty_proc = subprocess.run(
            ["git", "-C", str(repo_root), "hash-object", "-t", "tree", "--stdin"],
            input="",
            capture_output=True,
            text=True,
            check=False,
            timeout=10.0,
        )
        empty_sha = empty_proc.stdout.strip()
        if empty_proc.returncode == 0 and empty_sha in GIT_EMPTY_TREE_SHAS:
            return empty_sha
    except (OSError, subprocess.TimeoutExpired):
        return "HEAD"
    return "HEAD"
