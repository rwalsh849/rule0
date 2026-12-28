"""Pure-stdlib `Rule0Plugin` extension protocol, deterministic discovery, and hook dispatch (`DEC-021`).

Provides a zero-dependency extension seam inside `config_core` so optional methodology
packages (such as a standalone `sdid` package) can plug into `rule0` checks, diff audits,
`PreToolUse` hooks, `--advise`, diff micro-mutation test discovery, `rule0 verify`,
`rule0 review-pack` pillars, and subprocess spec CLI resolution without `rule0` core
statically importing them.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import inspect
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from rule0.config import PLUGIN_NAME_RE, ProjectConfig, load_config

PLUGIN_ENTRY_POINT_GROUP = "rule0.plugins"

__all__ = [
    "PLUGIN_ENTRY_POINT_GROUP",
    "PLUGIN_NAME_RE",
    "PluginLoadError",
    "Rule0Plugin",
    "clear_builtin_plugin_factories",
    "get_plugin_cache_fingerprint",
    "load_plugins",
    "register_builtin_plugin_factory",
    "resolve_plugin_spec_cli",
    "run_plugin_advise",
    "run_plugin_assurance_brief",
    "run_plugin_checks",
    "run_plugin_cold_audit_triggers",
    "run_plugin_diff_checks",
    "run_plugin_mutation_tests",
    "run_plugin_pre_tool_use",
    "run_plugin_read_tool_use",
    "run_plugin_review_pack",
    "run_plugin_verify",
    "unregister_builtin_plugin_factory",
]


class PluginLoadError(RuntimeError):
    """Raised fail-closed when a Rule 0 plugin violates CONTRACT-001 or fails to load."""


class Rule0Plugin:
    """Base protocol for pure-stdlib Rule 0 extension plugins (`DEC-021`).

    Subclasses MUST set a unique lowercase ``name`` matching ``PLUGIN_NAME_RE``
    (``^[a-z][a-z0-9_-]{0,48}$``) and override only the hooks they participate in.
    """

    name: str = ""

    def on_check(
        self,
        repo_root: Path,
        config: ProjectConfig,
        *,
        use_cache: bool = True,
    ) -> List[str]:
        return []

    def on_check_diff(
        self,
        repo_root: Path,
        config: ProjectConfig,
        *,
        staged: bool,
        base_ref: Optional[str],
        resolved_base: Optional[str],
        diff_files: Sequence[str],
        diff_entries: Sequence[Tuple[str, str]],
        pr_body: Optional[str] = None,
        pr_title: Optional[str] = None,
        use_cache: bool = True,
    ) -> List[str]:
        return []

    def on_pre_tool_use(
        self,
        repo_root: Path,
        config: ProjectConfig,
        payload: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        return None

    def on_read_tool_use(
        self,
        repo_root: Path,
        config: ProjectConfig,
        payload: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        """Optional strictly non-blocking read-tool PreToolUse observation seam (`#310`)."""
        return None

    def on_advise(
        self,
        repo_root: Path,
        config: ProjectConfig,
    ) -> List[Dict[str, Any]]:
        return []

    def on_discover_mutation_tests(
        self,
        repo_root: Path,
        config: ProjectConfig,
        changed_files: Sequence[str],
    ) -> List[str]:
        return []

    def on_verify(
        self,
        repo_root: Path,
        config: ProjectConfig,
        *,
        staged: bool,
        base_ref: Optional[str],
        use_cache: bool = True,
    ) -> Optional[Dict[str, Any]]:
        return None

    def on_review_pack(
        self,
        repo_root: Path,
        config: ProjectConfig,
        context: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        return None

    def on_assurance_brief(
        self,
        repo_root: Path,
        config: ProjectConfig,
        *,
        redaction_level: str = "public",
        allow_dirty: bool = False,
        forbid_terms: Sequence[str] = (),
    ) -> Optional[Dict[str, Any]]:
        return None

    def on_scorecard(
        self,
        repo_root: Path,
        config: ProjectConfig,
        context: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        return None

    def on_cold_audit_triggers(
        self,
        repo_root: Path,
        config: ProjectConfig,
        context: Mapping[str, Any],
    ) -> List[str]:
        return []

    def resolve_spec_cli(
        self,
        repo_root: Path,
        config: ProjectConfig,
    ) -> Optional[Tuple[str, ...]]:
        return None


PluginFactory = Callable[..., Rule0Plugin]
_BUILTIN_PLUGIN_FACTORIES: Dict[str, PluginFactory] = {}
_SIBLING_TRANSITION_PLUGINS: Tuple[Tuple[str, str], ...] = ()


def _validate_plugin_name(name: Any, *, source: str) -> str:
    if not isinstance(name, str) or not PLUGIN_NAME_RE.fullmatch(name):
        raise PluginLoadError(
            f"[Rule0Plugin] Invalid plugin name {name!r} from {source}; "
            f"must match {PLUGIN_NAME_RE.pattern}"
        )
    return name


def register_builtin_plugin_factory(name: str, factory: PluginFactory) -> None:
    """Register an in-process built-in plugin factory (shadowable by external plugins)."""
    clean_name = _validate_plugin_name(name, source="register_builtin_plugin_factory")
    if not callable(factory):
        raise PluginLoadError(f"[Rule0Plugin] Built-in factory for {clean_name!r} must be callable")
    _BUILTIN_PLUGIN_FACTORIES[clean_name] = factory


def unregister_builtin_plugin_factory(name: str) -> None:
    """Remove a previously registered in-process built-in plugin factory."""
    _BUILTIN_PLUGIN_FACTORIES.pop(name, None)


def clear_builtin_plugin_factories() -> None:
    """Clear all in-process built-in plugin factories (primarily for hermetic tests)."""
    _BUILTIN_PLUGIN_FACTORIES.clear()


def get_plugin_cache_fingerprint(config: ProjectConfig) -> Dict[str, Any]:
    """Return a deterministic metadata-only fingerprint of installed/registered plugins for pass-cache keys."""
    ep_versions: Dict[str, str] = {}
    try:
        eps = importlib.metadata.entry_points(group=PLUGIN_ENTRY_POINT_GROUP)
    except (OSError, ValueError, ImportError):
        eps = ()
    for ep in eps:
        dist = getattr(ep, "dist", None)
        if dist is not None:
            ep_versions[str(ep.name)] = f"{dist.name}=={dist.version}"
        else:
            ep_versions[str(ep.name)] = str(getattr(ep, "value", ""))

    companion_versions: Dict[str, Optional[str]] = {}
    for pkg_name in ("rule0-sdid", "rule0-poweruser"):
        try:
            companion_versions[pkg_name] = importlib.metadata.version(pkg_name)
        except importlib.metadata.PackageNotFoundError:
            companion_versions[pkg_name] = None

    builtin_sig = {
        name: f"{getattr(fac, '__module__', '')}.{getattr(fac, '__qualname__', '')}@{id(fac)}"
        for name, fac in sorted(_BUILTIN_PLUGIN_FACTORIES.items())
    }
    return {
        "entry_points": dict(sorted(ep_versions.items())),
        "companions": companion_versions,
        "builtins": builtin_sig,
        "plugin_modules": list(config.rule0.plugin_modules),
    }


def _resolve_confined_plugin_path(repo_root: Path, rel_module_path: str) -> Path:
    if not isinstance(rel_module_path, str) or not rel_module_path.strip() or "\x00" in rel_module_path:
        raise PluginLoadError(
            f"[Rule0Plugin] rule0.plugin_modules entry must be a non-empty NUL-free path, got {rel_module_path!r}"
        )
    cleaned = rel_module_path.strip()
    raw_path = Path(cleaned)
    if raw_path.is_absolute():
        raise PluginLoadError(
            f"[Rule0Plugin] rule0.plugin_modules entry {cleaned!r} must be repo-relative, not absolute (CONTRACT-001)"
        )
    root = Path(repo_root).resolve()
    target = (root / raw_path).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise PluginLoadError(
            f"[Rule0Plugin] rule0.plugin_modules path {cleaned!r} escapes repository root {root} (CONTRACT-001)"
        ) from exc
    if not target.is_file():
        raise PluginLoadError(
            f"[Rule0Plugin] rule0.plugin_modules file does not exist: {cleaned!r}"
        )
    return target


def _invoke_plugin_factory(
    factory: Any,
    repo_root: Path,
    config: ProjectConfig,
    *,
    source: str,
) -> Rule0Plugin:
    if not callable(factory):
        raise PluginLoadError(f"[Rule0Plugin] Plugin factory from {source} is not callable")
    try:
        sig = inspect.signature(factory)
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    except (TypeError, ValueError):
        positional = []
        has_varargs = True

    try:
        if has_varargs or len(positional) >= 2:
            plugin = factory(repo_root, config)
        elif len(positional) == 1:
            plugin = factory(repo_root)
        else:
            plugin = factory()
    except PluginLoadError:
        raise
    except (OSError, ImportError, SyntaxError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        raise PluginLoadError(f"[Rule0Plugin] Factory from {source} raised {type(exc).__name__}: {exc}") from exc

    if not isinstance(plugin, Rule0Plugin):
        raise PluginLoadError(
            f"[Rule0Plugin] Factory from {source} must return a Rule0Plugin instance, "
            f"got {type(plugin).__name__}"
        )
    _validate_plugin_name(getattr(plugin, "name", None), source=source)
    return plugin


def _load_plugin_from_file(
    module_path: Path,
    repo_root: Path,
    config: ProjectConfig,
    *,
    source: str,
    module_alias: str,
) -> Rule0Plugin:
    spec = importlib.util.spec_from_file_location(module_alias, module_path)
    if spec is None or spec.loader is None:
        raise PluginLoadError(f"[Rule0Plugin] Unable to load plugin module from {source}")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except (OSError, ImportError, SyntaxError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
        raise PluginLoadError(
            f"[Rule0Plugin] Failed executing plugin module {source}: {type(exc).__name__}: {exc}"
        ) from exc
    factory = getattr(mod, "create_plugin", None)
    if not callable(factory):
        raise PluginLoadError(
            f"[Rule0Plugin] Plugin module {source} must expose callable `create_plugin(repo_root, config)`"
        )
    return _invoke_plugin_factory(factory, repo_root, config, source=source)


def _iter_entry_points(
    entry_points_override: Optional[Iterable[Any]] = None,
) -> List[Any]:
    if entry_points_override is not None:
        eps = list(entry_points_override)
    else:
        eps = list(importlib.metadata.entry_points(group=PLUGIN_ENTRY_POINT_GROUP))
    return sorted(eps, key=lambda ep: (str(getattr(ep, "name", "")), str(getattr(ep, "value", ""))))


def load_plugins(
    repo_root: Path,
    config: Optional[ProjectConfig] = None,
    *,
    include_builtins: bool = True,
    include_entry_points: bool = True,
    entry_points_override: Optional[Iterable[Any]] = None,
) -> Tuple[Rule0Plugin, ...]:
    """Discover and instantiate all configured Rule 0 plugins deterministically and fail-closed.

    Discovery precedence:
      1. Installed ``rule0.plugins`` entry points (sorted by name) and repo-confined
         ``rule0.plugin_modules`` (in declared order). Duplicate plugin names across
         external sources fail closed with ``PluginLoadError``.
      2. Built-in registered factories and transitional sibling plugins (shadowed cleanly
         if an external plugin already provides the same ``name``).
    """
    root = Path(repo_root).resolve()
    cfg = config if config is not None else load_config(root)

    external_by_name: Dict[str, Tuple[Rule0Plugin, str]] = {}

    if include_entry_points:
        for ep in _iter_entry_points(entry_points_override):
            ep_name = str(getattr(ep, "name", ""))
            source = f"entry_point:{PLUGIN_ENTRY_POINT_GROUP}:{ep_name}"
            try:
                loaded_obj = ep.load()
            except (OSError, ImportError, SyntaxError, RuntimeError, ValueError, TypeError, AttributeError) as exc:
                raise PluginLoadError(
                    f"[Rule0Plugin] Failed loading {source}: {type(exc).__name__}: {exc}"
                ) from exc
            if isinstance(loaded_obj, Rule0Plugin):
                _validate_plugin_name(loaded_obj.name, source=source)
                plugin = loaded_obj
            else:
                plugin = _invoke_plugin_factory(loaded_obj, root, cfg, source=source)
            if plugin.name in external_by_name:
                prev_src = external_by_name[plugin.name][1]
                raise PluginLoadError(
                    f"[Rule0Plugin] Duplicate plugin name {plugin.name!r} registered by {prev_src} and {source}"
                )
            external_by_name[plugin.name] = (plugin, source)

    for idx, rel_mod in enumerate(cfg.rule0.plugin_modules):
        mod_path = _resolve_confined_plugin_path(root, rel_mod)
        source = f"plugin_modules:{rel_mod}"
        plugin = _load_plugin_from_file(
            mod_path,
            root,
            cfg,
            source=source,
            module_alias=f"_rule0_plugin_mod_{idx}_{mod_path.stem}",
        )
        if plugin.name in external_by_name:
            prev_src = external_by_name[plugin.name][1]
            raise PluginLoadError(
                f"[Rule0Plugin] Duplicate plugin name {plugin.name!r} registered by {prev_src} and {source}"
            )
        external_by_name[plugin.name] = (plugin, source)

    combined: Dict[str, Rule0Plugin] = {name: item[0] for name, item in external_by_name.items()}

    if include_builtins:
        for bname in sorted(_BUILTIN_PLUGIN_FACTORIES):
            if bname in combined:
                continue
            plugin = _invoke_plugin_factory(
                _BUILTIN_PLUGIN_FACTORIES[bname],
                root,
                cfg,
                source=f"builtin:{bname}",
            )
            if plugin.name != bname:
                raise PluginLoadError(
                    f"[Rule0Plugin] Built-in factory {bname!r} returned plugin with mismatched name {plugin.name!r}"
                )
            combined[bname] = plugin

        this_dir = Path(__file__).resolve().parent
        for bname, filename in _SIBLING_TRANSITION_PLUGINS:
            if bname in combined:
                continue
            candidate = this_dir / filename
            if candidate.is_file():
                plugin = _load_plugin_from_file(
                    candidate,
                    root,
                    cfg,
                    source=f"builtin_sibling:{filename}",
                    module_alias=f"rule0.{candidate.stem}",
                )
                combined[plugin.name] = plugin

    return tuple(combined[name] for name in sorted(combined))


def run_plugin_checks(
    repo_root: Path,
    config: ProjectConfig,
    *,
    use_cache: bool = True,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[str]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    violations: List[str] = []
    for plugin in active:
        items = plugin.on_check(repo_root, config, use_cache=use_cache)
        if items:
            violations.extend(str(item) for item in items)
    return violations


def run_plugin_diff_checks(
    repo_root: Path,
    config: ProjectConfig,
    *,
    staged: bool,
    base_ref: Optional[str],
    resolved_base: Optional[str],
    diff_files: Sequence[str],
    diff_entries: Sequence[Tuple[str, str]],
    pr_body: Optional[str] = None,
    pr_title: Optional[str] = None,
    use_cache: bool = True,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[str]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    violations: List[str] = []
    for plugin in active:
        items = plugin.on_check_diff(
            repo_root,
            config,
            staged=staged,
            base_ref=base_ref,
            resolved_base=resolved_base,
            diff_files=diff_files,
            diff_entries=diff_entries,
            pr_body=pr_body,
            pr_title=pr_title,
            use_cache=use_cache,
        )
        if items:
            violations.extend(str(item) for item in items)
    return violations


def run_plugin_pre_tool_use(
    repo_root: Path,
    config: ProjectConfig,
    payload: Mapping[str, Any],
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> Optional[Dict[str, Any]]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    for plugin in active:
        decision = plugin.on_pre_tool_use(repo_root, config, payload)
        if decision is not None:
            return dict(decision)
    return None


def run_plugin_read_tool_use(
    repo_root: Path,
    config: ProjectConfig,
    payload: Mapping[str, Any],
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> Optional[Dict[str, Any]]:
    """Dispatch read-tool `PreToolUse` observation hooks in strictly non-blocking advisory mode (`#310`)."""
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    advisories: List[str] = []
    for plugin in active:
        res = plugin.on_read_tool_use(repo_root, config, payload)
        if not isinstance(res, Mapping):
            continue
        raw_ctx = res.get("additionalContext") or res.get("advisory") or res.get("reason")
        if isinstance(raw_ctx, str) and raw_ctx.strip():
            advisories.append(raw_ctx.strip())
    if not advisories:
        return None
    return {
        "decision": "allow",
        "additionalContext": "\n".join(advisories),
    }


def run_plugin_advise(
    repo_root: Path,
    config: ProjectConfig,
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[Dict[str, Any]]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    out: List[Dict[str, Any]] = []
    for plugin in active:
        items = plugin.on_advise(repo_root, config)
        if items:
            out.extend(dict(item) for item in items)
    return out


def run_plugin_mutation_tests(
    repo_root: Path,
    config: ProjectConfig,
    changed_files: Sequence[str],
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[str]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    out: List[str] = []
    seen: set[str] = set()
    for plugin in active:
        for target in plugin.on_discover_mutation_tests(repo_root, config, changed_files):
            t_str = str(target).strip()
            if t_str and t_str not in seen:
                seen.add(t_str)
                out.append(t_str)
    return out


def run_plugin_verify(
    repo_root: Path,
    config: ProjectConfig,
    *,
    staged: bool,
    base_ref: Optional[str],
    use_cache: bool = True,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[Dict[str, Any]]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    results: List[Dict[str, Any]] = []
    for plugin in active:
        res = plugin.on_verify(
            repo_root,
            config,
            staged=staged,
            base_ref=base_ref,
            use_cache=use_cache,
        )
        if res is not None:
            item = dict(res)
            item.setdefault("plugin", plugin.name)
            results.append(item)
    return results


def run_plugin_review_pack(
    repo_root: Path,
    config: ProjectConfig,
    context: Mapping[str, Any],
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[Dict[str, Any]]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    results: List[Dict[str, Any]] = []
    for plugin in active:
        res = plugin.on_review_pack(repo_root, config, context)
        if res is not None:
            item = dict(res)
            item.setdefault("plugin", plugin.name)
            results.append(item)
    return results


def run_plugin_assurance_brief(
    repo_root: Path,
    config: ProjectConfig,
    *,
    redaction_level: str = "public",
    allow_dirty: bool = False,
    forbid_terms: Sequence[str] = (),
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> Dict[str, Dict[str, Any]]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    results: Dict[str, Dict[str, Any]] = {}
    for plugin in active:
        res = plugin.on_assurance_brief(
            repo_root,
            config,
            redaction_level=redaction_level,
            allow_dirty=allow_dirty,
            forbid_terms=forbid_terms,
        )
        if res is not None:
            if not isinstance(res, Mapping):
                raise PluginLoadError(
                    f"[Rule0Plugin] Plugin {plugin.name!r} on_assurance_brief returned non-mapping {type(res).__name__}"
                )
            results[plugin.name] = dict(res)
    return results


def run_plugin_scorecard(
    repo_root: Path,
    config: ProjectConfig,
    context: Mapping[str, Any],
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> Dict[str, Dict[str, Any]]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    results: Dict[str, Dict[str, Any]] = {}
    for plugin in active:
        res = plugin.on_scorecard(repo_root, config, context)
        if res is not None:
            if not isinstance(res, Mapping):
                raise PluginLoadError(
                    f"[Rule0Plugin] Plugin {plugin.name!r} on_scorecard returned non-mapping {type(res).__name__}"
                )
            results[plugin.name] = dict(res)
    return results


def run_plugin_cold_audit_triggers(
    repo_root: Path,
    config: ProjectConfig,
    context: Mapping[str, Any],
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> List[str]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    triggers: List[str] = []
    for plugin in active:
        raw = plugin.on_cold_audit_triggers(repo_root, config, context)
        if not raw:
            continue
        if not isinstance(raw, (list, tuple)):
            raise PluginLoadError(
                f"[Rule0Plugin] Plugin {plugin.name!r} on_cold_audit_triggers returned non-sequence {type(raw).__name__}"
            )
        for item in raw:
            clean = str(item or "").strip()
            if clean:
                triggers.append(f"plugin:{plugin.name}:{clean}")
    return triggers


def resolve_plugin_spec_cli(
    repo_root: Path,
    config: ProjectConfig,
    *,
    plugins: Optional[Sequence[Rule0Plugin]] = None,
) -> Optional[Tuple[str, ...]]:
    active = tuple(plugins) if plugins is not None else load_plugins(repo_root, config)
    for plugin in active:
        argv = plugin.resolve_spec_cli(repo_root, config)
        if argv:
            return tuple(str(tok) for tok in argv)
    return None
