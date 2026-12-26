"""Layer Gravity config section parsers (`config_core`, `#288`)."""

from __future__ import annotations

import math
from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Tuple

from rule0._config_models import (
    VALID_LAYER_PATTERN_TARGETS,
    ConfigError,
    CrossStackRule,
    ForbiddenImportsAboveLayerRule,
    ForbiddenPatternsAboveLayerRule,
    LayerComplexityRatchetRule,
    LayerDef,
    LayerGravityConfig,
    LAYER_NAME_RE as _LAYER_NAME_RE,
    reject_unknown_keys as _reject_unknown_keys,
    require_bool as _require_bool,
    require_int as _require_int,
    require_mapping as _require_mapping,
    require_str as _require_str,
    require_str_tuple as _require_str_tuple,
)


def parse_numeric_literal_tuple(value: Any, field_name: str) -> Tuple[int | float, ...]:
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


def parse_layer_ref(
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


def validate_cross_stack_spec(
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


def parse_layer_gravity(raw: Any) -> LayerGravityConfig:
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
            src = validate_cross_stack_spec(cmap.get("from"), stacks, f"{cctx}.from")
            raw_forbid = _require_str_tuple(cmap.get("forbid"), f"{cctx}.forbid")
            if not raw_forbid:
                raise ConfigError(f"{cctx}.forbid must be a non-empty list")
            forbid_specs = tuple(
                validate_cross_stack_spec(f_item, stacks, f"{cctx}.forbid[{fi}]")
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
            st_name, l_name = parse_layer_ref(imap, stacks, ictx)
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
            st_name, l_name = parse_layer_ref(pmap, stacks, pctx)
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
            st_name, l_name = parse_layer_ref(rmap, stacks, rctx)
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
