"""Reusable append-only experiment ledger, SHA-256 provenance, and golden checkpoint vault core.

Pure Python standard library for JSONL storage, integrity verification, and vault locking,
with optional local SQLite MLflow mirroring when `mlflow` is installed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
from typing import Any, Dict, Iterable, List, Optional, Sequence

logger = logging.getLogger(__name__)

VALID_RUN_STATUSES: frozenset[str] = frozenset(
    {
        "promoted",
        "baseline",
        "pareto_tradeoff",
        "ablation",
        "rejected_dead_end",
    }
)
DEFAULT_LEDGER_FILENAME = "ledger.jsonl"
LEGACY_LEDGER_FILENAME = "experiment_ledger.jsonl"
LOCKED_CHECKPOINTS_FILENAME = "locked_checkpoints.json"


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(path))
    except BaseException:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _resolve_ledger_path(bench_dir: Path, ledger_filename: Optional[str]) -> Path:
    if ledger_filename is not None:
        return bench_dir / ledger_filename
    primary = bench_dir / DEFAULT_LEDGER_FILENAME
    if primary.is_file():
        return primary
    legacy = bench_dir / LEGACY_LEDGER_FILENAME
    if legacy.is_file():
        return legacy
    return primary
_LOCK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")
_PRECISION_KEY_RE = re.compile(r"^(?P<prefix>.*)precision(?P<suffix>_at_[0-9]+.*|)$")
_MLFLOW_UNSAFE_KEY_RE = re.compile(r"[^a-zA-Z0-9_\-./]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")


def sanitize_value(val: Any, *, reject_non_finite: bool = False) -> Any:
    """Recursively normalize values for strict JSON (`allow_nan=False`)."""
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            if reject_non_finite:
                raise ValueError(f"Non-finite float is forbidden in experiment ledger: {val!r}")
            return None
        return round(val, 6)
    if hasattr(val, "item") and callable(val.item):
        return sanitize_value(val.item(), reject_non_finite=reject_non_finite)
    if isinstance(val, dict):
        return {str(k): sanitize_value(v, reject_non_finite=reject_non_finite) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [sanitize_value(v, reject_non_finite=reject_non_finite) for v in val]
    return str(val)


def compute_file_sha256(path: Path) -> str:
    """Compute lowercase hex SHA-256 of a file, or empty string if absent."""
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_canonical_json_sha256(payload: Any) -> str:
    """Compute deterministic SHA-256 over sorted-key UTF-8 JSON."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def collect_git_provenance(
    repo_root: Path,
    *,
    watch_paths: Sequence[str] = ("src", "scripts", "backend", "rule0"),
) -> Dict[str, Any]:
    """Capture Git commit SHA, branch name, dirty state, and watched-path diff SHA-256."""
    root = Path(repo_root).resolve()
    commit_sha = ""
    branch = ""
    dirty = True
    diff_sha = ""
    existing_watches = [p for p in watch_paths if (root / p).exists()]
    try:
        p_sha = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if p_sha.returncode == 0:
            commit_sha = p_sha.stdout.strip()
        p_br = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        if p_br.returncode == 0:
            branch = p_br.stdout.strip()

        diff_cmd = ["git", "-C", str(root), "diff", "HEAD"]
        status_cmd = ["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"]
        if existing_watches:
            diff_cmd.extend(["--", *existing_watches])
            status_cmd.extend(["--", *existing_watches])

        p_diff = subprocess.run(diff_cmd, capture_output=True, check=False, timeout=10)
        p_status = subprocess.run(status_cmd, capture_output=True, check=False, timeout=10)
        if p_diff.returncode == 0 and p_status.returncode == 0:
            untracked_paths: List[str] = []
            records = p_status.stdout.split(b"\x00")
            idx = 0
            while idx < len(records):
                rec = records[idx]
                idx += 1
                if not rec:
                    continue
                if len(rec) < 4 or rec[2:3] != b" ":
                    raise ValueError(f"Unexpected git status -z record: {rec!r}")
                if rec[0:1] in (b"R", b"C") or rec[1:2] in (b"R", b"C"):
                    idx += 1
                if rec.startswith(b"?? "):
                    untracked_paths.append(rec[3:].decode("utf-8"))
            untracked_paths.sort()
            if not p_diff.stdout and not p_status.stdout:
                dirty = False
            elif not untracked_paths and not p_diff.stdout:
                dirty = True
                status_digest = hashlib.sha256(p_status.stdout).hexdigest().encode("ascii")
                diff_sha = hashlib.sha256(b"STATUS_ONLY_SHA256\0" + status_digest + b"\0").hexdigest()
            elif not untracked_paths:
                dirty = True
                diff_sha = hashlib.sha256(p_diff.stdout).hexdigest()
            else:
                dirty = True
                hasher = hashlib.sha256()
                if p_diff.stdout:
                    tracked_digest = hashlib.sha256(p_diff.stdout).hexdigest().encode("ascii")
                    hasher.update(b"TRACKED_DIFF_SHA256\0" + tracked_digest + b"\0")
                for rel_path in untracked_paths:
                    file_path = root / rel_path
                    if not file_path.is_file():
                        raise FileNotFoundError(f"Unreadable untracked code path: {file_path}")
                    f_sha = compute_file_sha256(file_path)
                    hasher.update(b"UNTRACKED_FILE\0" + rel_path.encode("utf-8") + b"\0" + f_sha.encode("ascii") + b"\0")
                diff_sha = hasher.hexdigest()
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        logger.warning("Failed collecting git provenance in %s (%s); marking git_tree_dirty=True", root, exc)
    return {
        "git_commit_sha": commit_sha,
        "git_branch": branch,
        "git_tree_dirty": dirty,
        "code_diff_sha256": diff_sha,
    }


def _reject_bad_json_constant(const_str: str) -> Any:
    raise ValueError(f"Non-finite JSON constant forbidden in ledger: {const_str!r}")


def load_ledger_entries(ledger_path: Path) -> List[Dict[str, Any]]:
    """Load and validate all JSONL records from ``ledger_path`` (fail-closed on NaN/Inf/corrupt rows)."""
    path = Path(ledger_path)
    if not path.is_file():
        return []
    rows: List[Dict[str, Any]] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        s = raw.strip()
        if not s:
            continue
        rec = json.loads(s, parse_constant=_reject_bad_json_constant)
        if not isinstance(rec, dict) or not str(rec.get("run_id") or "").strip():
            raise ValueError(f"Invalid experiment ledger record at {path}:{line_no} (missing non-empty run_id)")
        rows.append(rec)
    return rows


def _is_finite_number(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, (int, float)) and math.isfinite(float(val))


def check_metrics_prf1_consistency(
    metrics: Any,
    *,
    run_id: str = "",
    row_label: str = "",
    path_prefix: str = "",
    fraction_tol: float = 0.015,
    percent_tol: float = 1.5,
) -> List[str]:
    """Check matching `<prefix>{precision,recall,f1}<suffix>` triples against harmonic mean."""
    if not isinstance(metrics, dict):
        return []
    ctx = row_label or (f"run {run_id!r}" if run_id else "metrics")
    issues: List[str] = []
    for raw_key, raw_p in sorted(metrics.items(), key=lambda kv: str(kv[0])):
        key = str(raw_key)
        match = _PRECISION_KEY_RE.match(key)
        if match:
            prefix = match.group("prefix")
            suffix = match.group("suffix")
            recall_key = f"{prefix}recall{suffix}"
            f1_key = f"{prefix}f1{suffix}"
            if recall_key in metrics and f1_key in metrics:
                raw_r = metrics[recall_key]
                raw_f1 = metrics[f1_key]
                p_label = f"{path_prefix}.{key}" if path_prefix else key
                r_label = f"{path_prefix}.{recall_key}" if path_prefix else recall_key
                f1_label = f"{path_prefix}.{f1_key}" if path_prefix else f1_key
                bad_keys = [
                    lbl
                    for lbl, val in ((p_label, raw_p), (r_label, raw_r), (f1_label, raw_f1))
                    if not _is_finite_number(val)
                ]
                if bad_keys:
                    issues.append(
                        f"[LedgerPrecisionRecallF1Mismatch] {ctx}: non-numeric or non-finite value(s) "
                        f"in triple member(s) {bad_keys}"
                    )
                else:
                    p = float(raw_p)
                    r = float(raw_r)
                    f1 = float(raw_f1)
                    expected_f1 = (2.0 * p * r / (p + r)) if (p + r) > 0.0 else 0.0
                    tol = fraction_tol if max(abs(p), abs(r), abs(f1)) <= 1.05 else percent_tol
                    delta = abs(f1 - expected_f1)
                    if delta > tol:
                        issues.append(
                            f"[LedgerPrecisionRecallF1Mismatch] {ctx}: triple "
                            f"({p_label}={p:.4f}, {r_label}={r:.4f}, {f1_label}={f1:.4f}) disagrees with "
                            f"harmonic mean expected_f1={expected_f1:.4f} (delta={delta:.4f} > tol={tol})"
                        )
        if isinstance(raw_p, dict):
            child_prefix = f"{path_prefix}.{key}" if path_prefix else key
            issues.extend(
                check_metrics_prf1_consistency(
                    raw_p,
                    run_id=run_id,
                    row_label=row_label,
                    path_prefix=child_prefix,
                    fraction_tol=fraction_tol,
                    percent_tol=percent_tol,
                )
            )
    return issues


def audit_ledger_prf1(
    ledger_path: Path,
    *,
    fraction_tol: float = 0.015,
    percent_tol: float = 1.5,
) -> List[str]:
    """Audit all rows in ``ledger_path`` for P/R/F1 harmonic-mean mismatches."""
    rows = load_ledger_entries(ledger_path)
    issues: List[str] = []
    for idx, rec in enumerate(rows, start=1):
        rid = str(rec["run_id"]).strip()
        issues.extend(
            check_metrics_prf1_consistency(
                rec.get("metrics"),
                run_id=rid,
                row_label=f"Row {idx} ({rid})",
                fraction_tol=fraction_tol,
                percent_tol=percent_tol,
            )
        )
    return issues


def verify_ledger_file(ledger_path: Path, *, check_prf1: bool = True) -> Dict[str, Any]:
    """Verify a JSONL ledger file has valid finite JSON, unique `run_id`s, valid statuses, and P/R/F1 consistency."""
    rows = load_ledger_entries(ledger_path)
    seen: set[str] = set()
    issues: List[str] = []
    for idx, rec in enumerate(rows, start=1):
        rid = str(rec["run_id"]).strip()
        if rid in seen:
            issues.append(f"Row {idx}: duplicate run_id {rid!r}")
        seen.add(rid)
        if "status" in rec and str(rec["status"]).strip() not in VALID_RUN_STATUSES:
            issues.append(f"Row {idx} ({rid}): invalid status {rec['status']!r}")
        if check_prf1:
            issues.extend(
                check_metrics_prf1_consistency(
                    rec.get("metrics"),
                    run_id=rid,
                    row_label=f"Row {idx} ({rid})",
                )
            )
    return {"ok": not issues, "row_count": len(rows), "issues": issues}


def load_locked_checkpoints(bench_dir: Path) -> List[Dict[str, Any]]:
    """Load immutable checkpoint locks from ``bench_dir/locked_checkpoints.json``."""
    lock_path = Path(bench_dir) / LOCKED_CHECKPOINTS_FILENAME
    if not lock_path.is_file():
        return []
    data = json.loads(lock_path.read_text(encoding="utf-8"), parse_constant=_reject_bad_json_constant)
    if not isinstance(data, dict) or not isinstance(data.get("locks"), list):
        raise ValueError(f"Malformed locked checkpoints manifest: {lock_path}")
    return list(data["locks"])


def upsert_experiment_run(
    record: Dict[str, Any],
    *,
    ledger_path: Path,
    allow_locked_overwrite: bool = False,
    reject_non_finite: bool = True,
    check_prf1: bool = True,
) -> Dict[str, Any]:
    """Validate and upsert a structured run record keyed by `run_id` into ``ledger_path``."""
    run_id = str(record.get("run_id") or "").strip()
    if not run_id:
        raise ValueError("Experiment record requires non-empty `run_id`.")
    status = str(record.get("status") or "ablation").strip()
    if status not in VALID_RUN_STATUSES:
        raise ValueError(f"Invalid status {status!r}; expected one of {sorted(VALID_RUN_STATUSES)}.")

    normalized: Dict[str, Any] = {
        "schema_version": "1.0",
        "run_id": run_id,
        "timestamp_utc": str(record.get("timestamp_utc") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
        "suite": str(record.get("suite") or ledger_path.parent.name),
        "title": str(record.get("title") or run_id),
        "status": status,
        "git_commit_sha": str(record.get("git_commit_sha") or ""),
        "git_branch": str(record.get("git_branch") or ""),
        "git_tree_dirty": bool(record.get("git_tree_dirty", False)),
        "code_diff_sha256": str(record.get("code_diff_sha256") or ""),
        "params": sanitize_value(record.get("params") or {}, reject_non_finite=reject_non_finite),
        "metrics": sanitize_value(record.get("metrics") or {}, reject_non_finite=reject_non_finite),
        "model_artifact_sha256s": dict(record.get("model_artifact_sha256s") or {}),
        "hypothesis": str(record.get("hypothesis") or ""),
        "finding": str(record.get("finding") or ""),
        "notes": str(record.get("notes") or ""),
    }
    for extra_key, extra_val in record.items():
        if extra_key not in normalized:
            normalized[extra_key] = sanitize_value(extra_val, reject_non_finite=reject_non_finite)

    if check_prf1:
        prf1_issues = check_metrics_prf1_consistency(normalized["metrics"], run_id=run_id)
        if prf1_issues:
            raise ValueError("; ".join(prf1_issues))

    existing = load_ledger_entries(ledger_path)
    if not allow_locked_overwrite and any(item.get("run_id") == run_id for item in existing):
        locked_ids = [
            str(lk.get("lock_id") or "")
            for lk in load_locked_checkpoints(ledger_path.parent)
            if str(lk.get("run_id") or "") == run_id
        ]
        if locked_ids:
            raise ValueError(
                f"Run {run_id!r} is protected by locked checkpoint(s) {locked_ids}; "
                "pass allow_locked_overwrite=True to override."
            )

    replaced = False
    updated: List[Dict[str, Any]] = []
    for item in existing:
        if item.get("run_id") == run_id:
            updated.append(normalized)
            replaced = True
        else:
            updated.append(item)
    if not replaced:
        updated.append(normalized)

    body = "\n".join(json.dumps(r, ensure_ascii=True, allow_nan=False) for r in updated) + "\n"
    _atomic_write_text(ledger_path, body)
    return normalized


def _normalize_relpath(raw: str | Path, repo_root: Path) -> str:
    root_res = repo_root.resolve()
    cand = Path(raw)
    resolved = cand.resolve() if cand.is_absolute() else (root_res / cand).resolve()
    try:
        rel = resolved.relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"Path {raw!r} escapes repo_root {root_res}") from exc
    return rel.as_posix()


def _lock_payload_for_hash(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in entry.items() if k != "content_sha256"}


def _copy_to_vault_readonly(src: Path, dst: Path, expected_sha256: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
    shutil.copy2(src, dst)
    actual = compute_file_sha256(dst)
    if actual != expected_sha256:
        raise ValueError(f"Vault copy SHA-256 mismatch for {dst}: expected={expected_sha256} actual={actual}")
    os.chmod(dst, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


def lock_checkpoint(
    lock_id: str,
    *,
    run_id: str,
    component: str,
    artifact_relpaths: Sequence[str],
    code_relpaths: Sequence[str] = (),
    notes: str = "",
    bench_dir: Path,
    ledger_filename: Optional[str] = None,
    repo_root: Path,
    vault_root: Path,
) -> Dict[str, Any]:
    """Create an immutable tamper-evident checkpoint lock and copy verified artifacts read-only to ``vault_root``."""
    if not _LOCK_ID_RE.match(lock_id):
        raise ValueError(f"Invalid lock_id {lock_id!r}; must match {_LOCK_ID_RE.pattern}")
    if not artifact_relpaths:
        raise ValueError("lock_checkpoint requires at least one artifact_relpath.")

    existing_locks = load_locked_checkpoints(bench_dir)
    if any(str(lk.get("lock_id") or "") == lock_id for lk in existing_locks):
        raise ValueError(f"Checkpoint lock_id {lock_id!r} already exists (locks are immutable).")

    resolved_ledger_path = _resolve_ledger_path(bench_dir, ledger_filename)
    ledger_rows = load_ledger_entries(resolved_ledger_path)
    run_record = next((r for r in ledger_rows if r.get("run_id") == run_id), None)
    if run_record is None:
        raise ValueError(f"Unknown run_id {run_id!r} in {resolved_ledger_path}")

    root_res = repo_root.resolve()
    ledger_artifact_shas = dict(run_record.get("model_artifact_sha256s") or {})

    def _collect(raw_paths: Sequence[str], kind: str) -> List[Dict[str, Any]]:
        seen: set[str] = set()
        specs: List[Dict[str, Any]] = []
        for raw in raw_paths:
            rel = _normalize_relpath(raw, root_res)
            if rel in seen:
                continue
            seen.add(rel)
            src = root_res / rel
            if not src.is_file():
                raise FileNotFoundError(f"Missing {kind} file to lock: {src}")
            sha = compute_file_sha256(src)
            if kind == "artifacts":
                base = Path(rel).name
                if base in ledger_artifact_shas and ledger_artifact_shas[base] != sha:
                    raise ValueError(
                        f"Artifact {rel} SHA-256 ({sha}) mismatches run {run_id!r} ledger entry ({ledger_artifact_shas[base]})."
                    )
            specs.append(
                {
                    "repo_relpath": rel,
                    "vault_relpath": f"{kind}/{rel}",
                    "sha256": sha,
                    "size_bytes": int(src.stat().st_size),
                }
            )
        return specs

    artifact_specs = _collect(artifact_relpaths, "artifacts")
    code_specs = _collect(code_relpaths, "code")
    vault_dir = Path(vault_root).resolve() / lock_id
    for spec in (*artifact_specs, *code_specs):
        _copy_to_vault_readonly(root_res / spec["repo_relpath"], vault_dir / spec["vault_relpath"], spec["sha256"])

    prov = collect_git_provenance(root_res)
    entry: Dict[str, Any] = {
        "schema_version": "1.0",
        "lock_id": lock_id,
        "locked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "suite": str(run_record.get("suite") or bench_dir.name),
        "component": str(component or lock_id).strip(),
        "run_id": run_id,
        "git_commit_sha": prov["git_commit_sha"],
        "git_branch": prov["git_branch"],
        "git_tree_dirty": bool(prov["git_tree_dirty"]),
        "notes": str(notes or "").strip(),
        "metrics_snapshot": dict(run_record.get("metrics") or {}),
        "artifacts": artifact_specs,
        "code_files": code_specs,
    }
    entry["content_sha256"] = compute_canonical_json_sha256(_lock_payload_for_hash(entry))

    vault_manifest = vault_dir / "lock_manifest.json"
    if vault_manifest.exists():
        os.chmod(vault_manifest, stat.S_IWRITE | stat.S_IREAD)
    vault_manifest.write_text(json.dumps(entry, indent=2, ensure_ascii=True, allow_nan=False) + "\n", encoding="utf-8")
    os.chmod(vault_manifest, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)

    manifest_payload = {
        "schema_version": "1.0",
        "suite": str(run_record.get("suite") or bench_dir.name),
        "locks": existing_locks + [entry],
    }
    _atomic_write_text(
        bench_dir / LOCKED_CHECKPOINTS_FILENAME,
        json.dumps(manifest_payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
    )
    return entry


def verify_locked_checkpoints(
    bench_dir: Path,
    *,
    vault_root: Path,
    ledger_filename: Optional[str] = None,
    require_vault_files: bool = False,
) -> Dict[str, Any]:
    """Verify tamper-evident content hashes, ledger run linkage, and vaulted read-only copies."""
    lock_path = Path(bench_dir) / LOCKED_CHECKPOINTS_FILENAME
    if not lock_path.is_file():
        return {"ok": True, "lock_count": 0, "issues": []}

    locks = load_locked_checkpoints(bench_dir)
    ledger_runs = {str(r["run_id"]): r for r in load_ledger_entries(_resolve_ledger_path(Path(bench_dir), ledger_filename))}
    issues: List[str] = []
    for lk in locks:
        lid = str(lk.get("lock_id") or "")
        expected_hash = str(lk.get("content_sha256") or "")
        actual_hash = compute_canonical_json_sha256(_lock_payload_for_hash(lk))
        if expected_hash != actual_hash:
            issues.append(f"Lock {lid!r}: content_sha256 mismatch (manifest tampered)")
        rid = str(lk.get("run_id") or "")
        if rid not in ledger_runs:
            issues.append(f"Lock {lid!r}: references missing run_id {rid!r}")
        vault_dir = Path(vault_root).resolve() / lid
        if vault_dir.is_dir() or require_vault_files:
            for spec in (*lk.get("artifacts", ()), *lk.get("code_files", ())):
                vfile = vault_dir / spec["vault_relpath"]
                if not vfile.is_file():
                    issues.append(f"Lock {lid!r}: missing vault file {vfile}")
                elif compute_file_sha256(vfile) != spec["sha256"]:
                    issues.append(f"Lock {lid!r}: SHA-256 mismatch for vault file {vfile}")
    return {"ok": not issues, "lock_count": len(locks), "issues": issues}


def restore_locked_checkpoint(
    lock_id: str,
    *,
    bench_dir: Path,
    repo_root: Path,
    vault_root: Path,
    restore_code: bool = False,
) -> List[str]:
    """Restore verified read-only vault files for ``lock_id`` back into ``repo_root``."""
    locks = load_locked_checkpoints(bench_dir)
    entry = next((lk for lk in locks if str(lk.get("lock_id") or "") == lock_id), None)
    if entry is None:
        raise ValueError(f"Unknown lock_id {lock_id!r} in {bench_dir}")
    root_res = Path(repo_root).resolve()
    vault_dir = Path(vault_root).resolve() / lock_id
    specs = list(entry.get("artifacts", ())) + (list(entry.get("code_files", ())) if restore_code else [])
    restored: List[str] = []
    for spec in specs:
        src = vault_dir / spec["vault_relpath"]
        if not src.is_file():
            raise FileNotFoundError(f"Missing vaulted file for {lock_id!r}: {src}")
        if compute_file_sha256(src) != spec["sha256"]:
            raise ValueError(f"Vault integrity failure for {src}")
        rel = _normalize_relpath(spec["repo_relpath"], root_res)
        dst = root_res / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        os.chmod(dst, stat.S_IWRITE | stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        restored.append(rel)
    return restored


def sanitize_mlflow_key(raw_key: str) -> str:
    """Normalize nested metric/parameter keys for MLflow identifiers."""
    cleaned = raw_key.replace("<->", "_vs_").replace("%", "pct").replace("@", "_at_")
    cleaned = _MLFLOW_UNSAFE_KEY_RE.sub("_", cleaned)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("_")
    return cleaned[:240] if cleaned else "metric"


def flatten_numeric_metrics(obj: Any, prefix: str = "") -> Dict[str, float]:
    """Recursively extract finite numeric leaf metrics from nested dicts."""
    out: Dict[str, float] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_s = sanitize_mlflow_key(f"{prefix}.{k}" if prefix else str(k))
            if isinstance(v, bool):
                continue
            if isinstance(v, (int, float)):
                fv = float(v)
                if math.isfinite(fv):
                    out[key_s] = fv
            elif isinstance(v, dict):
                out.update(flatten_numeric_metrics(v, prefix=key_s))
    return out


def sync_records_to_mlflow(
    records: Iterable[Dict[str, Any]],
    *,
    tracking_uri: str,
    experiment_name: str,
    tag_prefix: str = "rule0",
) -> Dict[str, Any]:
    """Idempotently mirror ledger records into local SQLite MLflow if `mlflow` is installed."""
    os.environ.setdefault("MLFLOW_DISABLE_AGENT_HINT", "1")
    try:
        import mlflow  # type: ignore[import-not-found]
    except ImportError:
        return {"available": False, "synced_count": 0, "skipped_existing": 0, "tracking_uri": tracking_uri}

    mlflow.set_tracking_uri(tracking_uri)
    exp = mlflow.get_experiment_by_name(experiment_name)
    exp_id = exp.experiment_id if exp is not None else mlflow.create_experiment(experiment_name)
    id_tag = f"{tag_prefix}.run_id"
    existing_runs = mlflow.search_runs(experiment_ids=[exp_id], output_format="list")
    existing_ids = {
        str((r.data.tags or {}).get(id_tag)) for r in existing_runs if (r.data.tags or {}).get(id_tag)
    }

    synced = 0
    skipped = 0
    for rec in records:
        rid = str(rec["run_id"])
        if rid in existing_ids:
            skipped += 1
            continue
        with mlflow.start_run(experiment_id=exp_id, run_name=rid):
            tags = {
                id_tag: rid,
                f"{tag_prefix}.status": str(rec.get("status") or ""),
                f"{tag_prefix}.git_commit_sha": str(rec.get("git_commit_sha") or ""),
                f"{tag_prefix}.hypothesis": str(rec.get("hypothesis") or "")[:2000],
                f"{tag_prefix}.finding": str(rec.get("finding") or "")[:2000],
            }
            mlflow.set_tags({k: v for k, v in tags.items() if v})
            flat_metrics = flatten_numeric_metrics(rec.get("metrics") or {})
            if flat_metrics:
                mlflow.log_metrics(flat_metrics)
        synced += 1
    return {
        "available": True,
        "tracking_uri": tracking_uri,
        "experiment_name": experiment_name,
        "synced_count": synced,
        "skipped_existing": skipped,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="rule0 Experiment Ledger & Checkpoint Vault CLI")
    parser.add_argument("--ledger", required=True, type=str, help="Path to JSONL experiment ledger")
    parser.add_argument("--verify", action="store_true", help="Verify JSONL syntax, finite floats, and unique run_ids")
    parser.add_argument("--list", action="store_true", help="List run summaries")
    parser.add_argument("--verify-locks", action="store_true", help="Verify locked_checkpoints.json and vault")
    parser.add_argument("--vault-root", type=str, default=None, help="Vault root directory for locked checkpoints")
    parser.add_argument("--require-vault", action="store_true", help="Fail closed if vault files are missing")
    args = parser.parse_args(argv)

    ledger_path = Path(args.ledger).resolve()
    exit_code = 0
    if args.verify:
        res = verify_ledger_file(ledger_path)
        print(json.dumps(res, indent=2))
        if not res["ok"]:
            exit_code = 1
    if args.list:
        for row in load_ledger_entries(ledger_path):
            print(f"{row['run_id']}\t{row.get('status', '-')}\t{row.get('timestamp_utc', '-')}\t{row.get('title', '')}")
    if args.verify_locks:
        if not args.vault_root:
            raise ValueError("--verify-locks requires --vault-root")
        res = verify_locked_checkpoints(
            ledger_path.parent,
            vault_root=Path(args.vault_root),
            ledger_filename=ledger_path.name,
            require_vault_files=args.require_vault,
        )
        print(json.dumps(res, indent=2))
        if not res["ok"]:
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
