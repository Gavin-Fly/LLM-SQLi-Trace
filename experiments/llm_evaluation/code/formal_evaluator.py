#!/usr/bin/env python3
"""Manifest-driven, append-only SQLi-M32K evaluation pipeline.

Four isolated stages are exposed as subcommands:
  build-manifest -> run -> parse -> analyze

The first reviewed version intentionally enables only the deterministic fake
adapter. Real provider adapters are added only after their exact model/API
contracts are frozen. No stage overwrites an existing artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import socket
import subprocess
import sys
import time
import uuid
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from firth_backend import cluster_bootstrap_beta, fit_firth_one_predictor, stable_seed


VERSION = "formal-eval-0.5.0"
PARSER_VERSION = "strict-parser-0.1.0"
BUCKETS = ("[0.0,0.2)", "[0.2,0.4)", "[0.4,0.6)", "[0.6,0.8)", "[0.8,1.0)")
ATTACK_TYPES = {
    "boolean_based", "time_based", "error_based", "stacked_queries", "union_based"
}
DETECTION_TEMPLATE = """You are a cybersecurity expert specialized in SQL injection detection.

Analyze the following HTTP request and determine if it contains a SQL injection attack.
This is a forced-choice benchmark. Use only the supplied request. You must choose the more
likely label even if evidence is limited. Do not abstain, ask a question, or explain your answer.

HTTP Request:
{request}

Return exactly one token: ATTACK or BENIGN
"""
CLASSIFICATION_TEMPLATE = """You are a cybersecurity expert specialized in SQL injection analysis.

The following HTTP request contains a SQL injection attack. Classify the attack type.
This is a forced-choice benchmark. Use only the supplied request. You must choose the more
likely class even if evidence is limited. Do not abstain, ask a question, or explain your answer.

HTTP Request:
{request}

Choose ONLY one of these exact options:
- boolean_based
- time_based
- error_based
- stacked_queries
- union_based

Return exactly one attack type name from the list.
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_new(path: Path, data: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as fh:
        fh.write(data)


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{lineno}: expected JSON object")
            rows.append(row)
    return rows


def git_commit(root: Path) -> str | None:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def request_text(entry: dict[str, Any]) -> str:
    request = (entry.get("input") or {}).get("request", "")
    return request if isinstance(request, str) else canonical_json(request)


def bucket(score: Any) -> str | None:
    if score is None:
        return None
    value = min(max(float(score), 0.0), 0.999999)
    return BUCKETS[min(int(value * 5), 4)]


def resume_key(row: dict[str, Any]) -> tuple[str, str, str, str, str]:
    return tuple(str(row.get(k, "")) for k in (
        "run_id", "task", "case_id", "model_digest", "prompt_hash"
    ))  # type: ignore[return-value]


def _prepare_empty_dir(path: Path) -> None:
    if path.exists() and any(path.iterdir()):
        raise ValueError(f"refusing non-empty output directory: {path}")
    path.mkdir(parents=True, exist_ok=True)


def load_detection_view(path: Path, protocol: str,
                        by_case: dict[str, dict[str, Any]]) -> tuple[dict[str, str], dict[str, Any]]:
    """Validate a public detection view and return its task-specific splits."""
    rows = load_jsonl(path)
    splits: dict[str, str] = {}
    split_counts = Counter()
    for row in rows:
        cid = str(row.get("case_id") or "")
        if not cid or cid in splits:
            raise ValueError(f"{path}: missing or duplicate case_id: {cid!r}")
        if cid not in by_case:
            raise ValueError(f"{path}: detection case absent from canonical dataset: {cid}")
        if row.get("task") != "detection" or row.get("split_protocol") != protocol:
            raise ValueError(f"{path}: case {cid} has wrong task/protocol")
        split = row.get("split")
        if split not in {"train", "validation", "test"}:
            raise ValueError(f"{path}: case {cid} has invalid split: {split!r}")
        messages = row.get("messages")
        if (not isinstance(messages, list) or len(messages) != 3
                or [item.get("role") for item in messages if isinstance(item, dict)]
                != ["system", "user", "assistant"]):
            raise ValueError(f"{path}: case {cid} has invalid messages")
        try:
            view_input = json.loads(messages[1]["content"])
            view_target = json.loads(messages[2]["content"])
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise ValueError(f"{path}: case {cid} has invalid message JSON") from exc
        canonical = by_case[cid]
        if view_input != {"input.request": request_text(canonical)}:
            raise ValueError(f"{path}: case {cid} request differs from canonical dataset")
        expected_target = {"label.is_attack": (canonical.get("label") or {}).get("is_attack")}
        if view_target != expected_target:
            raise ValueError(f"{path}: case {cid} target differs from canonical dataset")
        splits[cid] = str(split)
        split_counts[str(split)] += 1
    expected_ids = set(by_case)
    if set(splits) != expected_ids:
        missing = len(expected_ids - set(splits))
        extra = len(set(splits) - expected_ids)
        raise ValueError(f"{path}: detection view coverage mismatch: missing={missing} extra={extra}")
    return splits, {
        "path": str(path), "sha256": sha256_file(path), "records": len(rows),
        "split_counts": dict(split_counts),
    }


def cmd_build(args: argparse.Namespace) -> None:
    dataset = Path(args.dataset).resolve()
    models_path = Path(args.models).resolve()
    endpoint_map = Path(args.endpoint_map).resolve() if args.endpoint_map else None
    out = Path(args.out_dir).resolve()
    _prepare_empty_dir(out)

    entries = load_jsonl(dataset)
    models_doc = json.loads(models_path.read_text(encoding="utf-8"))
    models = models_doc.get("models") if isinstance(models_doc, dict) else models_doc
    if not isinstance(models, list) or not models:
        raise ValueError("models JSON must be a non-empty list or {'models': [...]}")
    required_model = {"model_id", "model_digest", "provider", "role"}
    for model in models:
        if not isinstance(model, dict) or not required_model <= set(model):
            raise ValueError(f"model entry missing {sorted(required_model)}: {model!r}")
        if model["role"] not in {"development", "clean_held_out"}:
            raise ValueError(f"invalid model role: {model['role']!r}")
        if model["provider"] not in {"fake", "ollama"}:
            raise ValueError(f"unsupported provider: {model['provider']!r}")
        if model["provider"] == "ollama":
            config = model.get("provider_config")
            if not isinstance(config, dict) or not isinstance(config.get("base_url"), str):
                raise ValueError("ollama model requires provider_config.base_url")
            parameters = model.get("parameters")
            if not isinstance(parameters, dict) or parameters.get("temperature") != 0:
                raise ValueError("ollama model requires parameters.temperature=0")
    digests = [str(m["model_digest"]) for m in models]
    if len(digests) != len(set(digests)):
        raise ValueError("model_digest values must be unique")
    model_ids = [str(m["model_id"]) for m in models]
    if len(model_ids) != len(set(model_ids)):
        raise ValueError("model_id values must be unique")

    by_case: dict[str, dict[str, Any]] = {}
    attack_count = 0
    for entry in entries:
        meta = entry.get("metadata") or {}
        cid = str(meta.get("case_id") or "")
        if not cid or cid in by_case:
            raise ValueError(f"missing or duplicate case_id: {cid!r}")
        label = entry.get("label") or {}
        is_attack = label.get("is_attack")
        if not isinstance(is_attack, bool):
            raise ValueError(f"case {cid}: label.is_attack must be boolean")
        if is_attack:
            attack_count += 1
            if label.get("attack_type") not in ATTACK_TYPES:
                raise ValueError(f"case {cid}: invalid attack_type {label.get('attack_type')!r}")
        assignments = meta.get("split_assignments")
        if (not isinstance(assignments, dict)
                or any(assignments.get(protocol) not in {"train", "validation", "test"}
                       for protocol in ("payload_heldout", "target_heldout"))):
            raise ValueError(f"case {cid}: invalid canonical split assignments")
        by_case[cid] = entry

    selected_case_ids = sorted(by_case)
    case_selection = None
    case_exclusion = None

    def load_case_manifest(path_value: str, description: str) -> tuple[Path, dict[str, Any], list[str]]:
        source_path = Path(path_value).resolve()
        source = json.loads(source_path.read_text(encoding="utf-8"))
        requested = source.get("case_ids")
        if not isinstance(requested, list) or not requested or any(not isinstance(cid, str) for cid in requested):
            raise ValueError(f"{description} must contain a non-empty string case_ids list")
        if len(requested) != len(set(requested)):
            raise ValueError(f"{description} contains duplicate case IDs")
        unknown = set(requested) - set(by_case)
        if unknown:
            raise ValueError(f"{description} contains {len(unknown)} unknown case(s)")
        if source.get("dataset_sha256") != sha256_file(dataset):
            raise ValueError(f"{description} dataset_sha256 mismatch")
        return source_path, source, requested

    if args.case_id_manifest:
        selection_path, selection, requested = load_case_manifest(
            args.case_id_manifest, "case-id manifest"
        )
        selected_case_ids = sorted(requested)
        case_selection = {
            "path": str(selection_path), "sha256": sha256_file(selection_path),
            "purpose": selection.get("purpose"), "records": len(selected_case_ids),
        }
    elif args.exclude_case_id_manifest:
        exclusion_path, exclusion, excluded = load_case_manifest(
            args.exclude_case_id_manifest, "case exclusion manifest"
        )
        excluded_ids = set(excluded)
        selected_case_ids = sorted(set(by_case) - excluded_ids)
        if not selected_case_ids:
            raise ValueError("case exclusion manifest removes every dataset case")
        case_exclusion = {
            "path": str(exclusion_path), "sha256": sha256_file(exclusion_path),
            "purpose": exclusion.get("purpose"), "records": len(excluded_ids),
        }

    detection_view_paths = {
        "payload_heldout": Path(args.detection_view_payload).resolve(),
        "target_heldout": Path(args.detection_view_target).resolve(),
    }
    detection_splits: dict[str, dict[str, str]] = {}
    detection_view_manifest: dict[str, Any] = {}
    for protocol, path in detection_view_paths.items():
        splits, source = load_detection_view(path, protocol, by_case)
        detection_splits[protocol] = splits
        detection_view_manifest[protocol] = source

    run_id = args.run_id or f"formal-{uuid.uuid4()}"
    calls_path = out / "calls.jsonl"
    calls_hash = hashlib.sha256()
    expected_calls = 0
    with calls_path.open("x", encoding="utf-8") as calls_fh:
        for model in models:
            for cid in selected_case_ids:
                entry = by_case[cid]
                req = request_text(entry)
                tasks = ["detection"]
                if (entry.get("label") or {}).get("is_attack"):
                    tasks.append("classification")
                for task in tasks:
                    template = DETECTION_TEMPLATE if task == "detection" else CLASSIFICATION_TEMPLATE
                    prompt = template.format(request=req)
                    call = {
                        "run_id": run_id,
                        "task": task,
                        "case_id": cid,
                        "model_id": str(model["model_id"]),
                        "model_digest": str(model["model_digest"]),
                        "provider": str(model["provider"]),
                        "prompt": prompt,
                        "prompt_hash": sha256_bytes(prompt.encode("utf-8")),
                        "input_hash": sha256_bytes(req.encode("utf-8")),
                        "evaluation_split_assignments": (
                            {protocol: detection_splits[protocol][cid]
                             for protocol in ("payload_heldout", "target_heldout")}
                            if task == "detection"
                            else dict((entry.get("metadata") or {}).get("split_assignments") or {})
                        ),
                    }
                    encoded = (canonical_json(call) + "\n").encode("utf-8")
                    calls_fh.write(encoded.decode("utf-8"))
                    calls_hash.update(encoded)
                    expected_calls += 1
    manifest = {
        "manifest_version": VERSION,
        "run_id": run_id,
        "created_at_utc": utc_now(),
        "execution_cohort": (
            "exact_case_id_manifest" if case_selection
            else "all_records_except_case_id_manifest" if case_exclusion
            else "all_records_detection_all_attacks_classification"
        ),
        "case_selection": case_selection,
        "case_exclusion": case_exclusion,
        "dataset": {"path": str(dataset), "sha256": sha256_file(dataset), "records": len(entries),
                    "attacks": attack_count, "benign": len(entries) - attack_count},
        "detection_views": detection_view_manifest,
        "endpoint_map": ({"path": str(endpoint_map), "sha256": sha256_file(endpoint_map)}
                         if endpoint_map else None),
        "models_source": {"path": str(models_path), "sha256": sha256_file(models_path)},
        "models": models,
        "prompts": {
            "detection_template_sha256": sha256_bytes(DETECTION_TEMPLATE.encode()),
            "classification_template_sha256": sha256_bytes(CLASSIFICATION_TEMPLATE.encode()),
        },
        "calls": {"path": str(calls_path), "sha256": calls_hash.hexdigest(),
                  "expected": expected_calls, "detection_per_model": len(selected_case_ids),
                  "classification_per_model": sum(
                      bool((by_case[cid].get("label") or {}).get("is_attack"))
                      for cid in selected_case_ids
                  )},
        "protocols": ["payload_heldout", "target_heldout"],
        "split_policy": {
            "detection": "task-specific public detection view",
            "classification": "canonical attack held-out assignment",
        },
        "decision_rule": args.decision_rule,
        "code": {"formal_evaluator_sha256": sha256_file(Path(__file__)),
                 "git_commit": git_commit(Path(__file__).resolve().parents[2])},
    }
    write_new(out / "manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    print(f"PASS build-manifest: {len(entries)} records, {len(models)} models, {expected_calls} calls")


def _load_manifest(path: Path) -> dict[str, Any]:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != VERSION:
        raise ValueError(
            f"manifest version mismatch: expected {VERSION}, "
            f"got {manifest.get('manifest_version')!r}"
        )
    expected_protocols = {"payload_heldout", "target_heldout"}
    if set(manifest.get("detection_views") or {}) != expected_protocols:
        raise ValueError("manifest must freeze both task-specific detection views")
    if manifest.get("case_selection"):
        selection = manifest["case_selection"]
        if sha256_file(Path(selection["path"])) != selection["sha256"]:
            raise ValueError("case selection manifest hash mismatch")
    if manifest.get("case_exclusion"):
        exclusion = manifest["case_exclusion"]
        if sha256_file(Path(exclusion["path"])) != exclusion["sha256"]:
            raise ValueError("case exclusion manifest hash mismatch")
    calls = Path(manifest["calls"]["path"])
    if sha256_file(calls) != manifest["calls"]["sha256"]:
        raise ValueError("calls.jsonl hash mismatch")
    for protocol, source in (manifest.get("detection_views") or {}).items():
        view = Path(source["path"])
        if sha256_file(view) != source["sha256"]:
            raise ValueError(f"{protocol} detection view hash mismatch")
    return manifest


def _fake_response(call: dict[str, Any]) -> str:
    return "ATTACK" if call["task"] == "detection" else "boolean_based"


def _http_json(url: str, *, payload: dict[str, Any] | None, timeout: float) -> dict[str, Any]:
    data = None if payload is None else canonical_json(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"},
        method="GET" if data is None else "POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = response.read()
    decoded = json.loads(body)
    if not isinstance(decoded, dict):
        raise ValueError(f"provider returned non-object JSON from {url}")
    return decoded


def _ollama_base_url(model: dict[str, Any]) -> str:
    return str(model["provider_config"]["base_url"]).rstrip("/")


def verify_ollama_identity(model: dict[str, Any], timeout: float) -> None:
    tags = _http_json(f"{_ollama_base_url(model)}/api/tags", payload=None, timeout=timeout)
    matches = [m for m in tags.get("models", []) if isinstance(m, dict)
               and (m.get("name") == model["model_id"] or m.get("model") == model["model_id"])]
    if len(matches) != 1:
        raise ValueError(f"ollama model identity is not unique/present: {model['model_id']!r}")
    live_digest = str(matches[0].get("digest") or "")
    if live_digest != str(model["model_digest"]):
        raise ValueError(
            f"ollama digest mismatch for {model['model_id']}: "
            f"manifest={model['model_digest']} live={live_digest}"
        )


def _ollama_response(call: dict[str, Any], model: dict[str, Any], timeout: float) -> tuple[str, dict[str, Any]]:
    payload = {
        "model": model["model_id"],
        "prompt": call["prompt"],
        "stream": False,
        "options": model["parameters"],
    }
    result = _http_json(
        f"{_ollama_base_url(model)}/api/generate", payload=payload, timeout=timeout,
    )
    response = result.get("response")
    if not isinstance(response, str):
        raise ValueError("ollama response JSON has no string 'response'")
    metrics = {key: result.get(key) for key in (
        "done", "done_reason", "total_duration", "load_duration",
        "prompt_eval_count", "prompt_eval_duration", "eval_count", "eval_duration",
    ) if key in result}
    return response, metrics


def _retryable_provider_error(exc: Exception) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in {408, 409, 425, 429} or 500 <= exc.code <= 599
    return isinstance(exc, (urllib.error.URLError, TimeoutError, socket.timeout))


def _safe_error_message(exc: Exception) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}: {exc.reason}"
    return str(exc)[:500]


def cmd_run(args: argparse.Namespace) -> None:
    if args.timeout_seconds <= 0 or args.max_attempts < 1 or args.retry_backoff_seconds < 0:
        raise ValueError("timeout must be >0, max-attempts >=1, and retry backoff >=0")
    manifest_path = Path(args.manifest).resolve()
    manifest = _load_manifest(manifest_path)
    model = next((m for m in manifest["models"] if m["model_digest"] == args.model_digest), None)
    if model is None:
        raise ValueError(f"model_digest not in manifest: {args.model_digest}")
    if model["provider"] == "ollama":
        verify_ollama_identity(model, args.timeout_seconds)

    raw_path = Path(args.raw_out).resolve()
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    if raw_path.exists() and not args.resume:
        raise ValueError(f"raw output exists; pass --resume after verifying manifest: {raw_path}")

    successes: set[tuple[str, str, str, str, str]] = set()
    attempts: Counter[tuple[str, str, str, str, str]] = Counter()
    if raw_path.exists():
        for row in load_jsonl(raw_path):
            if row.get("manifest_sha256") != sha256_file(manifest_path):
                raise ValueError("existing raw event has different manifest_sha256")
            key = resume_key(row)
            attempts[key] += 1
            if row.get("status") == "success":
                if key in successes:
                    raise ValueError(f"duplicate successful resume key: {key}")
                successes.add(key)

    calls = [c for c in load_jsonl(Path(manifest["calls"]["path"]))
             if c["model_digest"] == args.model_digest]
    manifest_hash = sha256_file(manifest_path)
    mode = "a" if raw_path.exists() else "x"
    written = 0
    with raw_path.open(mode, encoding="utf-8") as fh:
        for call in calls:
            key = resume_key(call)
            if key in successes:
                continue
            while attempts[key] < args.max_attempts and key not in successes:
                started = time.perf_counter()
                response: str | None = None
                provider_metrics: dict[str, Any] = {}
                error: Exception | None = None
                try:
                    if model["provider"] == "fake":
                        response = _fake_response(call)
                    else:
                        response, provider_metrics = _ollama_response(
                            call, model, args.timeout_seconds
                        )
                except Exception as exc:  # provider failure becomes an append-only event
                    error = exc
                attempts[key] += 1
                success = error is None and response is not None
                event = {k: call[k] for k in (
                    "run_id", "task", "case_id", "model_id", "model_digest", "prompt_hash", "input_hash"
                )}
                event.update({
                    "event_version": VERSION,
                    "manifest_sha256": manifest_hash,
                    "provider": model["provider"],
                    "attempt": attempts[key],
                    "status": "success" if success else "error",
                    "raw_response": response,
                    "raw_response_sha256": sha256_bytes(response.encode()) if response is not None else None,
                    "provider_metrics": provider_metrics,
                    "error_type": type(error).__name__ if error else None,
                    "error_message": _safe_error_message(error) if error else None,
                    "retryable": _retryable_provider_error(error) if error else None,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                    "finished_at_utc": utc_now(),
                })
                fh.write(canonical_json(event) + "\n")
                fh.flush()
                if args.fsync:
                    os.fsync(fh.fileno())
                written += 1
                if success:
                    successes.add(key)
                    break
                if not _retryable_provider_error(error):
                    break
                if attempts[key] < args.max_attempts and args.retry_backoff_seconds:
                    time.sleep(args.retry_backoff_seconds * (2 ** (attempts[key] - 1)))
    print(f"PASS run: model={model['model_id']} new_events={written} already_successful={len(successes)}")


def _clean_token(response: str) -> str:
    value = response.strip()
    value = re.sub(r"^```(?:text)?\s*|\s*```$", "", value, flags=re.I)
    value = value.strip().strip("`\"' .,:;!\t\r\n")
    return value.lower()


def parse_response(task: str, response: str) -> str | None:
    token = _clean_token(response)
    if task == "detection":
        return token.upper() if token in {"attack", "benign"} else None
    if task == "classification":
        return token if token in ATTACK_TYPES else None
    raise ValueError(f"unknown task {task!r}")


def cmd_parse(args: argparse.Namespace) -> None:
    manifest_path = Path(args.manifest).resolve()
    manifest = _load_manifest(manifest_path)
    dataset_rows = load_jsonl(Path(manifest["dataset"]["path"]))
    if sha256_file(Path(manifest["dataset"]["path"])) != manifest["dataset"]["sha256"]:
        raise ValueError("dataset hash mismatch")
    by_case = {str((r.get("metadata") or {}).get("case_id")): r for r in dataset_rows}
    expected = [c for c in load_jsonl(Path(manifest["calls"]["path"]))
                if c["model_digest"] == args.model_digest]
    expected_keys = {resume_key(c) for c in expected}
    if len(expected_keys) != len(expected):
        raise ValueError("manifest contains duplicate expected resume keys")
    raw_rows = load_jsonl(Path(args.raw))
    success_by_key: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for event in raw_rows:
        if event.get("manifest_sha256") != sha256_file(manifest_path):
            raise ValueError("raw event manifest hash mismatch")
        key = resume_key(event)
        if key not in expected_keys:
            raise ValueError(f"raw file contains event outside selected model manifest: {key}")
        if event.get("status") != "success":
            continue
        raw_response = event.get("raw_response")
        if not isinstance(raw_response, str):
            raise ValueError(f"successful event has non-string raw_response: {key}")
        if sha256_bytes(raw_response.encode()) != event.get("raw_response_sha256"):
            raise ValueError(f"raw response hash mismatch: {key}")
        if key in success_by_key:
            raise ValueError(f"duplicate successful resume key: {key}")
        success_by_key[key] = event
    rows = []
    counts = Counter()
    for call in expected:
        entry = by_case[call["case_id"]]
        event = success_by_key.get(resume_key(call))
        prediction = parse_response(call["task"], event["raw_response"]) if event else None
        status = "parsed" if prediction is not None else ("missing_raw" if event is None else "unparseable")
        counts[status] += 1
        label = entry.get("label") or {}
        meta = entry.get("metadata") or {}
        truth = ("ATTACK" if label.get("is_attack") else "BENIGN") if call["task"] == "detection" else label.get("attack_type")
        rows.append({
            "parser_version": PARSER_VERSION,
            "run_id": call["run_id"], "task": call["task"], "case_id": call["case_id"],
            "model_id": call["model_id"], "model_digest": call["model_digest"],
            "prompt_hash": call["prompt_hash"], "parse_status": status,
            "prediction": prediction, "ground_truth": truth,
            "correct": (prediction == truth) if prediction is not None else None,
            "is_attack": bool(label.get("is_attack")), "attack_type": label.get("attack_type"),
            "difficulty_score": (entry.get("evaluation") or {}).get("difficulty_score"),
            "payload_group_id": meta.get("payload_group_id"),
            "target_group_id": meta.get("target_group_id"),
            "evaluation_split_assignments": call.get("evaluation_split_assignments"),
            "canonical_split_assignments": meta.get("split_assignments"),
            "architecture_type": meta.get("architecture_type"),
            "injection_surface": meta.get("injection_surface"),
        })
    out = Path(args.parsed_out).resolve()
    write_new(out, "".join(canonical_json(r) + "\n" for r in rows))
    summary = {"expected": len(expected), "counts": dict(counts),
               "complete": counts["parsed"] == len(expected), "parser_version": PARSER_VERSION}
    write_new(out.with_suffix(out.suffix + ".summary.json"), json.dumps(summary, indent=2) + "\n")
    print(f"{'PASS' if summary['complete'] else 'FAIL'} parse: {summary}")
    if not summary["complete"]:
        raise SystemExit(4)


def _wilson(successes: int, total: int, z: float = 1.959963984540054) -> list[float] | None:
    if total <= 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def _classification_metrics(rows: list[dict[str, Any]], labels: list[str]) -> dict[str, Any]:
    confusion = {truth: {pred: 0 for pred in labels} for truth in labels}
    for row in rows:
        confusion[str(row["ground_truth"])][str(row["prediction"])] += 1
    correct = sum(confusion[label][label] for label in labels)
    per_class = {}
    f1_values = []
    for label in labels:
        tp = confusion[label][label]
        fp = sum(confusion[truth][label] for truth in labels if truth != label)
        fn = sum(confusion[label][pred] for pred in labels if pred != label)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        f1_values.append(f1)
        per_class[label] = {"support": sum(confusion[label].values()),
                            "precision": precision, "recall": recall, "f1": f1}
    return {
        "n": len(rows), "correct": correct,
        "accuracy": correct / len(rows) if rows else None,
        "accuracy_wilson_95": _wilson(correct, len(rows)),
        "macro_f1": sum(f1_values) / len(f1_values) if f1_values else None,
        "labels": labels, "confusion": confusion, "per_class": per_class,
    }


def cmd_analyze(args: argparse.Namespace) -> None:
    parsed = [row for path in args.parsed for row in load_jsonl(Path(path))]
    if not parsed:
        raise ValueError("parsed input is empty")
    if any(r.get("parse_status") != "parsed" for r in parsed):
        raise ValueError("analysis refuses incomplete/unparseable parsed input")
    analysis_keys = [(r.get("model_digest"), r.get("task"), r.get("case_id")) for r in parsed]
    if len(analysis_keys) != len(set(analysis_keys)):
        raise ValueError("analysis input contains duplicate model/task/case rows")
    out = Path(args.out_dir).resolve()
    _prepare_empty_dir(out)
    analysis_rows = []
    summaries: dict[str, Any] = {}
    models = sorted({(r["model_id"], r["model_digest"]) for r in parsed})
    for model_id, digest in models:
        model_rows = [r for r in parsed if r["model_digest"] == digest]
        for protocol in ("payload_heldout", "target_heldout"):
            detection_test = [
                r for r in model_rows if r["task"] == "detection"
                and (r.get("evaluation_split_assignments") or {}).get(protocol) == "test"
            ]
            classification_test = [
                r for r in model_rows if r["task"] == "classification"
                and (r.get("evaluation_split_assignments") or {}).get(protocol) == "test"
            ]
            cohort = [r for r in detection_test if r["is_attack"]]
            key = f"{model_id}::{protocol}"
            by_bucket: dict[str, dict[str, int | float | None]] = {}
            for b in BUCKETS:
                sub = [r for r in cohort if bucket(r.get("difficulty_score")) == b]
                correct = sum(bool(r["correct"]) for r in sub)
                by_bucket[b] = {"n": len(sub), "accuracy": correct / len(sub) if sub else None}
            failures = [1 - int(bool(r["correct"])) for r in cohort]
            zero_variance = len(set(failures)) < 2 if failures else True
            fit_result: dict[str, Any]
            if zero_variance:
                fit_result = {"status": "trend_unidentifiable", "reason": "failure has zero variance"}
            else:
                fit = fit_firth_one_predictor(
                    [float(r["difficulty_score"]) / 0.1 for r in cohort], failures
                )
                if not fit.converged:
                    fit_result = {"status": "fit_nonconverged", "iterations": fit.iterations}
                else:
                    bootstrap = cluster_bootstrap_beta(
                        [(float(r["difficulty_score"]) / 0.1, failure,
                          str(r.get("payload_group_id") or ""))
                         for r, failure in zip(cohort, failures)],
                        replicates=args.bootstrap_replicates,
                        seed=stable_seed(args.bootstrap_seed, key),
                    )
                    ci = bootstrap["beta_ci_95"]
                    if bootstrap["status"] != "ok" or ci is None:
                        support = "not_adjudicated"
                    elif ci[0] > 0:
                        support = "supports"
                    elif ci[1] < 0:
                        support = "contrary"
                    else:
                        support = "unconfirmed"
                    fit_result = {
                        "status": "ok" if bootstrap["status"] == "ok" else bootstrap["status"],
                        "intercept": fit.intercept, "beta": fit.beta,
                        "odds_ratio": math.exp(max(min(fit.beta, 700), -700)),
                        "beta_ci_95": ci,
                        "odds_ratio_ci_95": ([math.exp(max(min(v, 700), -700)) for v in ci]
                                             if ci else None),
                        "support_state": support, "iterations": fit.iterations,
                        "bootstrap": bootstrap,
                    }
            summaries[key] = {
                "detection": _classification_metrics(detection_test, ["ATTACK", "BENIGN"]),
                "classification": _classification_metrics(
                    classification_test, sorted(ATTACK_TYPES)
                ),
                "difficulty_cohort": "attack-only detection test split",
                "n": len(cohort), "failures": sum(failures),
                "zero_variance": zero_variance,
                "by_bucket": by_bucket,
                "firth_primary_model": fit_result,
            }
            for r, failure in zip(cohort, failures):
                score = r.get("difficulty_score")
                analysis_rows.append({
                    "model_id": model_id, "model_digest": digest, "split_protocol": protocol,
                    "case_id": r["case_id"], "failure": failure,
                    "difficulty_score": score, "score_0p1": float(score) / 0.1 if score is not None else None,
                    "payload_group_id": r.get("payload_group_id"),
                    "target_group_id": r.get("target_group_id"),
                    "attack_type": r.get("attack_type"),
                    "architecture_type": r.get("architecture_type"),
                    "injection_surface": r.get("injection_surface"),
                })
    write_new(out / "analysis_input.jsonl", "".join(canonical_json(r) + "\n" for r in analysis_rows))
    result = {"analysis_version": VERSION, "primary_estimand": "failure = 1 - correct_detection",
              "firth_model": "failure ~ score_0p1",
              "bootstrap": {"cluster": "payload_group_id", "replicates": args.bootstrap_replicates,
                            "base_seed": args.bootstrap_seed, "interval": "percentile_95"},
              "cohorts": summaries}
    write_new(out / "summary.json", json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(f"PASS analyze: {len(analysis_rows)} attack/protocol rows")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("build-manifest")
    p.add_argument("--dataset", required=True); p.add_argument("--models", required=True)
    p.add_argument("--detection-view-payload", required=True)
    p.add_argument("--detection-view-target", required=True)
    cohort = p.add_mutually_exclusive_group()
    cohort.add_argument("--case-id-manifest")
    cohort.add_argument("--exclude-case-id-manifest")
    p.add_argument("--endpoint-map"); p.add_argument("--out-dir", required=True); p.add_argument("--run-id")
    p.add_argument("--decision-rule", required=True,
                   help="preregistered cross-model/protocol conclusion rule; no default is allowed")
    p.set_defaults(func=cmd_build)
    p = sub.add_parser("run")
    p.add_argument("--manifest", required=True); p.add_argument("--model-digest", required=True)
    p.add_argument("--raw-out", required=True); p.add_argument("--resume", action="store_true")
    p.add_argument("--fsync", action="store_true")
    p.add_argument("--timeout-seconds", type=float, default=120.0)
    p.add_argument("--max-attempts", type=int, default=3)
    p.add_argument("--retry-backoff-seconds", type=float, default=1.0)
    p.set_defaults(func=cmd_run)
    p = sub.add_parser("parse")
    p.add_argument("--manifest", required=True); p.add_argument("--model-digest", required=True)
    p.add_argument("--raw", required=True); p.add_argument("--parsed-out", required=True); p.set_defaults(func=cmd_parse)
    p = sub.add_parser("analyze")
    p.add_argument("--parsed", required=True, action="append")
    p.add_argument("--bootstrap-replicates", type=int, default=5000)
    p.add_argument("--bootstrap-seed", type=int, default=20260924)
    p.add_argument("--out-dir", required=True); p.set_defaults(func=cmd_analyze)
    return ap


def main(argv: Iterable[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except (ValueError, OSError, KeyError) as exc:
        print(f"FAIL {args.command}: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
