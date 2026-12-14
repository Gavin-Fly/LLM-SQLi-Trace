#!/usr/bin/env python3
"""E1 injection-point localization: manifest-driven, append-only extension evaluation.

Stages: build-manifest -> run -> parse -> analyze.

Design contract (frozen before any E1 inference):
  * Cases: exactly the attack cases of the frozen classification cohort. Case IDs are taken
    from the frozen formal-eval manifests (classification calls); no case is added or removed.
  * Models: exactly the models recorded in those manifests (temperature 0), no model added or
    removed after the first inference call.
  * Prompt: LOCALIZATION_TEMPLATE below (hash recorded in the manifest). No re-prompting.
  * Parser: strict-localization-parser-0.1.0 (see parse_localization). Unparseable output is
    counted as incorrect in the primary (all-cases) metrics and reported separately.
  * This file imports, and never modifies, formal_evaluator.py.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import formal_evaluator as fe  # noqa: E402

E1_VERSION = "e1-localization-0.1.0"
E1_PARSER_VERSION = "strict-localization-parser-0.1.0"
TASK = "localization"
LOCATIONS = ("query_string", "form", "json_body", "graphql_var")

LOCALIZATION_TEMPLATE = """You are a cybersecurity expert specialized in SQL injection analysis.

The following HTTP request contains a SQL injection attack. Identify the single request
parameter that carries the injected SQL payload, and the part of the request where it is sent.
Locations: query_string (URL query component), form (application/x-www-form-urlencoded body),
json_body (field of a JSON request body), graphql_var (entry of the GraphQL variables object).
This is a forced-choice benchmark. Use only the supplied request. You must choose the more
likely parameter even if evidence is limited. Do not abstain, ask a question, or explain your answer.

HTTP Request:
{request}

Return exactly one line of JSON with exactly two keys, for example:
{{"parameter": "<parameter name>", "location": "<one of the four locations>"}}
"""


# ----------------------------------------------------------------------------- helpers
def request_fields(request: str) -> int:
    """Number of candidate parameters visible in a request (query, form, JSON, GraphQL vars)."""
    head, _, body = request.partition("\n\n")
    first = head.splitlines()[0] if head else ""
    parts = first.split(" ")
    names: set[str] = set()
    if len(parts) >= 2 and "?" in parts[1]:
        names |= {k for k, _ in urllib.parse.parse_qsl(parts[1].split("?", 1)[1])}
    body = body.strip()
    if body:
        try:
            doc = json.loads(body)
            if isinstance(doc, dict):
                if isinstance(doc.get("variables"), dict):
                    names |= set(doc["variables"].keys())
                else:
                    names |= set(doc.keys())
        except json.JSONDecodeError:
            names |= {k for k, _ in urllib.parse.parse_qsl(body)}
    return max(len(names), 1)


def parse_localization(response: str) -> dict[str, str] | None:
    """Strict parser: the whole cleaned response must be one JSON object with exactly the keys
    'parameter' (non-empty string) and 'location' (one of LOCATIONS)."""
    value = response.strip()
    value = re.sub(r"^```(?:json)?\s*|\s*```$", "", value, flags=re.I).strip()
    try:
        doc = json.loads(value)
    except json.JSONDecodeError:
        return None
    if not isinstance(doc, dict) or set(doc) != {"parameter", "location"}:
        return None
    p, loc = doc["parameter"], doc["location"]
    if not isinstance(p, str) or not p.strip() or not isinstance(loc, str):
        return None
    loc = loc.strip().lower()
    if loc not in LOCATIONS:
        return None
    return {"parameter": p.strip(), "location": loc}


def _fake_localization(call: dict[str, Any]) -> str:
    return '{"parameter": "id", "location": "query_string"}'


def _source_calls_path(manifest_path: Path, manifest: dict[str, Any]) -> Path:
    recorded = Path(manifest["calls"]["path"])
    if recorded.exists():
        return recorded
    sibling = manifest_path.parent / "calls.jsonl"
    if sibling.exists():
        return sibling
    raise ValueError(f"calls file not found for {manifest_path}")


# ----------------------------------------------------------------------------- build
def cmd_build(args: argparse.Namespace) -> None:
    dataset = Path(args.dataset).resolve()
    out = Path(args.out_dir).resolve()
    fe._prepare_empty_dir(out)
    entries = fe.load_jsonl(dataset)
    by_case = {str((r.get("metadata") or {}).get("case_id")): r for r in entries}

    models: dict[str, dict[str, Any]] = {}
    case_sets: list[frozenset[str]] = []
    splits: dict[str, dict[str, str]] = {}
    sources = []
    for mp in args.source_manifest:
        mpath = Path(mp).resolve()
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        sources.append({"path": str(mpath), "sha256": fe.sha256_file(mpath)})
        for m in manifest["models"]:
            if m["provider"] == "ollama" and (m.get("parameters") or {}).get("temperature") != 0:
                raise ValueError(f"model not at temperature 0: {m['model_id']}")
            models[str(m["model_digest"])] = m
        per_digest: dict[str, set[str]] = defaultdict(set)
        for c in fe.load_jsonl(_source_calls_path(mpath, manifest)):
            if c["task"] == "classification":
                per_digest[c["model_digest"]].add(c["case_id"])
                splits[c["case_id"]] = dict(c.get("evaluation_split_assignments") or {})
        for ids in per_digest.values():
            case_sets.append(frozenset(ids))
    if not case_sets or len(set(case_sets)) != 1:
        raise ValueError("classification case sets differ across source manifests/models")
    case_ids = sorted(case_sets[0])
    missing = [c for c in case_ids if c not in by_case]
    if missing:
        raise ValueError(f"{len(missing)} case ids missing from dataset, e.g. {missing[:3]}")
    for cid in case_ids:
        label = by_case[cid].get("label") or {}
        ip = label.get("injection_point") or {}
        if not label.get("is_attack") or not ip.get("parameter") or ip.get("location") not in LOCATIONS:
            raise ValueError(f"case {cid} lacks a usable injection_point label")

    run_id = args.run_id or f"e1-{uuid.uuid4()}"
    calls_path = out / "calls.jsonl"
    import hashlib
    h = hashlib.sha256()
    n = 0
    with calls_path.open("x", encoding="utf-8") as fh:
        for digest in sorted(models):
            m = models[digest]
            for cid in case_ids:
                req = fe.request_text(by_case[cid])
                prompt = LOCALIZATION_TEMPLATE.format(request=req)
                call = {
                    "run_id": run_id, "task": TASK, "case_id": cid,
                    "model_id": str(m["model_id"]), "model_digest": str(m["model_digest"]),
                    "provider": str(m["provider"]), "prompt": prompt,
                    "prompt_hash": fe.sha256_bytes(prompt.encode("utf-8")),
                    "input_hash": fe.sha256_bytes(req.encode("utf-8")),
                    "evaluation_split_assignments": splits[cid],
                }
                line = (fe.canonical_json(call) + "\n").encode("utf-8")
                fh.write(line.decode("utf-8")); h.update(line); n += 1
    manifest_out = {
        "manifest_version": E1_VERSION, "run_id": run_id, "created_at_utc": fe.utc_now(),
        "task": TASK, "locations": list(LOCATIONS),
        "dataset": {"path": str(dataset), "sha256": fe.sha256_file(dataset), "records": len(entries)},
        "source_manifests": sources, "models": list(models[d] for d in sorted(models)),
        "prompt": {"localization_template_sha256": fe.sha256_bytes(LOCALIZATION_TEMPLATE.encode())},
        "parser_version": E1_PARSER_VERSION,
        "calls": {"path": str(calls_path), "sha256": h.hexdigest(), "expected": n,
                  "cases_per_model": len(case_ids)},
        "code": {"e1_sha256": fe.sha256_file(Path(__file__)),
                 "formal_evaluator_sha256": fe.sha256_file(Path(fe.__file__))},
    }
    fe.write_new(out / "manifest.json", json.dumps(manifest_out, ensure_ascii=False, indent=2) + "\n")
    print(f"PASS e1 build-manifest: {len(models)} models, {len(case_ids)} cases/model, {n} calls")


def _load_manifest(path: Path) -> dict[str, Any]:
    m = json.loads(path.read_text(encoding="utf-8"))
    if m.get("manifest_version") != E1_VERSION:
        raise ValueError(f"manifest version mismatch: {m.get('manifest_version')!r}")
    if fe.sha256_file(Path(m["calls"]["path"])) != m["calls"]["sha256"]:
        raise ValueError("calls.jsonl hash mismatch")
    if fe.sha256_bytes(LOCALIZATION_TEMPLATE.encode()) != m["prompt"]["localization_template_sha256"]:
        raise ValueError("prompt template differs from the frozen manifest")
    return m


# ----------------------------------------------------------------------------- run
def cmd_run(args: argparse.Namespace) -> None:
    manifest_path = Path(args.manifest).resolve()
    manifest = _load_manifest(manifest_path)
    model = next((m for m in manifest["models"] if m["model_digest"] == args.model_digest), None)
    if model is None:
        raise ValueError(f"model_digest not in manifest: {args.model_digest}")
    if model["provider"] == "ollama":
        fe.verify_ollama_identity(model, args.timeout_seconds)
    raw_path = Path(args.raw_out).resolve()
    raw_path.parent.mkdir(parents=True, exist_ok=True)
    if raw_path.exists() and not args.resume:
        raise ValueError(f"raw output exists; pass --resume: {raw_path}")
    mhash = fe.sha256_file(manifest_path)
    successes: set[tuple] = set()
    attempts: Counter = Counter()
    if raw_path.exists():
        for row in fe.load_jsonl(raw_path):
            if row.get("manifest_sha256") != mhash:
                raise ValueError("existing raw event has different manifest_sha256")
            key = fe.resume_key(row); attempts[key] += 1
            if row.get("status") == "success":
                if key in successes:
                    raise ValueError(f"duplicate successful key: {key}")
                successes.add(key)
    calls = [c for c in fe.load_jsonl(Path(manifest["calls"]["path"])) if c["model_digest"] == args.model_digest]
    written = 0
    with raw_path.open("a" if raw_path.exists() else "x", encoding="utf-8") as fh:
        for call in calls:
            key = fe.resume_key(call)
            if key in successes:
                continue
            while attempts[key] < args.max_attempts and key not in successes:
                started = time.perf_counter(); response = None; metrics: dict = {}; error = None
                try:
                    if model["provider"] == "fake":
                        response = _fake_localization(call)
                    else:
                        response, metrics = fe._ollama_response(call, model, args.timeout_seconds)
                except Exception as exc:  # provider failure becomes an append-only event
                    error = exc
                attempts[key] += 1
                ok = error is None and response is not None
                ev = {k: call[k] for k in ("run_id", "task", "case_id", "model_id", "model_digest",
                                           "prompt_hash", "input_hash")}
                ev.update({
                    "event_version": E1_VERSION, "manifest_sha256": mhash, "provider": model["provider"],
                    "attempt": attempts[key], "status": "success" if ok else "error",
                    "raw_response": response,
                    "raw_response_sha256": fe.sha256_bytes(response.encode()) if response is not None else None,
                    "provider_metrics": metrics,
                    "error_type": type(error).__name__ if error else None,
                    "error_message": fe._safe_error_message(error) if error else None,
                    "retryable": fe._retryable_provider_error(error) if error else None,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 3),
                    "finished_at_utc": fe.utc_now(),
                })
                fh.write(fe.canonical_json(ev) + "\n"); fh.flush()
                if args.fsync:
                    os.fsync(fh.fileno())
                written += 1
                if ok:
                    successes.add(key); break
                if not fe._retryable_provider_error(error):
                    break
                if attempts[key] < args.max_attempts and args.retry_backoff_seconds:
                    time.sleep(args.retry_backoff_seconds * (2 ** (attempts[key] - 1)))
    print(f"PASS e1 run: model={model['model_id']} new_events={written} already_successful={len(successes)}")


# ----------------------------------------------------------------------------- parse
def cmd_parse(args: argparse.Namespace) -> None:
    manifest_path = Path(args.manifest).resolve()
    manifest = _load_manifest(manifest_path)
    dpath = Path(manifest["dataset"]["path"])
    if fe.sha256_file(dpath) != manifest["dataset"]["sha256"]:
        raise ValueError("dataset hash mismatch")
    by_case = {str((r.get("metadata") or {}).get("case_id")): r for r in fe.load_jsonl(dpath)}
    expected = [c for c in fe.load_jsonl(Path(manifest["calls"]["path"])) if c["model_digest"] == args.model_digest]
    keys = {fe.resume_key(c) for c in expected}
    mhash = fe.sha256_file(manifest_path)
    succ: dict[tuple, dict] = {}
    for ev in fe.load_jsonl(Path(args.raw)):
        if ev.get("manifest_sha256") != mhash:
            raise ValueError("raw event manifest hash mismatch")
        k = fe.resume_key(ev)
        if k not in keys:
            raise ValueError(f"raw event outside manifest: {k}")
        if ev.get("status") != "success":
            continue
        if fe.sha256_bytes(ev["raw_response"].encode()) != ev.get("raw_response_sha256"):
            raise ValueError(f"raw response hash mismatch: {k}")
        if k in succ:
            raise ValueError(f"duplicate success: {k}")
        succ[k] = ev
    rows = []; counts: Counter = Counter()
    for call in expected:
        entry = by_case[call["case_id"]]; ev = succ.get(fe.resume_key(call))
        pred = parse_localization(ev["raw_response"]) if ev else None
        status = "parsed" if pred else ("missing_raw" if ev is None else "unparseable")
        counts[status] += 1
        label = entry["label"]; ip = label["injection_point"]; meta = entry.get("metadata") or {}
        cp = pred is not None and pred["parameter"] == ip["parameter"]
        cl = pred is not None and pred["location"] == ip["location"]
        rows.append({
            "parser_version": E1_PARSER_VERSION, "run_id": call["run_id"], "task": TASK,
            "case_id": call["case_id"], "model_id": call["model_id"], "model_digest": call["model_digest"],
            "prompt_hash": call["prompt_hash"], "parse_status": status,
            "pred_parameter": pred["parameter"] if pred else None,
            "pred_location": pred["location"] if pred else None,
            "true_parameter": ip["parameter"], "true_location": ip["location"],
            "correct_parameter": cp, "correct_location": cl, "correct_joint": cp and cl,
            "n_fields": request_fields(fe.request_text(entry)),
            "attack_type": label.get("attack_type"),
            "difficulty_score": (entry.get("evaluation") or {}).get("difficulty_score"),
            "payload_group_id": meta.get("payload_group_id"), "target_group_id": meta.get("target_group_id"),
            "evaluation_split_assignments": call.get("evaluation_split_assignments"),
            "architecture_type": meta.get("architecture_type"),
            "injection_surface": meta.get("injection_surface"),
        })
    out = Path(args.parsed_out).resolve()
    fe.write_new(out, "".join(fe.canonical_json(r) + "\n" for r in rows))
    summary = {"expected": len(expected), "counts": dict(counts),
               "complete": counts["parsed"] == len(expected), "parser_version": E1_PARSER_VERSION}
    fe.write_new(out.with_suffix(out.suffix + ".summary.json"), json.dumps(summary, indent=2) + "\n")
    print(f"{'PASS' if summary['complete'] else 'NOTE'} e1 parse: {summary}")
    # Unlike detection/classification, unparseable localization output is a reportable result
    # (counted incorrect), so incompleteness does not abort; missing_raw does.
    if counts["missing_raw"]:
        raise SystemExit(4)


# ----------------------------------------------------------------------------- analyze
def _metric(rows: list[dict], key: str) -> dict[str, Any]:
    n = len(rows); k = sum(bool(r[key]) for r in rows)
    parsed = [r for r in rows if r["parse_status"] == "parsed"]
    kp = sum(bool(r[key]) for r in parsed)
    return {"n": n, "correct": k, "accuracy_all": k / n if n else None, "wilson95_all": fe._wilson(k, n),
            "n_parsed": len(parsed), "accuracy_parsed": kp / len(parsed) if parsed else None,
            "wilson95_parsed": fe._wilson(kp, len(parsed))}


def cmd_analyze(args: argparse.Namespace) -> None:
    all_rows = []
    for p in args.parsed:
        all_rows += fe.load_jsonl(Path(p))
    out: dict[str, Any] = {"parser_version": E1_PARSER_VERSION, "models": {}}
    for model in sorted({r["model_id"] for r in all_rows}):
        mr = [r for r in all_rows if r["model_id"] == model]
        out["models"][model] = {}
        for proto in ("payload_heldout", "target_heldout"):
            rows = [r for r in mr if (r.get("evaluation_split_assignments") or {}).get(proto) == "test"]
            if not rows:
                continue
            surf = {}
            for s in sorted({r["injection_surface"] for r in rows}):
                sr = [r for r in rows if r["injection_surface"] == s]
                surf[s] = {"n": len(sr), "joint": _metric(sr, "correct_joint")["accuracy_all"]}
            nf = {}
            for k in sorted({r["n_fields"] for r in rows}):
                fr = [r for r in rows if r["n_fields"] == k]
                nf[str(k)] = {"n": len(fr),
                              "parameter": _metric(fr, "correct_parameter")["accuracy_all"],
                              "location": _metric(fr, "correct_location")["accuracy_all"],
                              "joint": _metric(fr, "correct_joint")["accuracy_all"]}
            out["models"][model][proto] = {
                "by_n_fields": nf,
                "n": len(rows), "parse_status": dict(Counter(r["parse_status"] for r in rows)),
                "parameter": _metric(rows, "correct_parameter"),
                "location": _metric(rows, "correct_location"),
                "joint": _metric(rows, "correct_joint"),
                "chance_parameter_mean_1_over_fields": sum(1 / r["n_fields"] for r in rows) / len(rows),
                "by_surface_joint": surf,
            }
    fe.write_new(Path(args.out), json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    print(f"PASS e1 analyze: {args.out}")


# ----------------------------------------------------------------------------- CLI
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build-manifest")
    b.add_argument("--dataset", required=True); b.add_argument("--out-dir", required=True)
    b.add_argument("--source-manifest", action="append", required=True)
    b.add_argument("--run-id"); b.set_defaults(fn=cmd_build)
    r = sub.add_parser("run")
    r.add_argument("--manifest", required=True); r.add_argument("--model-digest", required=True)
    r.add_argument("--raw-out", required=True); r.add_argument("--resume", action="store_true")
    r.add_argument("--fsync", action="store_true")
    r.add_argument("--timeout-seconds", type=float, default=120.0)
    r.add_argument("--max-attempts", type=int, default=3)
    r.add_argument("--retry-backoff-seconds", type=float, default=1.0); r.set_defaults(fn=cmd_run)
    p = sub.add_parser("parse")
    p.add_argument("--manifest", required=True); p.add_argument("--model-digest", required=True)
    p.add_argument("--raw", required=True); p.add_argument("--parsed-out", required=True); p.set_defaults(fn=cmd_parse)
    a = sub.add_parser("analyze")
    a.add_argument("--parsed", action="append", required=True); a.add_argument("--out", required=True)
    a.set_defaults(fn=cmd_analyze)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
