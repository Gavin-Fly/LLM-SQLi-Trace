"""E3 runner (Ollama, one GPU). Copied from the frozen E2 runner; only the task filter differs.
Standard library only.

Usage:
  python3 e3_run.py <frozen_dir> [--models qwen2.5:7b,glm4:9b] [--tasks explanation,remediation] [--url http://127.0.0.1:11434]

- Verifies calls.jsonl against the SHA-256 recorded in manifest.json before any call.
- Verifies every model's live Ollama digest against the frozen digest.
- Resumable: calls already present with status "ok" in raw/<model>.jsonl are skipped.
- Decoding is identical to the frozen formal run: options = frozen parameters
  (temperature 0, seed 20260927), stream false, no num_predict cap.
"""
import argparse, hashlib, json, sys, time, urllib.request, urllib.error
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("frozen_dir")
ap.add_argument("--models", default="")
ap.add_argument("--tasks", default="explanation,remediation")
ap.add_argument("--url", default="")
ap.add_argument("--timeout", type=float, default=600)
a = ap.parse_args()

d = Path(a.frozen_dir)
man = json.load(open(d / "manifest.json"))
h = hashlib.sha256((d / "calls.jsonl").read_bytes()).hexdigest()
if h != man["calls_sha256"]:
    sys.exit(f"calls.jsonl hash mismatch: {h} != {man['calls_sha256']} -- frozen calls were modified")
calls = [json.loads(l) for l in open(d / "calls.jsonl")]
variants = set(a.tasks.split(","))
models = [m for m in man["models"] if not a.models or m["model_id"] in a.models.split(",")]

def http(url, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"},
                                 method="GET" if data is None else "POST")
    with urllib.request.urlopen(req, timeout=a.timeout) as r:
        return json.loads(r.read())

(d / "raw").mkdir(exist_ok=True)
for m in models:
    base = (a.url or m["base_url"]).rstrip("/")
    tags = http(f"{base}/api/tags")
    live = [x for x in tags.get("models", []) if x.get("name") == m["model_id"] or x.get("model") == m["model_id"]]
    if len(live) != 1 or live[0].get("digest") != m["model_digest"]:
        sys.exit(f"digest check failed for {m['model_id']}: live={[x.get('digest') for x in live]} frozen={m['model_digest']}")
    out = d / "raw" / (m["model_id"].replace(":", "_").replace(".", "_") + ".jsonl")
    done = set()
    if out.exists():
        for l in open(out):
            r = json.loads(l)
            if r["status"] == "ok": done.add(r["call_id"])
    todo = [c for c in calls if c["model_id"] == m["model_id"] and c["variant"] in variants and c["call_id"] not in done]
    print(f"{m['model_id']}: {len(done)} done, {len(todo)} to run", flush=True)
    t0 = time.time()
    with open(out, "a") as o:
        for i, c in enumerate(todo, 1):
            payload = {"model": m["model_id"], "prompt": c["prompt"], "stream": False, "options": m["parameters"]}
            rec = {"call_id": c["call_id"], "model_id": m["model_id"], "task": c["task"],
                   "case_id": c["case_id"], "prompt_hash": c["prompt_hash"], "model_digest": m["model_digest"]}
            for attempt in range(1, 4):
                s = time.time()
                try:
                    r = http(f"{base}/api/generate", payload)
                    rec.update(status="ok", attempt=attempt, raw_response=r.get("response"),
                               duration_ms=round((time.time() - s) * 1000, 1),
                               provider_metrics={k: r.get(k) for k in ("done_reason", "eval_count", "prompt_eval_count", "total_duration")})
                    break
                except (urllib.error.URLError, TimeoutError, OSError) as e:
                    rec.update(status="error", attempt=attempt, error=str(e)[:200])
                    time.sleep(5 * attempt)
            o.write(json.dumps(rec) + "\n"); o.flush()
            if i % 200 == 0:
                el = time.time() - t0
                print(f"  {m['model_id']} {i}/{len(todo)}  {el/60:.1f} min elapsed, ~{el/i*(len(todo)-i)/60:.0f} min left", flush=True)
print("all requested runs finished")
