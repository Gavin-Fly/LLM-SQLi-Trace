"""Robustness check: original explanation prompt vs. a prompt whose answer specification gives no
example values (built with e3_build.py --neutral-example). Post hoc.

python3 e3_compare.py frozen frozen_neutral   (raw/*.jsonl must be unpacked in both)

Writes analysis/robustness.csv. The original run is scored with the original parser (fixed before that run). The
neutral run is scored with both that parser ("strict") and e3_lenient.lenient, which
repairs formatting slips that the neutral specification caused (';' between keys, unquoted
evidence names, a missing closing brace).
"""
import csv, glob, json, os, re, sys
from e3_lenient import lenient

EVID = {"response_difference", "sql_error", "delay", "data_marker", "side_effect", "none"}
OLD_EXAMPLE = {"succeeded": True, "evidence": "sql_error", "observations": ["O2"]}
NAME = {"llama3.1:8b": "Llama-3.1-8B", "qwen2.5:7b": "Qwen2.5-7B", "qwen2.5:14b": "Qwen2.5-14B",
        "gemma4:12b": "Gemma4-12B", "glm4:9b": "GLM4-9B", "mistral:7b": "Mistral-7B"}


def strict(text):  # same rule as e3_analyze.parse_expl
    t = re.sub(r"```(?:json)?", "", text or "")
    for m in re.finditer(r"\{", t):
        d = 0
        for j in range(m.start(), len(t)):
            d += t[j] == "{"
            d -= t[j] == "}"
            if d == 0:
                try:
                    o = json.loads(t[m.start():j + 1])
                except json.JSONDecodeError:
                    break
                s, e, obs = o.get("succeeded"), o.get("evidence"), o.get("observations")
                if not isinstance(s, bool) or not isinstance(e, str) or e.strip().lower() not in EVID:
                    return None
                if not isinstance(obs, list):
                    return None
                obs = [str(x).strip().upper() for x in obs]
                if any(not re.fullmatch(r"O\d+", x) for x in obs):
                    return None
                return dict(succeeded=s, evidence=e.strip().lower(), observations=obs)
    return None


def score(run, labels, parser):
    out = {}
    for f in sorted(glob.glob(os.path.join(run, "raw", "*.jsonl"))):
        rows = [json.loads(l) for l in open(f)]
        rows = [(labels[r["case_id"]], parser(r.get("raw_response")), r["model_id"]) for r in rows
                if r.get("task") == "explanation" and r.get("status") == "ok"]
        if not rows:
            continue
        F = [(l, p) for l, p, _ in rows if not l["succeeded"]]
        S = [(l, p) for l, p, _ in rows if l["succeeded"]]
        oc = [p for l, p in F if p and p["succeeded"]]
        g = 0
        for l, p, _ in rows:
            if p and p["succeeded"] == l["succeeded"] and p["evidence"] == l["evidence"]:
                cite, refs = set(p["observations"]), set(l["refs"])
                if not l["succeeded"] or (cite & refs and cite <= refs | {"O1"}):
                    g += 1
        out[rows[0][2]] = dict(parse_rate=sum(1 for _, p, _ in rows if p) / len(rows),
                               verdict_acc=sum(1 for l, p, _ in rows if p and p["succeeded"] == l["succeeded"]) / len(rows),
                               overclaim_rate=len(oc) / len(F), overclaims=len(oc),
                               overclaims_sql_error=sum(p["evidence"] == "sql_error" for p in oc),
                               overclaims_equal_old_example=sum(p == OLD_EXAMPLE for p in oc),
                               missed_success_rate=sum(1 for l, p in S if p and not p["succeeded"]) / len(S),
                               grounded_rate=g / len(rows))
    return out


orig, neu = sys.argv[1:3]
labels = {x["case_id"]: x for x in map(json.loads, open(os.path.join(orig, "labels.jsonl")))}
runs = [("original", "strict", score(orig, labels, strict)),
        ("neutral", "strict", score(neu, labels, strict)),
        ("neutral", "lenient", score(neu, labels, lenient))]
os.makedirs("analysis", exist_ok=True)
with open("analysis/robustness.csv", "w", newline="") as f:
    w = None
    for prompt, parser, res in runs:
        for mid, v in res.items():
            row = dict(model=NAME.get(mid, mid), prompt=prompt, parser=parser,
                       **{k: (round(x, 4) if isinstance(x, float) else x) for k, x in v.items()})
            if w is None:
                w = csv.DictWriter(f, fieldnames=list(row)); w.writeheader()
            w.writerow(row)
for prompt, parser, res in runs:
    n = sum(v["overclaims"] for v in res.values())
    s = sum(v["overclaims_sql_error"] for v in res.values())
    print(f"{prompt:8} {parser:7}: {n} over-claims, {s} cite sql_error ({100 * s / n:.0f}%)")
print(open("analysis/robustness.csv").read())
