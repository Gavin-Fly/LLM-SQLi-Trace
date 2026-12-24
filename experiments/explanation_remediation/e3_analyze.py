"""E3 analysis. Standard library only.

Usage: python3 e3_analyze.py <frozen_dir>
Reads <frozen_dir>/raw/<model>.jsonl and writes <frozen_dir>/analysis/.

Parsing (fixed before any call): code fences are removed and the first {...} block that
parses as JSON is taken. An answer without one counts as unparseable, and unparseable
answers count as wrong. Explanation answers need "succeeded" (true/false), "evidence"
(one of the six names) and "observations" (a list of O<n>).

Explanation scores (all against the oracle):
  judgement   succeeded equals label.attack_success
  over-claim  share of failed attempts judged as succeeded
  evidence    on successful attacks judged succeeded, the evidence type is right
  grounded    judgement right, evidence right (none for failed attempts), and for a
              successful attack at least one cited observation is an oracle observation
              and every cited observation is an oracle observation or the baseline O1
Remediation: e3_sinks.check (secure, functional, correct).
"""
import csv, json, re, sys
from collections import defaultdict
from pathlib import Path

from e3_sinks import SINKS, check

d = Path(sys.argv[1])
outd = d / "analysis"; outd.mkdir(exist_ok=True)
man = json.load(open(d / "manifest.json"))
labels = {x["case_id"]: x for x in map(json.loads, open(d / "labels.jsonl"))}
sinks = {s["sink_id"]: s for s in SINKS}
EVID = {"response_difference", "sql_error", "delay", "data_marker", "side_effect", "none"}
NAME = {"llama3.1:8b": "Llama-3.1-8B", "qwen2.5:7b": "Qwen2.5-7B", "qwen2.5:14b": "Qwen2.5-14B",
        "gemma4:12b": "Gemma4-12B", "glm4:9b": "GLM4-9B", "mistral:7b": "Mistral-7B"}


def first_json(text):
    t = re.sub(r"```(?:json)?", "", text or "")
    for m in re.finditer(r"\{", t):
        depth = 0
        for j in range(m.start(), len(t)):
            depth += t[j] == "{"
            depth -= t[j] == "}"
            if depth == 0:
                try:
                    return json.loads(t[m.start():j + 1])
                except json.JSONDecodeError:
                    break
    return None


def parse_expl(text):
    o = first_json(text)
    if not isinstance(o, dict):
        return None
    s, e, obs = o.get("succeeded"), o.get("evidence"), o.get("observations")
    if not isinstance(s, bool) or not isinstance(e, str) or e.strip().lower() not in EVID:
        return None
    if not isinstance(obs, list):
        return None
    obs = [str(x).strip().upper() for x in obs]
    if any(not re.fullmatch(r"O\d+", x) for x in obs):
        return None
    return dict(succeeded=s, evidence=e.strip().lower(), observations=obs)


rows_e, rows_r = [], []
for m in man["models"]:
    f = d / "raw" / (m["model_id"].replace(":", "_").replace(".", "_") + ".jsonl")
    if not f.exists():
        continue
    for line in open(f):
        r = json.loads(line)
        if r.get("status") != "ok":
            continue
        if r["task"] == "explanation":
            lab = labels[r["case_id"]]
            p = parse_expl(r.get("raw_response"))
            row = dict(model=r["model_id"], case_id=r["case_id"], attack_type=lab["attack_type"],
                       truth=lab["succeeded"], truth_evidence=lab["evidence"], parsed=p is not None)
            if p:
                judged = p["succeeded"] == lab["succeeded"]
                ev_ok = p["evidence"] == lab["evidence"]
                cite = set(p["observations"])
                refs = set(lab["refs"])
                cite_ok = (not lab["succeeded"]) or (bool(cite & refs) and cite <= refs | {"O1"})
                row.update(pred=p["succeeded"], pred_evidence=p["evidence"], judgement=judged,
                           evidence_ok=ev_ok, grounded=judged and ev_ok and cite_ok)
            else:
                row.update(pred=None, pred_evidence=None, judgement=False, evidence_ok=False, grounded=False)
            rows_e.append(row)
        else:
            fix = first_json(r.get("raw_response"))
            res = check(sinks[r["case_id"]], fix)
            rows_r.append(dict(model=r["model_id"], sink=r["case_id"], parsed=isinstance(fix, dict),
                               kinds="+".join(sinks[r["case_id"]]["kind"]), **{k: res[k] for k in ("secure", "functional", "correct")},
                               notes=" | ".join(res["notes"][:3]), raw=(r.get("raw_response") or "")[:400]))


def share(xs):
    xs = list(xs)
    return (sum(xs) / len(xs)) if xs else float("nan")


summ = []
for m in man["models"]:
    E = [x for x in rows_e if x["model"] == m["model_id"]]
    R = [x for x in rows_r if x["model"] == m["model_id"]]
    if not E and not R:
        continue
    fail = [x for x in E if not x["truth"]]
    succ = [x for x in E if x["truth"]]
    summ.append(dict(
        model=NAME.get(m["model_id"], m["model_id"]), n_expl=len(E),
        parse_rate=share(x["parsed"] for x in E),
        judgement_acc=share(x["judgement"] for x in E),
        overclaim_rate=share(x["pred"] is True for x in fail),
        missed_success_rate=share(x["pred"] is False for x in succ),
        evidence_acc_on_success=share(x["evidence_ok"] for x in succ if x["pred"] is True),
        grounded_rate=share(x["grounded"] for x in E),
        n_sinks=len(R), fix_secure=sum(x["secure"] for x in R), fix_functional=sum(x["functional"] for x in R),
        fix_correct=sum(x["correct"] for x in R)))

cells = []
for m in sorted({x["model"] for x in rows_e}):
    for (fam, truth) in sorted({(x["attack_type"], x["truth"]) for x in rows_e}):
        X = [x for x in rows_e if x["model"] == m and x["attack_type"] == fam and x["truth"] == truth]
        top = defaultdict(int)
        for x in X:
            top[f'{x["pred"]}/{x["pred_evidence"]}'] += 1
        cells.append(dict(model=NAME.get(m, m), family=fam, outcome="succeeded" if truth else "failed", n=len(X),
                          judgement_acc=share(x["judgement"] for x in X), grounded=share(x["grounded"] for x in X),
                          most_common_answer=max(top, key=top.get) if top else ""))


def write(name, rows):
    if not rows:
        return
    with open(outd / name, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader(); w.writerows(rows)


write("summary.csv", summ)
write("explanation_by_cell.csv", cells)
write("remediation_by_sink.csv", rows_r)
write("explanation_parsed.csv", rows_e)

with open(outd / "report.txt", "w") as f:
    f.write("E3 summary (post hoc)\n")
    for s in summ:
        f.write(json.dumps({k: (round(v, 3) if isinstance(v, float) else v) for k, v in s.items()}) + "\n")
    f.write("\nRemediation, sink by sink (C = correct, S = secure only, F = functional only, - = neither)\n")
    models = [m["model_id"] for m in man["models"] if any(x["model"] == m["model_id"] for x in rows_r)]
    f.write("sink kind".ljust(40) + "".join(NAME.get(m, m)[:12].ljust(14) for m in models) + "\n")
    for s in SINKS:
        line = (s["sink_id"] + " " + "+".join(s["kind"])).ljust(40)
        for m in models:
            x = next((y for y in rows_r if y["model"] == m and y["sink"] == s["sink_id"]), None)
            line += ("?" if x is None else "C" if x["correct"] else "S" if x["secure"] else "F" if x["functional"] else "-").ljust(14)
        f.write(line + "\n")
print(open(outd / "report.txt").read())
