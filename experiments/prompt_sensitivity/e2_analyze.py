"""E2 parse + analysis. Usage: python3 e2_analyze.py <frozen_dir> <formal_parsed_dir>
Writes <frozen_dir>/analysis/{parsed.csv, summary.csv, per_class.csv, paired_vs_v0.csv, report.txt}."""
import json, re, sys, random, math
from pathlib import Path
import pandas as pd, numpy as np

d, parsed_dir = Path(sys.argv[1]), Path(sys.argv[2])
man = json.load(open(d / "manifest.json"))
LABELS = ["boolean_based", "time_based", "error_based", "stacked_queries", "union_based"]
calls = {json.loads(l)["call_id"]: json.loads(l) for l in open(d / "calls.jsonl")}

def clean(s):  # identical to formal_evaluator._clean_token (strict-parser-0.1.0)
    v = s.strip()
    v = re.sub(r"^```(?:text)?\s*|\s*```$", "", v, flags=re.I)
    return v.strip().strip("`\"' .,:;!\t\r\n").lower()

def parse(variant, resp):
    if resp is None: return None
    if variant in ("V1", "V2"):
        t = clean(resp); return t if t in LABELS else None
    lines = [x for x in resp.strip().splitlines() if x.strip()]
    if not lines: return None
    last = lines[-1].replace("*", "").strip()          # markdown emphasis around ANSWER is ignored
    m = re.match(r"^ANSWER\s*:\s*(.+?)\s*$", last, flags=re.I)
    if not m: return None
    t = clean(m.group(1)); return t if t in LABELS else None
# V3 rule (fixed before any real call): last non-empty line, asterisks removed, must be 'ANSWER: <label>'

rows = []
for f in sorted((d / "raw").glob("*.jsonl")):
    for l in open(f):
        r = json.loads(l)
        if r["status"] != "ok": continue
        c = calls[r["call_id"]]
        p = parse(c["variant"], r["raw_response"])
        rows.append(dict(model=c["model_id"], variant=c["variant"], case_id=c["case_id"], label=c["label"],
                         protocols=",".join(c["protocols"]), pg=c["payload_group_id"], surface=c["surface"],
                         pred=p, parsed=p is not None, correct=p == c["label"],
                         out_tokens=(r.get("provider_metrics") or {}).get("eval_count")))
# V0 = frozen baseline on the same cases
need = {c["case_id"]: c for c in calls.values()}
mid = {m["model_id"]: m for m in man["models"]}
for f in parsed_dir.glob("*.jsonl"):
    for l in open(f):
        r = json.loads(l)
        if r["task"] != "classification" or r["case_id"] not in need: continue
        c = need[r["case_id"]]
        if r["model_id"] not in mid: continue
        p = r["prediction"] if r.get("parse_status") == "parsed" else None
        rows.append(dict(model=r["model_id"], variant="V0", case_id=r["case_id"], label=c["label"],
                         protocols=",".join(c["protocols"]), pg=c["payload_group_id"], surface=c["surface"],
                         pred=p, parsed=p is not None, correct=p == c["label"], out_tokens=None))
df = pd.DataFrame(rows).drop_duplicates(["model", "variant", "case_id"])
out = d / "analysis"; out.mkdir(exist_ok=True)
df.to_csv(out / "parsed.csv", index=False)

def wilson(k, n, z=1.959963984540054):
    if n == 0: return (np.nan, np.nan)
    p = k / n; den = 1 + z*z/n; c = (p + z*z/(2*n)) / den; h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / den
    return (c - h, c + h)

shot_pgs = {s["payload_group_id"] for s in man["few_shot"]}
summ, pcls, paired = [], [], []
for prot in ("P", "T"):
    sub = df[df.protocols.str.contains(prot)]
    for (m, v), g in sub.groupby(["model", "variant"]):
        k, n = int(g.correct.sum()), len(g); lo, hi = wilson(k, n)
        summ.append(dict(prot=prot, model=m, variant=v, n=n, acc=k/n, lo=lo, hi=hi, parse_rate=g.parsed.mean(),
                         union_share=(g.pred == "union_based").mean(),
                         median_out_tokens=g.out_tokens.median() if g.out_tokens.notna().any() else np.nan,
                         acc_excl_shot_pg=g[~g.pg.isin(shot_pgs)].correct.mean()))
        for lab, gl in g.groupby("label"):
            pcls.append(dict(prot=prot, model=m, variant=v, label=lab, n=len(gl), recall=gl.correct.mean()))
    # paired difference vs V0, cluster bootstrap over payload groups
    for m in sub.model.unique():
        base = sub[(sub.model == m) & (sub.variant == "V0")].set_index("case_id").correct
        if base.empty: continue
        for v in ("V1", "V2", "V3"):
            cur = sub[(sub.model == m) & (sub.variant == v)].set_index("case_id")
            if cur.empty: continue
            j = cur.join(base.rename("c0"), how="inner")
            j["diff"] = j.correct.astype(float) - j.c0.astype(float)
            groups = {pg: gg["diff"].values for pg, gg in j.groupby("pg")}
            keys = sorted(groups); rng = random.Random(20261207); bs = []
            for _ in range(2000):
                samp = [groups[rng.choice(keys)] for _ in keys]
                bs.append(np.concatenate(samp).mean())
            paired.append(dict(prot=prot, model=m, variant=v, n=len(j), groups=len(keys), diff=j["diff"].mean(),
                               lo=np.percentile(bs, 2.5), hi=np.percentile(bs, 97.5)))
S = pd.DataFrame(summ); C = pd.DataFrame(pcls); D = pd.DataFrame(paired)
S.to_csv(out / "summary.csv", index=False); C.to_csv(out / "per_class.csv", index=False); D.to_csv(out / "paired_vs_v0.csv", index=False)
with open(out / "report.txt", "w") as o:
    pd.set_option("display.width", 220)
    for prot in ("P", "T"):
        o.write(f"\n=== {prot}: accuracy (rows model, cols variant)\n")
        o.write(S[S.prot == prot].pivot(index="model", columns="variant", values="acc").round(3).to_string() + "\n")
        o.write(f"--- {prot}: parse rate\n")
        o.write(S[S.prot == prot].pivot(index="model", columns="variant", values="parse_rate").round(3).to_string() + "\n")
        o.write(f"--- {prot}: union_based share of predictions\n")
        o.write(S[S.prot == prot].pivot(index="model", columns="variant", values="union_share").round(3).to_string() + "\n")
        o.write(f"--- {prot}: paired difference vs V0 [cluster-bootstrap 95% CI over payload groups]\n")
        o.write(D[D.prot == prot].round(3).to_string(index=False) + "\n")
    o.write(f"\nV2 few-shot payload groups: {sorted(shot_pgs)}\n")
    o.write("acc_excl_shot_pg in summary.csv = accuracy on cases whose payload group differs from every few-shot example\n")
print(open(out / "report.txt").read())
