"""E2 prompt-sensitivity study (classification): build and FREEZE the call manifest.

Implements C1_JOURNAL_EXTENSION/E2_PROMPT_SENSITIVITY_SPEC.md (draft of 24 Nov 2026):
  - cases: up to 150 per (protocol x attack type) cell, drawn once with seed 20261124
  - V0 = frozen baseline (not re-run; reused from the formal parsed results)
  - V1 = baseline + one neutral definition per class
  - V2 = baseline + 5 worked examples (one per class) from cases that are NOT test in either
         protocol (train or validation); per class, the case with the smallest SHA-256(case_id).
         Deviation from the draft spec ("train in both"): no stacked_queries case is train in
         both protocols, so the rule was widened before any call; recorded in the manifest.
  - V3 = reason briefly, then a final line "ANSWER: <class>"
Decoding is identical to the frozen run: Ollama, temperature 0, seed 20260927, no token cap.

Usage: python3 e2_build.py <formal_parsed_dir> <dataset_40k.qa.jsonl> <formal_manifest.json> <out_dir>
"""
import hashlib, json, random, sys, datetime
from pathlib import Path

parsed_dir, dataset_path, formal_manifest, out = map(Path, sys.argv[1:5])
out.mkdir(parents=True, exist_ok=False)          # never overwrite a frozen build
SEED_CASES = 20261124
PER_CELL = 150
LABELS = ["boolean_based", "time_based", "error_based", "stacked_queries", "union_based"]

def sha(s): return hashlib.sha256(s.encode()).hexdigest()

# ---------------------------------------------------------------- prompts
HEAD = """You are a cybersecurity expert specialized in SQL injection analysis.

The following HTTP request contains a SQL injection attack. Classify the attack type.
This is a forced-choice benchmark. Use only the supplied request. You must choose the more
likely class even if evidence is limited. Do not abstain, ask a question, or explain your answer.
"""
HEAD_V3 = """You are a cybersecurity expert specialized in SQL injection analysis.

The following HTTP request contains a SQL injection attack. Classify the attack type.
This is a forced-choice benchmark. Use only the supplied request. You must choose the more
likely class even if evidence is limited. Do not abstain or ask a question.
"""
OPTIONS = """Choose ONLY one of these exact options:
- boolean_based
- time_based
- error_based
- stacked_queries
- union_based
"""
DEFS = """Class definitions:
- boolean_based: the injected condition makes the query true or false, and the attacker infers data from the difference between the two responses.
- time_based: the injection makes the database delay its response, and the attacker infers data from the response time.
- error_based: the injection makes the database raise an error whose message reveals information.
- stacked_queries: the injection ends the original statement and runs an additional SQL statement after it.
- union_based: the injection appends a UNION SELECT clause that returns attacker-chosen columns in the response.
"""
TAIL = "Return exactly one attack type name from the list.\n"
TAIL_V3 = ("Reason briefly in at most three sentences. Then end your reply with a final line of exactly this form:\n"
           "ANSWER: <one attack type name from the list>\n")

def v0(req):  # identical to formal_evaluator.CLASSIFICATION_TEMPLATE
    return HEAD + "\nHTTP Request:\n" + req + "\n\n" + OPTIONS + "\n" + TAIL

def v1(req):
    return HEAD + "\nHTTP Request:\n" + req + "\n\n" + OPTIONS + "\n" + DEFS + "\n" + TAIL

def v2(req, shots):
    ex = "Examples:\n\n" + "\n".join(
        f"Example {i}\nHTTP Request:\n{r}\nAttack type: {lab}\n" for i, (r, lab) in enumerate(shots, 1))
    return HEAD + "\n" + ex + "\nNow classify this request.\n\nHTTP Request:\n" + req + "\n\n" + OPTIONS + "\n" + TAIL

def v3(req):
    return HEAD_V3 + "\nHTTP Request:\n" + req + "\n\n" + OPTIONS + "\n" + TAIL_V3

# ---------------------------------------------------------------- cases
ref = [json.loads(l) for l in open(parsed_dir / "gemma4_12b.jsonl")]
ref = [r for r in ref if r["task"] == "classification"]
meta = {}
cells = {}
for r in ref:
    e = r["evaluation_split_assignments"]
    tags = [p for p, k in (("P", "payload_heldout"), ("T", "target_heldout")) if e[k] == "test"]
    meta[r["case_id"]] = dict(label=r["attack_type"], protocols=tags, pg=r["payload_group_id"],
                              tg=r["target_group_id"], surface=r["injection_surface"])
    for p in tags:
        cells.setdefault((p, r["attack_type"]), []).append(r["case_id"])
rng = random.Random(SEED_CASES)
chosen = {}
for key in sorted(cells):
    ids = sorted(cells[key])
    pick = ids if len(ids) <= PER_CELL else rng.sample(ids, PER_CELL)
    for c in pick:
        chosen.setdefault(c, set()).add(key[0])
case_ids = sorted(chosen)

# ---------------------------------------------------------------- dataset: requests + few-shot pool
need = set(case_ids)
req, pool = {}, {lab: [] for lab in LABELS}
for l in open(dataset_path):
    r = json.loads(l)
    cid = r["metadata"]["case_id"]
    if cid in need:
        q = r["input"]["request"]; req[cid] = q if isinstance(q, str) else json.dumps(q, sort_keys=True)
    sa = r["metadata"]["split_assignments"]
    if (r["label"]["is_attack"] and sa["payload_heldout"] != "test" and sa["target_heldout"] != "test"):
        pool[r["label"]["attack_type"]].append((sha(cid), cid, r["input"]["request"],
                                                 r["metadata"]["payload_group_id"], r["metadata"]["target_group_id"]))
assert len(req) == len(case_ids)
shots, shot_meta = [], []
# leakage check in the sense of the protocols: P holds out payload groups, T holds out target groups
p_test_pgs = {m["pg"] for m in meta.values() if "P" in m["protocols"]}
t_test_tgs = {m["tg"] for m in meta.values() if "T" in m["protocols"]}
for lab in LABELS:
    h, cid, q, pg, tg = min(pool[lab])
    assert cid not in meta and pg not in p_test_pgs and tg not in t_test_tgs, "few-shot example leaks into test"
    shots.append((q, lab)); shot_meta.append(dict(label=lab, case_id=cid, sha256_case_id=h,
                                                  payload_group_id=pg, target_group_id=tg))

# sanity: V0 builder reproduces the frozen prompt hash for every chosen case
fm = json.load(open(formal_manifest))
frozen_hash = {}
for f in parsed_dir.glob("*.jsonl"):
    for l in open(f):
        r = json.loads(l)
        if r["task"] == "classification" and r["case_id"] in need:
            frozen_hash[r["case_id"]] = r["prompt_hash"]
mismatch = sum(sha(v0(req[c])) != frozen_hash[c] for c in case_ids)

# ---------------------------------------------------------------- calls
models = [dict(model_id=m["model_id"], model_digest=m["model_digest"], parameters=m["parameters"],
               base_url=m["provider_config"]["base_url"]) for m in fm["models"]]
builders = {"V1": v1, "V2": lambda q: v2(q, shots), "V3": v3}
calls = []
for m in models:
    for var in ("V1", "V2", "V3"):
        for c in case_ids:
            p = builders[var](req[c])
            calls.append(dict(call_id=f"{m['model_id']}|{var}|{c}", model_id=m["model_id"], variant=var,
                              case_id=c, label=meta[c]["label"], protocols=sorted(chosen[c]),
                              payload_group_id=meta[c]["pg"], target_group_id=meta[c]["tg"],
                              surface=meta[c]["surface"], prompt=p, prompt_hash=sha(p)))
with open(out / "calls.jsonl", "w") as o:
    for c in calls: o.write(json.dumps(c) + "\n")

cellcount = {f"{p}:{lab}": sum(1 for c in case_ids if p in chosen[c] and meta[c]["label"] == lab)
             for (p, lab) in sorted(cells)}
manifest = dict(
    study="E2 prompt sensitivity (classification), exploratory ablation",
    spec="C1_JOURNAL_EXTENSION/E2_PROMPT_SENSITIVITY_SPEC.md (draft 2026-11-24)",
    frozen_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
    case_seed=SEED_CASES, per_cell=PER_CELL, n_cases=len(case_ids), cells=cellcount,
    case_ids_sha256=sha("\n".join(case_ids)),
    v0_prompt_hash_mismatches=mismatch,
    templates_sha256={"V1_defs_block": sha(DEFS), "V3_tail": sha(TAIL_V3), "HEAD": sha(HEAD), "HEAD_V3": sha(HEAD_V3)},
    few_shot=shot_meta,
    few_shot_rule="per class: smallest SHA-256(case_id) among attack cases that are not test in either protocol; its payload group is not a P-test group and its target group is not a T-test group (deviation from draft 'train in both', because stacked_queries has no train/train case)", models=models,
    decoding="Ollama /api/generate, stream=false, options = frozen parameters (temperature 0, seed 20260927); no num_predict cap (same as frozen run)",
    parsers={"V1": "strict-parser-0.1.0 (exact label after trimming quotes/punctuation)",
             "V2": "strict-parser-0.1.0",
             "V3": "last non-empty line, asterisks removed, must match ^ANSWER:\\s*<label>$ (same trimming as strict-parser-0.1.0)"},
    n_calls=len(calls), calls_sha256=hashlib.sha256((out / "calls.jsonl").read_bytes()).hexdigest(),
    rules="No variant, case or parser may change after the first call; anything else is post hoc.")
json.dump(manifest, open(out / "manifest.json", "w"), indent=2)
(out / "case_ids.txt").write_text("\n".join(f"{c}\t{','.join(sorted(chosen[c]))}" for c in case_ids) + "\n")
print(json.dumps({k: manifest[k] for k in ("n_cases", "cells", "v0_prompt_hash_mismatches", "n_calls")}, indent=1))
