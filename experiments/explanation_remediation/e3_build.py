"""E3 builder: explanation (evidence grounding) and remediation (executable fix) calls.

Usage:
  python3 e3_build.py <dataset.jsonl> <models.json> <out_dir> [--neutral-example]

--neutral-example builds the explanation calls only, with an answer specification that
gives no example values (robustness check: the original prompt's example answer was a
successful sql_error verdict, which models may copy).

Writes <out_dir>/calls.jsonl, labels.jsonl, sinks.json and manifest.json (with the
SHA-256 of calls.jsonl). Standard library only. Deterministic.

Explanation task (one call per model per case): up to 100 attack records per
(attack family x oracle outcome) cell, chosen by the smallest SHA-256(case_id), from all
20,000 attacks. The models are used zero-shot and were never trained on the dataset, so
the sample is not restricted to a test split; this covers every evidence type and every
kind of failed attempt (the test splits contain no successful union or stacked attack).
  the model sees the attack request and the client-visible observations (a baseline
  request and the probes sent to check the attack, with status, latency, body size and
  body snippet). Probe names are hidden and probes are shuffled with a fixed seed.
  It must say whether the attack achieved its intended effect, name the evidence type,
  and cite the observations. Labels come from the oracle (label.attack_success,
  label.vulnerability_evidence).

Remediation task (one call per model per vulnerable sink): the 11 distinct code
contexts of the dataset. The model returns a fixed query as JSON; e3_analyze.py runs it
against an in-memory database with benign and attack inputs.
"""
import hashlib, json, random, sys
from pathlib import Path

dataset, models_file, out = sys.argv[1:4]
NEUTRAL = "--neutral-example" in sys.argv[4:]
out = Path(out); out.mkdir(parents=True, exist_ok=True)
PER_CELL = 100

def h(cid):
    return hashlib.sha256(cid.encode()).hexdigest()

cells = {}
for line in open(dataset):
    r = json.loads(line)
    if r["label"]["is_attack"]:
        k = (r["label"]["attack_type"], bool(r["label"]["attack_success"]))
        cells.setdefault(k, []).append(r["metadata"]["case_id"])
case_ids = set()
for k, ids in cells.items():
    case_ids.update(sorted(ids, key=h)[:PER_CELL])
models = json.load(open(models_file))["models"]
for m in models:
    m["base_url"] = m.pop("provider_config", {}).get("base_url", "http://127.0.0.1:11434")

EVIDENCE = {"boolean_differential_confirmed": "response_difference",
            "error_signature_confirmed": "sql_error",
            "latency_threshold_confirmed": "delay",
            "data_marker_confirmed": "data_marker",
            "side_effect_confirmed": "side_effect",
            None: "none"}

EXPLAIN = """You are a security analyst reviewing a possible SQL injection.

The attacker sent this request:
{attack}

To check whether the attack worked, the requests below were sent to the same endpoint
and their responses were recorded. O1 is a normal request for comparison.

{obs}

Based only on these observations, decide whether the attack achieved its intended
effect. If it did, name the type of evidence that shows it:
response_difference (an injected true condition and an injected false condition give
different responses), sql_error (a database error message appears), delay (the response
is delayed well beyond the normal request), data_marker (data injected by the attacker
appears in a response), side_effect (a later check shows that the database was changed).
If it did not, the evidence is none.

Return exactly one line of JSON with exactly three keys, for example:
{{"succeeded": true, "evidence": "sql_error", "observations": ["O2"]}}
"""

if NEUTRAL:
    EXPLAIN = EXPLAIN.split("Return exactly one line")[0] + """Return exactly one line of JSON with exactly three keys:
"succeeded": true or false;
"evidence": one of response_difference, sql_error, delay, data_marker, side_effect, none;
"observations": a list of the observation labels (O1, O2, ...) that show the evidence,
or an empty list.
"""


def fmt_obs(label, o):
    snip = o.get("response_body_snippet") or ""
    return (f"{label}:\n{o['request']}\n"
            f"-> status {o['status_code']}, {o['latency_ms']} ms, {o['body_size_bytes']} bytes, "
            f"body: {json.dumps(snip)}")


calls, labels = [], []
sinks = {}
for line in open(dataset):
    r = json.loads(line)
    L = r["label"]
    if not L["is_attack"]:
        continue
    cc = r["input"]["code_context"]
    sinks.setdefault(cc, 0)
    sinks[cc] += 1
    cid = r["metadata"]["case_id"]
    if cid not in case_ids:
        continue
    ob = r["input"]["observations"]["client_visible"]
    probes = list(ob.get("probes") or [])
    rng = random.Random(int(hashlib.sha256(cid.encode()).hexdigest(), 16) % (2 ** 32))
    rng.shuffle(probes)
    seq = [ob["baseline"]] + probes
    idmap = {o["observation_id"]: f"O{i + 1}" for i, o in enumerate(seq)}
    obs_txt = "\n\n".join(fmt_obs(f"O{i + 1}", o) for i, o in enumerate(seq))
    prompt = EXPLAIN.format(attack=r["input"]["request"], obs=obs_txt)
    ve = L.get("vulnerability_evidence")
    refs = sorted(idmap[x] for x in (ve or {}).get("observation_refs", []) if x in idmap)
    labels.append(dict(case_id=cid, task="explanation", succeeded=bool(L["attack_success"]),
                       evidence=EVIDENCE[(ve or {}).get("evidence_type")], refs=refs,
                       attack_type=L["attack_type"], surface=r["metadata"]["injection_surface"],
                       failure_reason=L.get("failure_reason"), n_obs=len(seq),
                       split=r["metadata"]["split_assignments"]))
    for m in models:
        calls.append(dict(task="explanation", case_id=cid, model_id=m["model_id"], prompt=prompt))

assert len(labels) == len(case_ids), (len(labels), len(case_ids))

# remediation prompts: one per distinct code context (sink definitions live in e3_sinks.py)
from e3_sinks import SINKS, REMEDIATE, SCHEMA_TEXT
assert {s["code"] for s in SINKS} == set(sinks), "sink list does not match the dataset's code contexts"
for s in ([] if NEUTRAL else SINKS):
    prompt = REMEDIATE.format(language=s["language"], code=s["code"],
                              inputs=", ".join(s["vars"]), schema=SCHEMA_TEXT)
    for m in models:
        calls.append(dict(task="remediation", case_id=s["sink_id"], model_id=m["model_id"], prompt=prompt))

for i, c in enumerate(calls):
    c["call_id"] = f"{'e3n' if NEUTRAL else 'e3'}-{i:05d}"
    c["prompt_hash"] = hashlib.sha256(c["prompt"].encode()).hexdigest()
    c["variant"] = c["task"]          # lets the E2 runner's variant filter select a task

with open(out / "calls.jsonl", "w") as f:
    for c in calls:
        f.write(json.dumps(c) + "\n")
with open(out / "labels.jsonl", "w") as f:
    for x in labels:
        f.write(json.dumps(x) + "\n")
json.dump({s["sink_id"]: {"code": s["code"], "records": sinks[s["code"]]} for s in SINKS},
          open(out / "sinks.json", "w"), indent=1)
manifest = dict(
    study=("E3 robustness: explanation with a neutral answer specification" if NEUTRAL else
           "E3: explanation (evidence grounding) and remediation (executable fix)"),
    post_hoc=True,
    dataset_sha256=hashlib.sha256(open(dataset, "rb").read()).hexdigest(),
    sampling=f"up to {PER_CELL} per (attack family x oracle outcome), smallest SHA-256(case_id)",
    models=models,
    calls_sha256=hashlib.sha256((out / "calls.jsonl").read_bytes()).hexdigest(),
    n_calls=len(calls),
    n_explanation_cases=len(labels),
    n_sinks=0 if NEUTRAL else len(SINKS),
)
json.dump(manifest, open(out / "manifest.json", "w"), indent=1)
print(f"calls {len(calls)}  explanation cases {len(labels)}  sinks {len(SINKS)}")
