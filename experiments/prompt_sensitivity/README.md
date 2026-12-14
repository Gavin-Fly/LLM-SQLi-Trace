# Prompt sensitivity of attack-type classification

This study asks whether the classification failures in the main run come from the models or from the single frozen prompt. In the main run, Mistral-7B answered in prose, and Llama-3.1-8B and GLM4-9B collapsed onto `union_based`.

The study is an exploratory ablation that was added after the evaluation plan was frozen. The design below was fixed before the first model call, and the main results stay primary.

## Design (frozen in `frozen/manifest.json`)

| Item | Value |
|---|---|
| Task | five-way attack-type classification |
| Cases | 1,008 attack cases: up to 150 per protocol × attack-type cell, drawn once with seed 20261124. 42 cases are in both P and T. |
| Models | the six models of the main run. Ollama digests are checked before each model runs. |
| Decoding | same as the main run: temperature 0, seed 20260927, `stream=false`, no token cap |
| V0 | the frozen prompt of the main run (`../llm_evaluation/prompts/classification.txt`). It is not re-run; its answers are reused. |
| V1 | V0 plus one neutral definition per class |
| V2 | V0 plus 5 worked examples, one per class |
| V3 | the model may reason in at most three sentences, then must end with `ANSWER: <class>` |
| Calls | 6 models × 3 variants × 1,008 cases = 18,144 calls (`frozen/calls.jsonl.gz`; its SHA-256 is in the manifest) |

### V2 example selection

For each class, the example is the case with the smallest SHA-256(case_id) among the attack cases that are not in the test set of either protocol.

We checked the examples for leakage:
- No example's payload group is a P-test payload group.
- No example's target group is a T-test target group.

The T protocol shares payload templates with training by design, so some T-test cases share a payload group with an example. `analysis/summary.csv` therefore also reports `acc_excl_shot_pg`, the accuracy on cases whose payload group differs from every example's.

### Parsers (fixed before any call)

- V1 and V2 use the strict parser of the main run (`strict-parser-0.1.0`).
- V3 reads the last non-empty line. Asterisks are removed from it, and it must then match `ANSWER: <label>`.

Unparseable answers count as wrong. The parse rate is reported separately.

## Files

| File | Contents |
|---|---|
| `e2_build.py` | Draws the cases, builds the prompts and freezes the call list |
| `e2_run.py` | Runs the calls against a local Ollama server. Before any call, it checks the call list against the manifest hash and each model's live digest against the frozen digest. It can resume after an interruption. |
| `e2_analyze.py` | Parses the answers and writes the tables in `analysis/` |
| `frozen/` | Manifest, case IDs, call list, and the raw model answers (`raw/<model>.jsonl.gz`) |
| `analysis/summary.csv` | Accuracy with Wilson 95% CI, parse rate, `union_based` share, median output tokens, and `acc_excl_shot_pg`, per protocol × model × variant |
| `analysis/per_class.csv` | Recall per class |
| `analysis/paired_vs_v0.csv` | Paired accuracy difference to V0 on the same cases, with a cluster-bootstrap 95% CI over payload groups (2,000 replicates). P has only 6 payload groups, so read these intervals descriptively. |
| `analysis/report.txt` | The same tables in readable form |
| `analysis/parsed.csv.gz` | Every answer with its parsed label and whether it is correct |

## Reproduce the analysis (no GPU needed)

```bash
cd experiments/prompt_sensitivity
gunzip -k frozen/calls.jsonl.gz frozen/raw/*.jsonl.gz
mkdir -p /tmp/formal_parsed
for f in ../llm_evaluation/outputs/formal/parsed/*.jsonl.gz; do
  gunzip -c "$f" > /tmp/formal_parsed/$(basename "$f" .gz)
done
python3 e2_analyze.py frozen /tmp/formal_parsed
```

The script writes `frozen/analysis/`. Its tables are identical to those in `analysis/`.

## Re-run the model calls (GPU)

```bash
gunzip -k frozen/calls.jsonl.gz
ollama pull llama3.1:8b qwen2.5:7b qwen2.5:14b gemma4:12b glm4:9b mistral:7b
python3 e2_run.py frozen                         # all models and variants
python3 e2_run.py frozen --variants V1,V2        # or a subset
python3 e2_run.py frozen --models qwen2.5:7b     # or one model
```

We estimated about 7 hours for the full run on one RTX 4090. About half of that is Gemma4-12B, which emits about 340 hidden reasoning tokens per call.

The runner stops if a model's live digest differs from the frozen one. Ollama tags can point to new weights over time, so an exact rerun needs the frozen digests listed in `../llm_evaluation/models.json`.

## Results: accuracy

| Model | P V0 | P V1 | P V2 | P V3 | T V0 | T V1 | T V2 | T V3 |
|---|---|---|---|---|---|---|---|---|
| Llama-3.1-8B | .377 | .495 | .955 | .687 | 0 | 0 | .776 | .538 |
| Qwen2.5-7B | .983 | .837 | .955 | .987 | .887 | .667 | .916 | .711 |
| Qwen2.5-14B | .962 | .955 | .972 | .955 | .596 | .391 | .993 | .638 |
| Gemma4-12B | 1 | 1 | 1 | .998 | .993 | 1 | .998 | .998 |
| GLM4-9B | .682 | .955 | .955 | .705 | .124 | .482 | .764 | .151 |
| Mistral-7B | 0 | 0 | 0 | .238 | 0 | 0 | 0 | .151 |

### Main observations

- Worked examples (V2) help most. Llama-3.1-8B in T rises from 0 to .776.
  - 147 of the 450 T cases share a payload group with an example.
  - On the other 303 cases, Llama still rises from 0 to .667.
- Mistral-7B ignores the one-token output format under V0–V2. Under V3 it parses on .493 of P cases and .822 of T cases.
  - Every V3 answer that did not parse was `union-based`, written with a hyphen instead of an underscore.
- Gemma4-12B is stable across all variants.
- The model ranking depends on the prompt, so results from one frozen prompt should not be read as a fixed model ranking.
