# LLM evaluation: detection, classification and localization

This folder holds everything needed to check the main LLM results in the paper: the exact prompts, the model registry, every model answer, and a script that recomputes the headline numbers from those answers.

## Setup

| Item | Value |
|---|---|
| Models | Llama-3.1-8B, Qwen2.5-7B, Qwen2.5-14B (development cohort, marked † in the paper); Gemma4-12B, GLM4-9B, Mistral-7B (clean held-out cohort). Exact Ollama digests are in `models.json`. |
| Serving | Ollama on one NVIDIA RTX 4090 |
| Decoding | temperature 0, seed 20260927, `stream=false`, no token cap |
| Test cohort | 11,017 requests (6,014 attacks, 5,003 benign): the union of the P and T test sets, listed in `../../dataset/test_cohort.json` |
| Calls | detection: 11,017 per model; classification: 6,014 per model; localization: 6,014 per model |
| Protocols | P = payload-held-out, T = target-held-out. Each result is reported per protocol. |

## Prompts

`prompts/` holds the three templates as Python format strings. `template.format(request=...)` reproduces the exact prompt sent to every model. The SHA-256 of each template file equals the template hash recorded in the frozen run manifests:

| Task | File | SHA-256 |
|---|---|---|
| Detection | `prompts/detection.txt` | `a3d78535…48c6d8c6` |
| Classification | `prompts/classification.txt` | `cad65a6f…ae7c6ab5` |
| Localization | `prompts/localization.txt` | `d4314ff0…a6f34cb8` |

The model sees only the raw HTTP request (`input.request`). No label, environment or code context is given.

## Parsing

Answers are parsed strictly. Unparseable answers count as wrong, and the parse rate is reported separately.

- **Detection and classification** (`strict-parser-0.1.0`): the parser strips whitespace, a surrounding code fence, quotes and trailing punctuation, then lower-cases the text. What remains must equal one allowed label exactly: `attack`/`benign`, or one of the five attack types.
- **Localization** (`strict-localization-parser-0.1.0`): after an optional code fence is removed, the whole answer must be one JSON object with exactly the keys `parameter` (a non-empty string) and `location` (one of `query_string`, `form`, `json_body` and `graphql_var`). Joint accuracy requires both fields to be correct. The parser is `parse_localization` in `code/e1_localization_eval.py`.

## Model outputs

| Path | Contents |
|---|---|
| `outputs/formal/raw/<model>.jsonl.gz` | Detection and classification: every raw model response with timing and Ollama metrics |
| `outputs/formal/parsed/<model>.jsonl.gz` | The same calls after parsing: prediction, ground truth, parse status and correctness |
| `outputs/e1/raw/<model>.jsonl.gz` | Localization: every raw model response |
| `outputs/e1/parsed/<model>.jsonl.gz` | Localization after parsing: predicted and true parameter and location |
| `outputs/SHA256SUMS_uncompressed.txt` | SHA-256 of each file after `gunzip` |

Each record carries `evaluation_split_assignments`, which tells whether the case is in the P test set, the T test set, or both.

## Recompute the headline results

```bash
python3 score.py
```

`score.py` uses only the Python standard library and runs in a few seconds. Its output:

```
model         prot    det_acc     FPR     FNR  cls_acc  cls_unparsed  loc_joint
gemma4:12b    P         1.000   0.000   0.000    1.000             0      1.000
gemma4:12b    T         1.000   0.000   0.000    0.984             0      1.000
glm4:9b       P         0.967   0.066   0.000    0.652             0      0.606
glm4:9b       T         0.970   0.060   0.000    0.135             0      0.674
llama3.1:8b   P         0.547   0.906   0.000    0.213             0      0.856
llama3.1:8b   T         0.579   0.842   0.000    0.000             0      0.827
mistral:7b    P         0.987   0.025   0.000    0.000          2916      1.000
mistral:7b    T         0.991   0.018   0.000    0.000          3471      0.959
qwen2.5:14b   P         0.932   0.000   0.135    0.890             0      1.000
qwen2.5:14b   T         1.000   0.000   0.001    0.426             0      1.000
qwen2.5:7b    P         0.996   0.008   0.000    0.945             0      1.000
qwen2.5:7b    T         0.997   0.007   0.000    0.823             0      0.958
```

Mistral-7B answered every classification prompt in prose, so none of its classification answers could be parsed.

## Evaluation code

`code/` holds the evaluators exactly as frozen for the run. Their SHA-256 values equal those recorded in the run's freeze record.

| File | Role | SHA-256 |
|---|---|---|
| `code/formal_evaluator.py` | Detection and classification: build the call manifest, run, parse, analyze | `36ff7ebc…43ab6773` |
| `code/e1_localization_eval.py` | Localization (imports `formal_evaluator.py`) | `1bb36ba8…d71a3675` |
| `code/firth_backend.py` | Firth regression and cluster bootstrap, used by `analyze` | `d00cc82e…3b825442` |
| `code/frozen_inputs/formal_test_union.json` | The frozen case list (the 11,017 test cases) | `698ba67e…8dca5c1e` |
| `code/frozen_inputs/decision_rule_clean_held_out.txt` | The decision rule, fixed before the run | `fee1b846…c0693f3d` |

The evaluators use only the Python standard library.

### Check that the released files reproduce the exact prompts

```bash
cd experiments/llm_evaluation/code
gunzip -c ../../../dataset/splits/detection.payload_heldout.jsonl.gz > /tmp/p.jsonl
gunzip -c ../../../dataset/splits/detection.target_heldout.jsonl.gz > /tmp/t.jsonl
gunzip -k ../../../dataset/LLM-SQLi-Trace-v2.1.jsonl.gz
python3 formal_evaluator.py build-manifest \
  --dataset ../../../dataset/LLM-SQLi-Trace-v2.1.jsonl --models ../models.json \
  --detection-view-payload /tmp/p.jsonl --detection-view-target /tmp/t.jsonl \
  --case-id-manifest frozen_inputs/formal_test_union.json \
  --decision-rule frozen_inputs/decision_rule_clean_held_out.txt --out-dir /tmp/formal
# PASS build-manifest: 40000 records, 6 models, 102186 calls
```

We ran this check on the released files. All 102,186 calls have the same prompt hash and input hash as in the original run. Only the run ID differs, because it is generated anew.

## Re-running the models

With Ollama serving the six models (`base_url` in `models.json`), run each stage per model:

```bash
python3 formal_evaluator.py run   --manifest /tmp/formal/manifest.json --model-digest <digest> --raw-out raw/<model>.jsonl --resume
python3 formal_evaluator.py parse --manifest /tmp/formal/manifest.json --model-digest <digest> --raw raw/<model>.jsonl --parsed-out parsed/<model>.jsonl
```

`<digest>` is the model's digest from `models.json`. The runner refuses a model whose live Ollama digest differs from it. Ollama tags can point to new weights over time, so an exact rerun needs those exact weights. Localization works the same way with `e1_localization_eval.py` (`build-manifest`, `run`, `parse`, `analyze`).
