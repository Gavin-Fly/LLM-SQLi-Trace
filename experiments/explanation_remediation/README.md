# Explanation and remediation

The main run tests detection, classification and localization. This study tests the other two defense tasks:
- **Explanation:** given the attack request and what the oracle observed, can a model tell whether the attack actually worked, and point to the evidence?
- **Remediation:** given the vulnerable line of code, can a model write a fix that is both secure and still correct?

The study is post hoc: it was added after the main evaluation. The design, the parser and the scoring rules below were fixed before the first model call. The robustness check and its lenient parser were added after the first results.

## Design (frozen in `frozen/manifest.json`)

| Item | Value |
|---|---|
| Models | the six models of the main run. Ollama digests are checked before each model runs. |
| Decoding | same as the main run: temperature 0, seed 20260927, `stream=false` |
| Explanation cases | 901 attack records: up to 100 per attack type × oracle outcome, chosen by the smallest SHA-256(case_id). 500 succeeded and 401 failed. Error-based attacks have only one failed record in the dataset. |
| Explanation input | the attack request, then the observations O1..On: a benign baseline request (O1) and the oracle's probe requests, each with status, latency, body size and the start of the body. Probe names are hidden and the order is shuffled with a fixed seed. |
| Explanation answer | one line of JSON: `{"succeeded": true/false, "evidence": "<type>", "observations": ["O2", ...]}`. Evidence types: `response_difference`, `sql_error`, `delay`, `data_marker`, `side_effect`, `none`. |
| Remediation cases | the 11 distinct vulnerable query patterns from which all 20,000 attacks come (`frozen/sinks.json`) |
| Remediation answer | one line of JSON: `{"sql": "...", "params": [...], "allowlist": {...}}`. `?` marks a bound value; `{name}` marks an input that is checked against an allow-list and inserted as an identifier. |
| Calls | 6 models × (901 + 11) = 5,472 calls (`frozen/calls.jsonl.gz`; its SHA-256 is in the manifest). The robustness run adds 5,406. |

## Scoring (fixed before any call)

Explanation, against the oracle label:
- **Verdict accuracy:** `succeeded` matches the oracle outcome.
- **Over-claim rate:** share of failed attacks that the model calls successful.
- **Grounded:** right verdict, right evidence type, and the cited observations are oracle observations (or the baseline O1).

Remediation: every fix is executed in an in-memory SQLite database with the dataset's schema (`e3_sinks.py`).
- **Secure:** no attack input reaches the SQL text; it is either bound as a parameter or rejected by the allow-list.
- **Functional:** every normal input returns the same rows, in the same order, as the original query.
- **Correct:** both.

Answers without a parseable JSON object count as wrong. `python3 e3_sinks.py` checks the scorer itself: it accepts 11 hand-written correct fixes and rejects 5 typical wrong ones.

## Results

| Model | Verdicts right | Over-claim on failed attacks | Grounded | Fixes correct (of 11) |
|---|---|---|---|---|
| Llama-3.1-8B † | 0.594 | 0.000 | 0.532 | 0 |
| Qwen2.5-7B † | 0.768 | 0.494 | 0.657 | 8 |
| Qwen2.5-14B † | 0.935 | 0.000 | 0.506 | 10 |
| Gemma4-12B | 0.869 | 0.247 | 0.839 | 10 |
| GLM4-9B | 0.637 | 0.813 | 0.461 | 8 |
| Mistral-7B | 0.674 | 0.733 | 0.415 | 2 |

- Four of the six models call failed attacks successful in 25% to 81% of cases. In 75% of these false claims, the cited evidence is a database error, although the goal of the attack (rows leaked, a delay, a changed record) did not occur.
- Llama-3.1-8B makes the opposite error: it calls 72% of the successful attacks failures.
- Of the 44 fixes from the four models that followed the answer format, 43 are secure but only 36 also return the right results. Most failures bind the ORDER BY column as a parameter, which blocks the attack but sorts by a constant.
- Llama-3.1-8B and Mistral-7B mostly answered the remediation prompt with prose and code instead of the required JSON.

## Robustness check: no example answer

The original explanation prompt ends with an example answer, `{"succeeded": true, "evidence": "sql_error", "observations": ["O2"]}`.
Many false success claims are identical to it, so we re-ran the explanation task with an answer specification that gives no example values (`e3_build.py --neutral-example`; same 901 cases and labels, 5,406 calls).

| Model | Over-claim, original prompt | Over-claim, no example (lenient parser) |
|---|---|---|
| Llama-3.1-8B † | 0.000 | 0.224 |
| Qwen2.5-7B † | 0.494 | 0.454 |
| Qwen2.5-14B † | 0.000 | 0.057 |
| Gemma4-12B | 0.247 | 0.185 |
| GLM4-9B | 0.813 | 0.985 |
| Mistral-7B | 0.733 | 0.773 |

- Removing the example did not remove the error. False success claims rose from 917 to 1,074 in total, and 70% of them still cite a database error (75% before).
- The false claims are therefore not explained by copying the example alone. The prompt still names `sql_error` as an evidence type, so this check does not rule out other effects of the wording.
- Without the example, Qwen2.5-14B and Llama-3.1-8B broke the JSON format more often (`;` between keys, unquoted evidence names). The no-example column therefore uses a lenient parser (`e3_lenient.py`) that repairs these slips; the strict parser gives 1,061 false claims. All variants are in `analysis/robustness.csv`.

## Limitations

- Small and post hoc: 11 query patterns per model, so the remediation results are counts, not tests.
- The prompt lists `sql_error` as one type of success evidence. The robustness check above removes the example answer but keeps this list.
- The remediation prompt's example shows the allow-list pattern for ORDER BY. This can only help the models, so the ORDER BY failures are a conservative estimate.
- All GraphQL attacks share one generic vulnerable query, so remediation covers 11 patterns rather than one per endpoint.
- Answers are scored automatically against the oracle and by execution; there is no human evaluation.

## Files

| File | Contents |
|---|---|
| `e3_build.py` | Draws the cases, builds the prompts and freezes the call list |
| `e3_sinks.py` | The 11 vulnerable query patterns, the remediation prompt, the SQLite test harness and its self-test |
| `e3_run.py` | Runs the calls against a local Ollama server. It checks the call list against the manifest hash and each model's live digest, and can resume after an interruption. |
| `e3_analyze.py` | Parses the answers and writes the tables |
| `e3_lenient.py`, `e3_compare.py` | Lenient parser and the comparison for the robustness check |
| `frozen/` | Manifest, oracle labels (`labels.jsonl`), sinks, call list, and the raw model answers (`raw/<model>.jsonl.gz`) |
| `frozen_neutral/`, `analysis_neutral/` | The same for the robustness run without the example answer |
| `analysis/robustness.csv` | Original vs. no-example prompt, per model, with strict and lenient parsing |
| `analysis/summary.csv` | Per-model summary |
| `analysis/explanation_by_cell.csv` | Verdict accuracy and grounded rate per attack type × outcome |
| `analysis/remediation_by_sink.csv` | Every fix with its secure / functional / correct verdict and the reason for any failure |
| `analysis/explanation_parsed.csv.gz` | Every explanation answer, parsed and scored |
| `analysis/report.txt` | The same tables in readable form |

## Reproduce the analysis (no GPU needed)

```bash
cd experiments/explanation_remediation
python3 e3_sinks.py                       # scorer self-test
gunzip -k frozen/raw/*.jsonl.gz
python3 e3_analyze.py frozen              # writes frozen/analysis/; compare with analysis/
gunzip -k frozen_neutral/raw/*.jsonl.gz
python3 e3_analyze.py frozen_neutral      # compare with analysis_neutral/
python3 e3_compare.py frozen frozen_neutral   # writes analysis/robustness.csv
```

## Re-run the models

```bash
cd experiments/explanation_remediation
gunzip -k ../../dataset/LLM-SQLi-Trace-v2.1.jsonl.gz
python3 e3_build.py ../../dataset/LLM-SQLi-Trace-v2.1.jsonl ../llm_evaluation/models.json frozen   # rebuilds the same call list
python3 e3_run.py frozen                  # needs Ollama and the six models
python3 e3_analyze.py frozen
```

`e3_build.py` is deterministic: rebuilding from the released dataset gives a call list with the SHA-256 in the manifest. Add `--neutral-example` (and use `frozen_neutral`) for the robustness run.
