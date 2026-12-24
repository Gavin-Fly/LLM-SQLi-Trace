# Results

This page collects the measured results from the paper. Every number can be recomputed from the files in this repository.

**Protocols.** P (payload-held-out): the test attacks use payloads never seen in training. T (target-held-out): the test attacks hit application targets never seen in training. The test set has 11,017 requests (6,014 attacks, 5,003 benign); a request can be in both P and T.

**Models.** Llama-3.1-8B, Qwen2.5-7B and Qwen2.5-14B are the development models (marked †). Gemma4-12B, GLM4-9B and Mistral-7B were evaluated afterwards under rules fixed in advance. All run locally through Ollama at temperature 0.

## Dataset

<p align="center"><img src="diagrams/results/dataset_flow.png" width="900"></p>
<p align="center"><em>The 20,000 attacks by application, injection surface, attack family and oracle outcome.</em></p>

<p align="center"><img src="diagrams/results/tsne.png" width="900"></p>
<p align="center"><em>t-SNE map of requests, colored by injection surface (a) and by label (b).</em></p>

## LLM results

Output of `python3 experiments/llm_evaluation/score.py`:

| Model | Prot. | Detection acc. | FPR | FNR | Classification acc. | Localization (joint) |
|---|---|---|---|---|---|---|
| Llama-3.1-8B † | P | 0.547 | 0.906 | 0.000 | 0.213 | 0.856 |
| | T | 0.579 | 0.842 | 0.000 | 0.000 | 0.827 |
| Qwen2.5-7B † | P | 0.996 | 0.008 | 0.000 | 0.945 | 1.000 |
| | T | 0.997 | 0.007 | 0.000 | 0.823 | 0.958 |
| Qwen2.5-14B † | P | 0.932 | 0.000 | 0.135 | 0.890 | 1.000 |
| | T | 1.000 | 0.000 | 0.001 | 0.426 | 1.000 |
| Gemma4-12B | P | 1.000 | 0.000 | 0.000 | 1.000 | 1.000 |
| | T | 1.000 | 0.000 | 0.000 | 0.984 | 1.000 |
| GLM4-9B | P | 0.967 | 0.066 | 0.000 | 0.652 | 0.606 |
| | T | 0.970 | 0.060 | 0.000 | 0.135 | 0.674 |
| Mistral-7B | P | 0.987 | 0.025 | 0.000 | 0.000 ‡ | 1.000 |
| | T | 0.991 | 0.018 | 0.000 | 0.000 ‡ | 0.959 |

‡ Mistral-7B answered every classification prompt in prose, so no answer could be parsed.

<p align="center"><img src="diagrams/results/performance.png" width="900"></p>
<p align="center"><em>Detection recall on attacks and on benign requests, and classification accuracy, per protocol (95% Wilson CI).</em></p>

<p align="center"><img src="diagrams/results/by_surface.png" width="900"></p>
<p align="center"><em>False-positive rate on benign requests, and joint localization accuracy on attacks, by injection surface.</em></p>

<p align="center"><img src="diagrams/results/confusion.png" width="900"></p>
<p align="center"><em>Classification confusion matrices. Llama-3.1-8B and GLM4-9B collapse onto union_based.</em></p>

## Rule-based baselines

ModSecurity 3.0.12 with OWASP CRS 4.20.0 at paranoia levels (PL) 1–4, and libinjection, on the same test requests. Details are in [`experiments/waf_baseline/`](experiments/waf_baseline).

| Prot. | Detector | Det. acc. [95% CI] | FPR | FNR |
|---|---|---|---|---|
| P | CRS PL1 | 0.906 [0.898, 0.913] | 0.062 | 0.126 |
| P | CRS PL2 | 0.969 [0.964, 0.973] | 0.062 | 0.000 |
| P | CRS PL3 | 0.911 [0.904, 0.919] | 0.177 | 0.000 |
| P | CRS PL4 | 0.563 [0.550, 0.576] | 0.875 | 0.000 |
| P | libinjection | 0.937 [0.930, 0.943] | 0.000 | 0.126 |
| T | CRS PL1 | 0.904 [0.897, 0.911] | 0.059 | 0.133 |
| T | CRS PL2 | 0.957 [0.952, 0.962] | 0.059 | 0.026 |
| T | CRS PL3 | 0.925 [0.918, 0.931] | 0.124 | 0.026 |
| T | CRS PL4 | 0.628 [0.617, 0.640] | 0.744 | 0.000 |
| T | libinjection | 0.934 [0.928, 0.939] | 0.000 | 0.133 |

<p align="center"><img src="diagrams/results/waf_baselines.png" width="900"></p>
<p align="center"><em>Missed attacks and false alarms of the rule-based detectors, by injection surface.</em></p>

## Prompt sensitivity

Classification accuracy on 1,008 attack requests under four prompt variants. Details are in [`experiments/prompt_sensitivity/`](experiments/prompt_sensitivity).

| Model | P V0 | P V1 | P V2 | P V3 | T V0 | T V1 | T V2 | T V3 |
|---|---|---|---|---|---|---|---|---|
| Llama-3.1-8B † | .377 | .495 | .955 | .687 | 0 | 0 | .776 | .538 |
| Qwen2.5-7B † | .983 | .837 | .955 | .987 | .887 | .667 | .916 | .711 |
| Qwen2.5-14B † | .962 | .955 | .972 | .955 | .596 | .391 | .993 | .638 |
| Gemma4-12B | 1 | 1 | 1 | .998 | .993 | 1 | .998 | .998 |
| GLM4-9B | .682 | .955 | .955 | .705 | .124 | .482 | .764 | .151 |
| Mistral-7B | 0 | 0 | 0 | .238 | 0 | 0 | 0 | .151 |

V0 is the frozen prompt of the main run; V1 adds class definitions; V2 adds five worked examples; V3 lets the model reason, then requires `ANSWER: <type>`.

<p align="center"><img src="diagrams/results/prompt_sensitivity.png" width="900"></p>
<p align="center"><em>Classification accuracy under the four prompt variants.</em></p>

## Explanation and remediation

Explanation: 901 attacks (500 succeeded, 401 failed); the model sees the attack and the oracle's probe evidence and decides whether the attack worked. Remediation: the 11 vulnerable query patterns behind all attacks; every fix is executed in SQLite with attack and normal inputs. Details are in [`experiments/explanation_remediation/`](experiments/explanation_remediation).

| Model | Verdicts right | Failed attacks called successful | Grounded | Fixes correct (of 11) |
|---|---|---|---|---|
| Llama-3.1-8B † | 0.594 | 0.000 | 0.532 | 0 |
| Qwen2.5-7B † | 0.768 | 0.494 | 0.657 | 8 |
| Qwen2.5-14B † | 0.935 | 0.000 | 0.506 | 10 |
| Gemma4-12B | 0.869 | 0.247 | 0.839 | 10 |
| GLM4-9B | 0.637 | 0.813 | 0.461 | 8 |
| Mistral-7B | 0.674 | 0.733 | 0.415 | 2 |

In 75% of the false success claims, the cited evidence is a database error. The prompt contained an example answer of this kind, so we re-ran the task without it: false claims rose from 917 to 1,074 (1,061 with the strict parser), and 70% still cite a database error. The table and figure show the original run.

<p align="center"><img src="diagrams/results/explain_fix.png" width="900"></p>
<p align="center"><em>(a) Successful attacks called failed (left) and failed attacks called successful (right). (b) Outcome of each model's fixes for the 11 vulnerable query patterns.</em></p>
