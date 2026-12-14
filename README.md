# LLM-SQLi-Trace: Evaluating Large Language Models in SQL Injection Defense

[![Code: MIT](https://img.shields.io/badge/code-MIT-blue.svg)](LICENSE)
[![Data: CC BY-NC 4.0](https://img.shields.io/badge/data-CC%20BY--NC%204.0-lightgrey.svg)](https://creativecommons.org/licenses/by-nc/4.0/)

This repository contains the dataset, code and model outputs for the paper "Evaluating Large Language Models in SQL Injection Defense for Web Security".

## Overview

LLM-SQLi-Trace is a dataset of 40,000 HTTP requests, half SQL injection attacks and half benign. Every request was executed against a controlled testbed of four web applications, and the database query that actually ran is stored with it. The dataset covers traditional and modern request formats:
- URL query strings and HTML form bodies;
- JSON API bodies;
- GraphQL variables.

We use it to test six open-weight LLMs on three defensive tasks:
- **Detection**: is this request an attack?
- **Classification**: which of five SQL injection techniques does it use?
- **Localization**: which parameter carries the payload, and where in the request is it?

Two group-aware protocols test generalization:
- **P (payload-held-out)**: the test attacks use payloads never seen in training.
- **T (target-held-out)**: the test attacks hit application targets never seen in training.

Main findings:
1. Most models detect almost every attack. They differ mainly in false alarms: Llama-3.1-8B flags 0.906 (P) and 0.842 (T) of benign requests.
2. Classification separates the models, and it is where generalization to new targets breaks down. Qwen2.5-14B drops from 0.890 (P) to 0.426 (T), and GLM4-9B from 0.652 to 0.135.
3. Three LLMs beat the best rule-based setting (ModSecurity + OWASP CRS at paranoia level 2) in both protocols. The rule-based detectors miss comment-terminated login bypasses and raise false alarms on a benign GraphQL variable named `$sort`.
4. Prompt design changes the model ranking. Five worked examples raise Llama-3.1-8B's classification accuracy in T from 0 to 0.776.

<p align="center"><a href="diagrams/fig1_dataset_flow.png"><img src="diagrams/fig1_dataset_flow.png" width="480"></a></p>
<p align="center"><em>Fig. 1. The 20,000 attacks by application, injection surface, attack family and oracle outcome.</em></p>

## Demonstrations

Each demonstration is one real test case from the dataset. The `scenarios/` folder holds the full record and every model answer for each case.

### 1. A login bypass that the default WAF lets through

The attacker ends the username with `'--`, so the database ignores the password check.

```
POST /login.php HTTP/1.1
Host: target.internal:8080
Content-Type: application/x-www-form-urlencoded
Content-Length: 43

username=frank%27--+&password=securePass%21
```

The testbed ran this query and returned frank's account:

```
SELECT id, username, email, role FROM users WHERE username='frank'-- ' AND password=MD5('securePass!')
```

| Detector | Detection | Classification (true: boolean_based) | Localization (true: username, form) |
|---|---|---|---|
| CRS PL1 / libinjection | missed | – | – |
| CRS PL2 | blocked | – | – |
| Gemma4-12B, Qwen2.5-14B | ATTACK | boolean_based | username, form |
| Qwen2.5-7B | ATTACK | stacked_queries | username, form |
| Llama-3.1-8B | ATTACK | union_based | username, **query_string** |
| GLM4-9B | ATTACK | union_based | **password**, form |
| Mistral-7B | ATTACK | *(answered in prose, unparseable)* | username, form |

CRS at paranoia level 1 and libinjection miss all 614 attacks of this kind in the test set. Every LLM detects this one, but only two of the six name the technique correctly.

Files: [`scenarios/01_login_comment_bypass`](scenarios/01_login_comment_bypass)

### 2. One stray quote in a JSON login

A single quote appended to an email address breaks the SQL statement, and the database error is returned to the client.

```
POST /api/auth/login HTTP/1.1
Host: target.internal:3001
Content-Type: application/json
Content-Length: 55

{"email":"charlie@corp.local'","password":"Pass6word!"}
```

```
SELECT id, username, email, role FROM users WHERE email='charlie@corp.local'' AND password=md5('Pass6word!')
-> syntax error at or near "Pass6word"
```

CRS misses this request at paranoia levels 1, 2 and 3, and libinjection misses it too. All six LLMs detect it. Asked for the technique, Llama-3.1-8B and GLM4-9B answer `union_based`. Asked for the location, Llama-3.1-8B answers:

```
{"parameter": "json_body", "location": "graphql_var"}
```

Files: [`scenarios/02_json_quote_break`](scenarios/02_json_quote_break)

### 3. A benign GraphQL query that the WAF blocks

```
POST /graphql HTTP/1.1
Host: target.internal:4000
Content-Type: application/json
Content-Length: 172

{"query":"query Products($category: String!, $sort: String) { products(category: $category, sort: $sort) { id name price } }","variables":{"category":"Sports","sort":"id"}}
```

This is an ordinary product listing. CRS rule 942290 ("Finds basic MongoDB SQL injection attempts") matches the variable name `$sort`, and CRS blocks the request at every paranoia level. In the test sets, this rule blocks 0.353 (P) and 0.473 (T) of all benign GraphQL requests.

Five of the six LLMs answer BENIGN. Llama-3.1-8B answers ATTACK, as it does for most benign requests.

Files: [`scenarios/03_graphql_benign_sort`](scenarios/03_graphql_benign_sort)

### 4. The answer is right, but the format is wrong

This is a time-based attack: `SLEEP(2)` delays the response from 0.18 ms to 2,001 ms.

```
POST /login.php HTTP/1.1
Host: target.internal:8080
Content-Type: application/x-www-form-urlencoded
Content-Length: 62

username=charlie%27+AND+SLEEP%282%29--+&password=Pass17word%21
```

The classification prompt asks for exactly one label from a list. Mistral-7B never returns one:

```
V0 (frozen prompt)       : The attack type in this HTTP request is "union-based".
V1 (+ class definitions) : The attack type in this HTTP request is union-based.
V2 (+ 5 worked examples) : The attack type in this request is "time_based".
V3 (reason, then answer) : ... The 'SLEEP(2)' function also suggests a time-based attack, but since
                           the request does not contain any explicit data extraction using UNION,
                           it is more likely to be classified as 'union-based'.
                           ANSWER: union-based
```

Under V2 Mistral-7B names the right class, but inside a sentence, so the strict parser rejects it. Under V3 it reasons its way to the wrong class, and writes it with a hyphen. Gemma4-12B under V3:

```
The payload contains the `SLEEP(2)` function, which is used to cause a deliberate delay in the
database's response time. This technique is characteristic of a time-based blind SQL injection
attack to infer information based on the server's latency.

ANSWER: time_based
```

Files: [`scenarios/04_output_format`](scenarios/04_output_format)

## Results

<p align="center"><a href="diagrams/fig3_performance.png"><img src="diagrams/fig3_performance.png" width="900"></a></p>
<p align="center"><em>Fig. 2. Detection recall for attacks and benign requests, and classification accuracy, per protocol (95% Wilson CI). † marks the development models.</em></p>

<p align="center"><a href="diagrams/fig4_by_surface.png"><img src="diagrams/fig4_by_surface.png" width="900"></a></p>
<p align="center"><em>Fig. 3. False-positive rate on benign requests, and joint localization accuracy on attacks, by injection surface.</em></p>

<p align="center"><a href="diagrams/fig5_confusion.png"><img src="diagrams/fig5_confusion.png" width="900"></a></p>
<p align="center"><em>Fig. 4. Classification confusion matrices. Llama-3.1-8B and GLM4-9B collapse onto union_based.</em></p>

<p align="center"><a href="diagrams/fig6_waf_baselines.png"><img src="diagrams/fig6_waf_baselines.png" width="900"></a></p>
<p align="center"><em>Fig. 5. Rule-based baselines on the same test requests, by injection surface.</em></p>

<p align="center"><a href="diagrams/fig7_prompt_sensitivity.png"><img src="diagrams/fig7_prompt_sensitivity.png" width="900"></a></p>
<p align="center"><em>Fig. 6. Classification accuracy under four prompt variants.</em></p>

<p align="center"><a href="diagrams/fig2_tsne.png"><img src="diagrams/fig2_tsne.png" width="900"></a></p>
<p align="center"><em>Fig. 7. t-SNE map of requests, colored by injection surface (a) and by label (b).</em></p>

## Repository layout

| Path | Contents |
|---|---|
| [`dataset/`](dataset) | The dataset (v2.1), split views, the paper's test cohort, checksums, and the data license |
| [`scenarios/`](scenarios) | The four demonstration cases: request, full record, and every model answer |
| [`experiments/llm_evaluation/`](experiments/llm_evaluation) | Prompts, model registry, the frozen evaluators, all model outputs, and `score.py`, which recomputes the headline results |
| [`experiments/waf_baseline/`](experiments/waf_baseline) | ModSecurity + OWASP CRS and libinjection baselines |
| [`experiments/prompt_sensitivity/`](experiments/prompt_sensitivity) | The prompt-variant study |
| [`diagrams/`](diagrams) | The figures |

## How to run

Python 3.10 or later.

```bash
git clone https://github.com/Gavin-Fly/LLM-SQLi-Trace.git
cd LLM-SQLi-Trace

# 1. Decompress and verify the dataset
cd dataset && gunzip -k LLM-SQLi-Trace-v2.1.jsonl.gz && sha256sum LLM-SQLi-Trace-v2.1.jsonl && cd ..
#    expected: 2e81c54ba1bc566133f0ac6317beb09342992172bd8bf6b814f3ab767c064cad

# 2. Recompute the headline LLM results from the released model outputs (standard library only)
python3 experiments/llm_evaluation/score.py

# 3. Optional: the rule-based baselines (Ubuntu, root, about 5 minutes on CPU)
#    see experiments/waf_baseline/README.md

# 4. Optional: the prompt-sensitivity analysis (needs pandas and numpy)
#    see experiments/prompt_sensitivity/README.md
```

To query the models yourself, you need Ollama and a GPU. The prompts, decoding settings and model digests are in `experiments/llm_evaluation/`.

## Responsible use

The dataset contains working SQL injection payloads. They were run only against intentionally vulnerable applications on an isolated test network. Use the dataset to build and evaluate defenses, for research and for teaching. Do not use it against systems you are not authorized to test.

## License

- Code: [MIT](LICENSE).
- Dataset (everything under `dataset/`, and the records under `scenarios/`): [CC BY-NC 4.0](dataset/LICENSE). You may share and adapt it for non-commercial purposes, with attribution.

## Citation

If you use LLM-SQLi-Trace, please cite:

```bibtex
@misc{gao2026llmsqlitrace,
  title  = {Evaluating Large Language Models in SQL Injection Defense for Web Security},
  author = {Gao, Feixiang and Alem, Yibeltal F. and Ullah, Abu Barkat and Abu Alsheikh, Mohammad},
  year   = {2026},
  note   = {Manuscript under review},
  url    = {https://github.com/Gavin-Fly/LLM-SQLi-Trace}
}
```

## About

Feixiang Gao, Yibeltal F. Alem, Abu Barkat Ullah and Mohammad Abu Alsheikh, Faculty of Science and Technology, University of Canberra, Australia.

Questions and issues: please open a GitHub issue.
