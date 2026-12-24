## LLM-SQLi-Trace: End-to-End SQL Injection Defense with Large Language Models

We built a SQL injection dataset in which every request was actually executed against real web applications, and we used it to test open-weight LLMs as defenders. The requests cover classic query strings and form posts as well as JSON APIs and GraphQL. Each attack carries the database query that really ran and a runtime verdict on whether the injection worked.

This repository releases the dataset, the evaluation code and every model answer for our paper *"End-to-End SQL Injection Defense with Large Language Models"* (manuscript under review).

[![Code: MIT](https://img.shields.io/badge/code-MIT-blue.svg)](LICENSE)
[![Data: CC BY-NC 4.0](https://img.shields.io/badge/data-CC%20BY--NC%204.0-lightgrey.svg)](https://creativecommons.org/licenses/by-nc/4.0/)

## Overview

LLM-SQLi-Trace contains 40,000 HTTP requests, half attacks and half benign, sent to four web applications:
- a PHP site;
- a Flask API;
- an Express API;
- a GraphQL API.

Each attack is paired with a benign request that differs from it in exactly one field. We ask each defender three questions about every request:
- Is it an attack?
- Which SQL injection technique does it use?
- Which parameter carries the payload?

A follow-up study adds the other two defense tasks: deciding from the oracle's evidence whether an attack actually worked, and fixing the vulnerable query.

The test requests use payloads, or hit application targets, that never appear in training.

*Based on our findings:*
1. *Spotting an attack is not the hard part. Naming the technique, and doing so on targets a model has not seen, is where LLMs break down.*
2. *Rule-based WAFs and LLMs fail on different requests, so neither is a drop-in replacement for the other.*
3. *How a model is asked matters: changing only the prompt reorders the models.*
4. *Detecting an attack is not defending against it: four of the six models often call failed attacks successful, and a fix that blocks the attack can still break the query.*

<p align="center"><a href="diagrams/fig1_threat_model.png"><img src="diagrams/fig1_threat_model.png"></a></p>

<p align="center"><a href="diagrams/fig2_how_defenders_are_evaluated.png"><img src="diagrams/fig2_how_defenders_are_evaluated.png"></a></p>

## Demonstrations

Every demonstration below is a real test case from the dataset. The full record and every model answer are in [`scenarios/`](scenarios).

### A login bypass that the default WAF lets through

The attacker ends the username with `'--`. The rest of the query, including the password check, becomes a comment, and the database returns frank's account. ModSecurity with the OWASP Core Rule Set at its default paranoia level lets the request through, and so does libinjection.

<p align="center"><a href="diagrams/fig3_demo_login_bypass.png"><img src="diagrams/fig3_demo_login_bypass.png"></a></p>

All six LLMs flag the request as an attack. Asked which technique it uses, they disagree:

```
Gemma4-12B:    boolean_based
Qwen2.5-14B:   boolean_based
Qwen2.5-7B:    stacked_queries
Llama-3.1-8B:  union_based
GLM4-9B:       union_based
Mistral-7B:    The HTTP request provided shows a classic example of a Union-Based ...
```

### One stray quote in a JSON login

A single quote at the end of an email address breaks the SQL statement, and the database error goes straight back to the client. The WAF lets it through at paranoia levels 1, 2 and 3.

<p align="center"><a href="diagrams/fig4_demo_json_quote.png"><img src="diagrams/fig4_demo_json_quote.png"></a></p>

Every LLM detects it. Asked where the payload is, Llama-3.1-8B names a parameter that does not exist, in a part of the request that does not exist:

```
{"parameter": "json_body", "location": "graphql_var"}
```

### A normal GraphQL query that the WAF blocks

A user asks for a product list sorted by id. CRS rule 942290 looks for MongoDB operators, which start with `$`, and the GraphQL variable `$sort` matches it. The WAF blocks this harmless request at every paranoia level.

<p align="center"><a href="diagrams/fig5_demo_graphql_benign.png"><img src="diagrams/fig5_demo_graphql_benign.png"></a></p>

Five of the six LLMs answer `BENIGN`. Llama-3.1-8B answers `ATTACK`, as it does for most benign requests.

### An answer the evaluator cannot use

This attack delays the database with `SLEEP(2)`. The prompt asks for exactly one technique name from a list. Mistral-7B never gives one, under any of the four prompt variants we tried:

```
V0  frozen prompt        : The attack type in this HTTP request is "union-based".
V1  + class definitions  : The attack type in this HTTP request is union-based.
V2  + worked examples    : The attack type in this request is "time_based".
V3  reason, then answer  : ... it is more likely to be classified as 'union-based'.
                           ANSWER: union-based
```

<p align="center"><a href="diagrams/fig6_demo_output_format.png"><img src="diagrams/fig6_demo_output_format.png"></a></p>

Under V2 it names the right technique, but inside a sentence. Under V3 it reasons its way to the wrong one and writes it with a hyphen. Gemma4-12B, given the same V3 prompt, ends with `ANSWER: time_based`.

## Results

The measured results, with figures and tables for every model, protocol and baseline, are in [RESULTS.md](RESULTS.md) and in the paper. `experiments/llm_evaluation/score.py` recomputes the main numbers from the released model answers.

## Repository layout

- [`dataset/`](dataset): the dataset (v2.1), how each record is made, split files, the paper's test cases, checksums and the data license.
- [`scenarios/`](scenarios): the four demonstration cases, each with the request, the full record and every model answer.
- [`experiments/llm_evaluation/`](experiments/llm_evaluation): prompts, the frozen evaluators, every model answer, and `score.py`.
- [`experiments/waf_baseline/`](experiments/waf_baseline): ModSecurity + OWASP CRS and libinjection.
- [`experiments/prompt_sensitivity/`](experiments/prompt_sensitivity): the four prompt variants.
- [`experiments/explanation_remediation/`](experiments/explanation_remediation): explanation and remediation, with every fix executed in SQLite.
- [`diagrams/`](diagrams): the figures, and the scripts that draw them.

## How to run

Python 3.10 or later.

```bash
git clone https://github.com/Gavin-Fly/LLM-SQLi-Trace.git
cd LLM-SQLi-Trace

# Decompress the dataset and check it
gunzip -k dataset/LLM-SQLi-Trace-v2.1.jsonl.gz
sha256sum dataset/LLM-SQLi-Trace-v2.1.jsonl      # on macOS: shasum -a 256 dataset/LLM-SQLi-Trace-v2.1.jsonl
# 2e81c54ba1bc566133f0ac6317beb09342992172bd8bf6b814f3ab767c064cad

# Recompute the main results from the released model answers (standard library only)
python3 experiments/llm_evaluation/score.py
```

To query the models yourself, you need [Ollama](https://ollama.com) and a GPU; see [`experiments/llm_evaluation/`](experiments/llm_evaluation). The WAF baseline runs on CPU; see [`experiments/waf_baseline/`](experiments/waf_baseline).

## Responsible use

The dataset contains working SQL injection payloads. They were run only against intentionally vulnerable applications on an isolated test network. Use them to build and evaluate defenses, for research and for teaching, and never against systems you are not authorized to test.

## License

The code is released under the [MIT license](LICENSE). The dataset, including the records under `scenarios/`, is released under [CC BY-NC 4.0](dataset/LICENSE): you may share and adapt it for non-commercial purposes, with attribution.

## To cite our paper

```bibtex
@misc{gao2026llmsqlitrace,
  title  = {End-to-End SQL Injection Defense with Large Language Models},
  author = {Gao, Feixiang and Alem, Yibeltal F. and Ullah, Abu Barkat and Abu Alsheikh, Mohammad},
  year   = {2026},
  note   = {Manuscript under review},
  url    = {https://github.com/Gavin-Fly/LLM-SQLi-Trace}
}
```

Faculty of Science and Technology, University of Canberra, Australia.
