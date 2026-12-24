# LLM-SQLi-Trace v2.1

LLM-SQLi-Trace is a dataset of 40,000 HTTP requests: 20,000 SQL injection attacks and 20,000 benign requests. Every request was executed against a controlled testbed of four web applications.

For each attack, a runtime oracle records whether the injection took effect, using the database query that actually ran and the response. The injection was confirmed for 17,951 attacks; 2,049 attacks had no effect. Both kinds are attacks (`is_attack = true`); `label.attack_success` tells them apart.

Each attack is paired with a benign request that differs from it in exactly one field.

<p align="center"><a href="../diagrams/fig1_how_records_are_made.png"><img src="../diagrams/fig1_how_records_are_made.png"></a></p>

## Files

| File | Contents |
|---|---|
| `LLM-SQLi-Trace-v2.1.jsonl.gz` | The dataset, one JSON record per line (14 MB compressed, 325 MB uncompressed) |
| `splits/detection.payload_heldout.jsonl.gz` | The detection split view for protocol P (payload-held-out): train, validation or test for every record |
| `splits/detection.target_heldout.jsonl.gz` | The detection split view for protocol T (target-held-out) |
| `test_cohort.json` | The 11,017 test cases used in the paper, with P and T membership |
| `SHA256SUMS` | Checksums of the compressed and the uncompressed files |
| `LICENSE` | CC BY-NC 4.0 |

Decompress and verify:

```bash
gunzip -k LLM-SQLi-Trace-v2.1.jsonl.gz
sha256sum LLM-SQLi-Trace-v2.1.jsonl      # on macOS: shasum -a 256 LLM-SQLi-Trace-v2.1.jsonl
# 2e81c54ba1bc566133f0ac6317beb09342992172bd8bf6b814f3ab767c064cad
```

## Composition

| Injection surface | Records | Applications |
|---|---|---|
| `query_string` | 15,778 | php-app, flask-api, nodejs-api |
| `graphql_var` | 10,484 | graphql-api |
| `form` | 8,222 | php-app, flask-api |
| `json_body` | 5,516 | flask-api, nodejs-api |

| Application | Stack | Records |
|---|---|---|
| php-app | PHP 7.4, Apache 2.4, MySQL 5.7 | 14,250 |
| flask-api | Python 3.11, Flask 3, MySQL | 10,612 |
| graphql-api | Node.js 20, Apollo Server 4, PostgreSQL | 10,484 |
| nodejs-api | Node.js 20, Express 4, PostgreSQL | 4,654 |

| Attack type | Attack records |
|---|---|
| `boolean_based` | 6,940 |
| `error_based` | 6,940 |
| `union_based` | 3,125 |
| `time_based` | 1,620 |
| `stacked_queries` | 1,375 |

Attacks and benign requests are balanced 50/50 within every surface and every application.

## Record structure

Each record follows one JSON schema with these top-level sections:

| Section | What it holds |
|---|---|
| `metadata` | `case_id`, injection surface, architecture type, and grouping IDs: `payload_group_id`, `target_group_id`, `query_template_id`, `endpoint_group_id`, and `attempt_group_id`, which links an attack to its benign pair |
| `task_schema` | For each task, the input fields a model may see and the target fields it must predict |
| `input` | `request`, the raw HTTP request. Also code context, environment, target profile, security controls, and client-visible observations (baseline and probe requests with their responses) |
| `label` | `is_attack`, `attack_type`, `injection_point` (parameter, location, JSON path), `payload`, an evidence trace, an explanation, remediation advice, and `execution_trace` (the database query that actually ran, the response, and the injection oracle that confirmed the attack) |
| `evaluation` | The stealth score (`difficulty_score`), its components, and concept tags |
| `contrastive` | The paired benign request and the single field in which it differs |
| `provenance` | Generation method, tool versions and seed |
| `quality_assurance` | The checks each record passed |

The record schema defines six tasks: detection, classification, localization, explanation, remediation and exploitation. The paper evaluates the first three.

A full example is in `../scenarios/01_login_comment_bypass/record.json`.

## Splits and the paper's test sets

Two group-aware protocols test generalization:
- **P (payload-held-out)**: no payload group of a test attack occurs among the training attacks.
- **T (target-held-out)**: no target group (injection target in an application) of a test attack occurs among the training attacks.

The test sets used in the paper are listed in `test_cohort.json`:
- 11,017 requests in total: 6,014 attacks and 5,003 benign.
- 5,829 of them are in the P test set and 6,937 are in the T test set. A request can be in both.
- Five benign requests were held out because they were used in a throughput smoke test before the main run.

To rebuild the splits for training or evaluation, use the split views in `splits/`. For attack records, these views agree with `metadata.split_assignments`. For benign records, the views are authoritative: detection uses the task-specific view, and for 18,209 benign records the view assigns a different split than `metadata.split_assignments`.

## Changelog

**v2.1 (25 Nov 2026)**: form-body rendering fix.
- In v2, the 8,222 records on the `form` surface stored the request body as a JSON object, although their `Content-Type` was `application/x-www-form-urlencoded`. The traffic sent to the testbed was url-encoded.
- v2.1 re-renders those bodies in url-encoded form and recomputes `Content-Length`. Nothing else changes: case IDs, splits, labels, payloads, attack types, scores and execution traces are byte-identical.
- All results in the paper were computed on v2.1.

**v2 (Sep 2026)**: the version used in the earlier conference paper.

## Notes

- `case_id` values start with `SQLI-M32K-V2-`. This is an internal prefix from development and carries no meaning.
- All hosts are on a private test network (`target.internal`). No request was sent to a real third-party system.
- The testbed applications are intentionally vulnerable and are not part of this release.

## License

The dataset is released under the Creative Commons Attribution-NonCommercial 4.0 International license (CC BY-NC 4.0). See `LICENSE`, or https://creativecommons.org/licenses/by-nc/4.0/. You may share and adapt it for non-commercial purposes, with attribution. For commercial use, contact the authors.
