# Rule-based baselines: ModSecurity + OWASP CRS, and libinjection

This folder replays the frozen detection test cohort against two rule-based detectors. The cohort has 11,017 requests: the union of the P and T test sets. These are the same requests the six LLMs saw. No training is involved.

This analysis was added after the evaluation plan was frozen (post hoc).

## Detectors

- **ModSecurity 3.0.12 + OWASP CRS 4.20.0**, run through the nginx connector 1.0.3.
  - It runs in blocking mode with the default inbound anomaly threshold (5).
  - We test paranoia levels (PL) 1–4. Each level runs alone in its own nginx instance.
  - The backend behind the WAF is a dummy that always returns 200. The WAF decides from the request alone.
- **libinjection** (`libinjection-python`), run on every decoded parameter value:
  - query-string values;
  - form values;
  - every JSON leaf, including GraphQL `variables` and the GraphQL `query` text.

A request counts as detected if CRS returns 403, or if libinjection flags any of its values.

## How requests are replayed

Each stored request is sent byte-for-byte, with three changes:
1. LF line endings become CRLF.
2. `Content-Length` is recomputed.
3. An `X-Case-Id` header is added, so that audit-log entries can be matched back to cases.

Mode `ua` is the setting reported in the paper. It also adds two headers, which the dataset requests do not carry:
- `User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0`
- `Accept: */*`

Without a User-Agent, CRS rule 920320 adds anomaly score from PL2 on. Mode `raw` adds no client headers. Only PL2 differs between the two modes.

## Files

| File | Purpose |
|---|---|
| `setup.sh` | Installs nginx, ModSecurity, CRS v4.20.0 and libinjection. Writes `modsec_pl{1-4}.conf` and `nginx_pl{1-4}.conf` under `$W` (default `/opt/waf`). Runs a smoke test. |
| `build_cohort.py` | Builds `cohort.jsonl`, the 11,017 test requests, from `dataset/test_cohort.json` and the dataset file. |
| `replay.py` | Helpers for building requests, sending them over a socket, and extracting parameters for libinjection. |
| `run_isolated.py` | Runs PL1–PL4 one at a time. Collects status codes and the CRS rule IDs that fired, and runs libinjection. Writes `isolated_{raw,ua}.jsonl`. |
| `analyze.py` | Computes accuracy with a Wilson 95% CI, FPR and FNR. Also writes per-surface tables, false-alarm rules and missed payload groups. |
| `results/waf_metrics_{ua,raw}.csv` | Main results per protocol and detector. |
| `results/waf_by_surface_{ua,raw}.csv` | Results by injection surface. |
| `results/waf_per_case_{ua,raw}.csv.gz` | Decision per request, and the CRS rule IDs fired at each PL. |

## Reproduce

Tested on Ubuntu 24.04, run as root. No GPU and no testbed are needed. A full run takes about 5 minutes on CPU.

```bash
# 1. Install the WAF and write the configs
W=/opt/waf bash setup.sh            # expected: benign 200, attack 403

# 2. Build the cohort
gunzip -k ../../dataset/LLM-SQLi-Trace-v2.1.jsonl.gz
python3 build_cohort.py ../../dataset/test_cohort.json ../../dataset/LLM-SQLi-Trace-v2.1.jsonl
#   -> cohort 11017 P 5829 T 6937

# 3. Replay (one PL at a time), then analyze
W=/opt/waf python3 run_isolated.py ua      # paper setting
W=/opt/waf python3 run_isolated.py raw     # no client headers
python3 analyze.py ua
python3 analyze.py raw
```

Expected block counts over all 11,017 requests in `ua` mode:

| PL1 | PL2 | PL3 | PL4 |
|---|---|---|---|
| 5,592 | 6,206 | 6,570 | 10,033 |

In `raw` mode, PL2 blocks 6,570; the other levels are unchanged. We ran the experiment three times, once from a fresh install, and got identical results each time.

Notes:
- The audit logs take about 200 MB. If the root disk is small, set `W` to a larger disk.
- Start nginx with `</dev/null >/dev/null 2>&1`, as the scripts do. Otherwise the daemon keeps the shell's pipe open and the call hangs.
- Run one PL at a time, as `run_isolated.py` does. Running four instances at once made the audit-log rule attribution unreliable, although the block decisions did not change.

## Results (`ua` mode)

| Prot. | Detector | Det. Acc. [95% CI] | FPR | FNR |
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

### Misses
- CRS PL1 and libinjection miss exactly the same attacks:
  - All 614 comment-terminated authentication-bypass attacks in login fields, for example `charlie@corp.local'-- ` (payload groups `payload-public-boolean-authbypass-*`).
  - All 91 error-based attacks that append a single quote to a login value in a JSON body (`payload-public-error-quotebreak-*`).
- CRS PL2 catches the authentication bypasses. It still misses the 91 quote-break attacks, all of which are in T.

### False alarms
- At PL1 and PL2, every false alarm is on one benign GraphQL query, `query Products($category: String!, $sort: String)`.
  - Rule 942290 ("Finds basic MongoDB SQL injection attempts") matches `$sort`.
  - It blocks 0.353 of the benign GraphQL requests in P and 0.473 in T.
- From PL3 on, every benign GraphQL request is blocked.
- libinjection raises no false alarm.

### Comparison with the LLMs
- Qwen2.5-7B, Gemma4-12B and Mistral-7B exceed CRS PL2 in both protocols.
- Llama-3.1-8B falls below CRS PL2 in both protocols.
- Qwen2.5-14B and GLM4-9B are mixed.
- The rule-based detectors only detect. They cannot classify an attack or localize the injected parameter.
