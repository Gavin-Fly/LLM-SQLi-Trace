# Demonstration cases

Each folder holds one real test case from LLM-SQLi-Trace v2.1. The main README walks through all four.

| Folder | Case | What it shows |
|---|---|---|
| `01_login_comment_bypass` | `SQLI-M32K-V2-448E7A5F6B0F2ADE` | `frank'--` in a login form. CRS PL1 and libinjection miss it; every LLM detects it; only two name the technique correctly. |
| `02_json_quote_break` | `SQLI-M32K-V2-7BBE59A1D72389D9` | One stray quote in a JSON login causes a database error. CRS PL1–3 and libinjection miss it. |
| `03_graphql_benign_sort` | `SQLI-M32K-V2-5FBD8E88003E926C` | A benign GraphQL query. CRS rule 942290 blocks it at every paranoia level because of the variable `$sort`. |
| `04_output_format` | `SQLI-M32K-V2-0048724025FBE402` | A time-based attack. Mistral-7B never returns a parseable label, under any of the four prompt variants. |

Files in each folder:

| File | Contents |
|---|---|
| `request.http` | The HTTP request exactly as the models saw it |
| `record.json` | The full dataset record: labels, the database query that ran, the oracle result, the paired benign request, and remediation advice |
| `model_outputs.json` | Every model's raw answer and parsed prediction for detection, classification and localization. Folder 04 also holds the answers under the prompt variants V1–V3. |

The records are part of the dataset and are licensed under CC BY-NC 4.0.
