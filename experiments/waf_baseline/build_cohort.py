"""Build cohort.jsonl: the 11,017 detection test requests (union of the P and T test sets)
that the six LLMs were evaluated on, with their raw HTTP request text.

Usage (from this folder):
    python3 build_cohort.py ../../dataset/test_cohort.json ../../dataset/LLM-SQLi-Trace-v2.1.jsonl

The dataset file is the decompressed release file (gunzip -k LLM-SQLi-Trace-v2.1.jsonl.gz).
"""
import json
import sys

cohort_file, dataset = sys.argv[1], sys.argv[2]
coh = {c['case_id']: c for c in json.load(open(cohort_file))['cases']}

n = 0
with open('cohort.jsonl', 'w') as out:
    for line in open(dataset):
        r = json.loads(line)
        m = r['metadata']
        c = coh.get(m['case_id'])
        if c is None:
            continue
        assert c['is_attack'] == r['label']['is_attack']
        out.write(json.dumps(dict(
            case_id=m['case_id'], P=c['P'], T=c['T'], is_attack=c['is_attack'],
            surface=m['injection_surface'], family=r['label']['attack_type'],
            pg=m['payload_group_id'], tg=m['target_group_id'],
            request=r['input']['request'])) + '\n')
        n += 1

print('cohort', n, 'P', sum(c['P'] for c in coh.values()), 'T', sum(c['T'] for c in coh.values()))
assert n == 11017
