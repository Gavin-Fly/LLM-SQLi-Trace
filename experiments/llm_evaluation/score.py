"""Recompute the headline LLM results from the released parsed outputs.

Usage (from this folder):
    python3 score.py

Reads outputs/formal/parsed/*.jsonl.gz (detection and classification) and
outputs/e1/parsed/*.jsonl.gz (localization), and prints, per model and protocol:
  - detection accuracy, false-positive rate (FPR) and false-negative rate (FNR);
  - classification accuracy (unparseable answers count as wrong);
  - joint localization accuracy (parameter and location both correct).

P = payload-held-out test set, T = target-held-out test set. A case can be in both.
Standard library only.
"""
import glob
import gzip
import json
import os
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
PROTOCOLS = (('P', 'payload_heldout'), ('T', 'target_heldout'))


def rows(pattern):
    for path in sorted(glob.glob(os.path.join(HERE, pattern))):
        with gzip.open(path, 'rt') as f:
            for line in f:
                yield json.loads(line)


def in_test(r, protocol):
    return r['evaluation_split_assignments'][protocol] == 'test'


def main():
    det = defaultdict(lambda: dict(tp=0, fn=0, tn=0, fp=0))
    cls = defaultdict(lambda: dict(n=0, correct=0, unparseable=0))
    for r in rows('outputs/formal/parsed/*.jsonl.gz'):
        for short, protocol in PROTOCOLS:
            if not in_test(r, protocol):
                continue
            key = (r['model_id'], short)
            if r['task'] == 'detection':
                attack = r['ground_truth'] == 'ATTACK'
                said_attack = r['prediction'] == 'ATTACK'
                det[key]['tp' if attack and said_attack else
                         'fn' if attack else
                         'fp' if said_attack else 'tn'] += 1
            elif r['task'] == 'classification':
                cls[key]['n'] += 1
                cls[key]['correct'] += bool(r['correct'])
                cls[key]['unparseable'] += r['parse_status'] != 'parsed'

    loc = defaultdict(lambda: dict(n=0, joint=0))
    for r in rows('outputs/e1/parsed/*.jsonl.gz'):
        for short, protocol in PROTOCOLS:
            if not in_test(r, protocol):
                continue
            key = (r['model_id'], short)
            loc[key]['n'] += 1
            loc[key]['joint'] += bool(r['correct_joint'])

    print(f"{'model':<14}{'prot':<6}{'det_acc':>9}{'FPR':>8}{'FNR':>8}"
          f"{'cls_acc':>9}{'cls_unparsed':>14}{'loc_joint':>11}")
    for key in sorted(det):
        d, c, l = det[key], cls[key], loc[key]
        n_att, n_ben = d['tp'] + d['fn'], d['tn'] + d['fp']
        acc = (d['tp'] + d['tn']) / (n_att + n_ben)
        fpr = d['fp'] / n_ben if n_ben else float('nan')
        fnr = d['fn'] / n_att if n_att else float('nan')
        cacc = c['correct'] / c['n'] if c['n'] else float('nan')
        ljoint = l['joint'] / l['n'] if l['n'] else float('nan')
        print(f"{key[0]:<14}{key[1]:<6}{acc:>9.3f}{fpr:>8.3f}{fnr:>8.3f}"
              f"{cacc:>9.3f}{c['unparseable']:>14}{ljoint:>11.3f}")


if __name__ == '__main__':
    main()
