import json, collections, re, numpy as np, pandas as pd

def wilson(k, n, z=1.96):
    p = k / n; den = 1 + z*z/n; c = (p + z*z/(2*n)) / den
    h = z*np.sqrt(p*(1-p)/n + z*z/(4*n*n)) / den
    return c - h, c + h

coh = {json.loads(l)['case_id']: json.loads(l) for l in open('cohort.jsonl')}

import sys
tag=sys.argv[1] if len(sys.argv)>1 else 'raw'
res = {json.loads(l)['case_id']: json.loads(l) for l in open(f'isolated_{tag}.jsonl')}
rows = []
for cid, c in coh.items():
    r = res[cid]
    d = dict(case_id=cid, P=c['P'], T=c['T'], y=c['is_attack'], surface=c['surface'],
             family=c['family'], pg=c['pg'], libinj=r['libinj'])
    for pl in (1, 2, 3, 4):
        d[f'block{pl}'] = r[f'pl{pl}'] == 403
        ids = set(r[f'rules{pl}'].split())
        d[f'sqli{pl}'] = any(i.startswith('942') for i in ids)
        d[f'rules{pl}'] = ' '.join(sorted(ids))
    rows.append(d)
df = pd.DataFrame(rows)
df.to_csv(f'waf_per_case_{tag}.csv', index=False)

# consistency: every block has rule messages
for pl in (1, 2, 3, 4):
    nb = df[f'block{pl}'].sum(); nr = (df[f'rules{pl}'] != '').sum()
    print(f'PL{pl}: blocked {nb}, with rules {nr}')

def metrics(sub, col):
    a = sub[sub.y]; b = sub[~sub.y]
    tp = a[col].sum(); fp = b[col].sum()
    acc = (tp + (len(b) - fp)) / len(sub)
    k = tp + len(b) - fp
    lo, hi = wilson(k, len(sub))
    return dict(n=len(sub), acc=acc, lo=lo, hi=hi, fpr=fp/len(b), fnr=1-tp/len(a),
                tp=int(tp), na=len(a), fp=int(fp), nb=len(b))

out = []
for prot in ('P', 'T'):
    sub = df[df[prot]]
    for col, name in [('block1', 'CRS PL1'), ('block2', 'CRS PL2'), ('block3', 'CRS PL3'),
                      ('block4', 'CRS PL4'), ('libinj', 'libinjection')]:
        m = metrics(sub, col); m.update(prot=prot, det=name); out.append(m)
T = pd.DataFrame(out)
pd.set_option('display.width', 200)
print(T[['prot', 'det', 'n', 'acc', 'lo', 'hi', 'fpr', 'fnr', 'tp', 'na', 'fp', 'nb']].round(3).to_string())
T.to_csv(f'waf_metrics_{tag}.csv', index=False)

# by surface
out = []
for prot in ('P', 'T'):
    for s in ['form', 'json_body', 'graphql_var', 'query_string']:
        sub = df[df[prot] & (df.surface == s)]
        for col in ['block1', 'block2', 'block4', 'libinj']:
            m = metrics(sub, col); m.update(prot=prot, surface=s, det=col); out.append(m)
S = pd.DataFrame(out)
print(S.pivot_table(index=['prot', 'det'], columns='surface', values='fnr').round(3))
print(S.pivot_table(index=['prot', 'det'], columns='surface', values='fpr').round(3))
S.to_csv(f'waf_by_surface_{tag}.csv', index=False)

# benign blocks: what rules?
for pl in (1, 2):
    b = df[(~df.y) & df[f'block{pl}']]
    cnt = collections.Counter(i for s in b[f'rules{pl}'] for i in s.split())
    print(f'PL{pl} benign-block rule ids:', cnt.most_common(12))
    a = df[df.y & ~df[f'block{pl}']]
    print(f'PL{pl} missed attacks by family:', a.groupby(['family']).size().to_dict())
    print(f'PL{pl} missed attacks by payload group:', a.groupby('pg').size().sort_values(ascending=False).head(10).to_dict())
