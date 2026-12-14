import json, os, subprocess, sys, time, concurrent.futures as cf
import replay
ADD_UA = len(sys.argv) > 1 and sys.argv[1] == 'ua'
tag = 'ua' if ADD_UA else 'raw'
def build2(req, cid):
    raw = replay.build(req, cid)
    if ADD_UA:
        raw = raw.replace(b'\r\nConnection: close', b'\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0\r\nAccept: */*\r\nConnection: close', 1)
    return raw
out = {r['case_id']: {'case_id': r['case_id']} for r in replay.rows}
for pl in (1, 2, 3, 4):
    subprocess.run('pkill nginx', shell=True); time.sleep(1)
    W = os.environ.get('W', '/opt/waf')
    log = f'{W}/logs/audit_pl{pl}.log'
    if os.path.exists(log): os.remove(log)
    subprocess.run(f'nginx -c {W}/nginx_pl{pl}.conf >/dev/null 2>&1 </dev/null', shell=True); time.sleep(1)
    def job(r, pl=pl):
        return r['case_id'], replay.send(8000 + pl, build2(r['request'], r['case_id']))
    with cf.ThreadPoolExecutor(16) as ex:
        for cid, st in ex.map(job, replay.rows): out[cid][f'pl{pl}'] = st
    time.sleep(1)
    rules = {}
    for line in open(log):
        t = json.loads(line)['transaction']
        cid = t['request']['headers'].get('X-Case-Id')
        rules.setdefault(cid, set()).update(m['details']['ruleId'] for m in t.get('messages', []))
    for cid in out: out[cid][f'rules{pl}'] = ' '.join(sorted(rules.get(cid, ())))
    nb = sum(out[c][f'pl{pl}'] == 403 for c in out); nr = sum('949110' in out[c][f'rules{pl}'] for c in out)
    print(tag, 'PL', pl, 'blocked', nb, 'with 949110 in audit', nr, flush=True)
import libinjection
lib = {r['case_id']: any(libinjection.is_sql_injection(v)['is_sqli'] for v in replay.values(r['request'])) for r in replay.rows}
with open(f'isolated_{tag}.jsonl', 'w') as o:
    for cid, d in out.items():
        d['libinj'] = lib[cid]; o.write(json.dumps(d) + '\n')
