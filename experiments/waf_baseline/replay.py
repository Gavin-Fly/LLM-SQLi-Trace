"""Helpers (imported by run_isolated.py): replay the frozen 11,017-request test cohort against ModSecurity + OWASP CRS v4.20.0
(paranoia levels 1-4) and run libinjection on every argument value.
Requests are sent byte-for-byte as stored in the dataset (only CRLF line endings,
a recomputed Content-Length, and an X-Case-Id tracking header are added)."""
import json, socket, sys, urllib.parse, concurrent.futures as cf
import libinjection

rows = [json.loads(l) for l in open('cohort.jsonl')]

def build(req, cid):
    head, _, body = req.partition('\n\n')
    lines = head.split('\n')
    hdrs = [h for h in lines[1:] if h.strip() and not h.lower().startswith('content-length:')]
    b = body.encode()
    if body or lines[0].startswith('POST'):
        hdrs.append(f'Content-Length: {len(b)}')
    hdrs.append(f'X-Case-Id: {cid}')
    hdrs.append('Connection: close')
    return ('\r\n'.join([lines[0]] + hdrs) + '\r\n\r\n').encode() + b

def send(port, raw):
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(raw)
    data = b''
    while True:
        c = s.recv(4096)
        if not c: break
        data += c
    s.close()
    return int(data.split(b' ', 2)[1])

def values(req):
    head, _, body = req.partition('\n\n')
    line = head.split('\n')[0]
    path = line.split(' ')[1]
    out = []
    q = urllib.parse.urlsplit(path).query
    out += [v for _, v in urllib.parse.parse_qsl(q, keep_blank_values=True)]
    ct = head.lower()
    if body:
        if 'application/json' in ct:
            def walk(x):
                if isinstance(x, dict):
                    for v in x.values(): walk(v)
                elif isinstance(x, list):
                    for v in x: walk(v)
                elif x is not None:
                    out.append(str(x))
            walk(json.loads(body))
        else:
            out += [v for _, v in urllib.parse.parse_qsl(body, keep_blank_values=True)]
    return out

def job(r):
    raw = build(r['request'], r['case_id'])
    res = {'case_id': r['case_id']}
    for pl in (1, 2, 3, 4):
        res[f'pl{pl}'] = send(8000 + pl, raw)
    res['libinj'] = any(libinjection.is_sql_injection(v)['is_sqli'] for v in values(r['request']))
    return res
