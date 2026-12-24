"""Figure 1: threat model (README layout). All example payloads are real attacks from LLM-SQLi-Trace v2.1.

python3 fig1.py -> fig1_threat_model.svg
"""
from icons import *

W = 1000
b = ""
b += text(W / 2, 38, "Threat model", size=22, weight="bold")
b += text(W / 2, 64, "The attacker controls one field of an HTTP request; the defender sees only the raw request",
          size=15, fill=GREY)
b += legend(30, 105, [("Attacker", RED), ("Defender", PURPLE), ("Test application", ORANGE)])

# 1. attacker and the four request fields it controls
AX, AY = 110, 270
b += attacker(AX, AY)
b += text(AX, AY + 72, "Attacker", size=15, weight="bold")

fields = [("query string", "?q=x'or 1=1#"),
          ("form body", "username=frank'--"),
          ("JSON body", "{\"password\":\"password123'\"}"),
          ("GraphQL variable", "{\"id\":\"5 AND 1=1\"}")]
FX, FY, FW = 250, 186, 390
b += text(FX, FY - 14, "sets any user-controlled field", size=13, fill=GREY, anchor="start")
for i, (name, ex) in enumerate(fields):
    y = FY + i * 40
    b += f'<rect x="{FX}" y="{y}" width="{FW}" height="32" rx="6" fill="#fdecec" stroke="#f3c4c5"/>'
    b += text(FX + 12, y + 21, name, size=14, weight="bold", anchor="start")
    b += text(FX + 150, y + 21, ex, size=13, anchor="start", family=MONO, fill=RED)
FMID = FY + 2 * 40 - 4
b += step(AX + 50, AY - 6, FX - 10, AY - 6, 1, RED, side=1, dist=24)

# 2. the defender reads the request on its way in
DX, DY = 840, 262
b += robot(DX - 46, DY)
b += waf(DX + 46, DY - 4)
b += text(DX, DY + 62, "Defender (LLM or WAF)", size=15, weight="bold")
b += text(DX, DY + 82, "sees only the raw request", size=13, fill=GREY)
b += step(FX + FW + 10, FMID, DX - 92, FMID, 2, PURPLE, side=1, dist=24)

# 3. a request that is not stopped reaches the application, which builds SQL from it
RowY = 470
b += webapp(DX, RowY)
b += text(DX, RowY + 55, "Application", size=15, weight="bold")
b += text(DX, RowY + 74, "(one of four, see table)", size=13, fill=GREY)
b += step(DX, DY + 96, DX, RowY - 42, 3, ORANGE, side=1, dist=24, dash=True,
          label="if not stopped", label_dist=62, label_side=-1, label_kw=dict(fill=GREY, size=13))
q, qh = code_box(330, RowY - 32, 380, ["WHERE username='frank'-- '", "  AND password=..."],
                 size=14, hl=[(0, 22, 27)])
b += q
b += arrow(DX - 44, RowY, 716, RowY)
b += text(520, RowY + qh - 10, "goal: change the SQL the database runs", size=14, fill=RED)
b += database(170, RowY)
b += text(170, RowY + 58, "Database", size=15, weight="bold")
b += arrow(324, RowY, 210, RowY)

# table of the four test applications
TY = 615
cols = [(60, "Application"), (220, "Runtime / framework"), (505, "Database"),
        (665, "Injection surfaces")]
rows = [("php-app", "PHP 7.4 on Apache 2.4", "MySQL 5.7", "query string, form body"),
        ("flask-api", "Python 3.11 / Flask 3", "MySQL 5.7", "query string, form body, JSON body"),
        ("nodejs-api", "Node.js 20 / Express 4", "PostgreSQL 14", "query string, JSON body"),
        ("graphql-api", "Node.js 20 / Apollo Server 4", "PostgreSQL 14", "GraphQL variables")]
b += dotted_box(30, TY - 34, W - 60, 34 + 26 * (len(rows) + 1) + 6)
for x, h in cols:
    b += text(x, TY, h, size=13, weight="bold", anchor="start")
for i, r in enumerate(rows):
    y = TY + 26 * (i + 1)
    b += text(cols[0][0], y, r[0], size=13, anchor="start", family=MONO, fill=ORANGE, weight="bold")
    for (x, _), v in zip(cols[1:], r[1:]):
        b += text(x, y, v, size=13, anchor="start")

# out of scope
OY = TY + 26 * (len(rows) + 1) + 6 + 26
b += text(W / 2, OY + 6, "Out of scope: second-order injection  ·  non-relational back ends  ·  "
          "attacks that need a prior authentication bypass", size=13, fill=GREY)
H = OY + 30
open("fig1_threat_model.svg", "w").write(svg(W, H, b))
