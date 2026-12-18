"""Threat model, single-column figure for the paper (no title; the caption replaces it).
All example payloads are real attacks from LLM-SQLi-Trace v2.1.

python3 fig_threat.py -> fig_threat.svg
"""
from icons import *

W = 640
F, FS, FM = 19, 17, 15   # label, small and code text sizes (about 8 pt at column width)
b = ""

# 1. attacker and the four request fields it controls
AX, AY = 80, 130
b += attacker(AX, AY, s=1.05)
b += text(AX, AY + 76, "Attacker", size=F, weight="bold")

fields = [("query string", "?q=x'or 1=1#"),
          ("form body", "username=frank'--"),
          ("JSON body", "{\"password\":\"password123'\"}"),
          ("GraphQL variable", "{\"id\":\"5 AND 1=1\"}")]
FX, FY, FW = 200, 52, 420
b += text(FX, FY - 14, "sets any user-controlled field", size=FS, fill=GREY, anchor="start")
for i, (name, ex) in enumerate(fields):
    y = FY + i * 40
    b += f'<rect x="{FX}" y="{y}" width="{FW}" height="32" rx="6" fill="#fdecec" stroke="#f3c4c5"/>'
    b += text(FX + 10, y + 22, name, size=FS, weight="bold", anchor="start")
    b += text(FX + 168, y + 22, ex, size=FM, anchor="start", family=MONO, fill=RED)
b += step(AX + 48, AY - 4, FX - 8, AY - 4, 1, RED, side=-1, dist=22)

# 2. the defender reads the request on its way in
DY = 350
b += robot(130, DY, s=0.9)
b += waf(225, DY - 4, s=0.75)
b += text(178, DY + 62, "Defender (LLM or WAF)", size=F, weight="bold")
b += text(178, DY + 84, "sees only the raw request", size=FS, fill=GREY)
fy_end = FY + 4 * 40 - 4
b += step(FX + 120, fy_end + 8, 250, DY - 38, 2, PURPLE, side=-1, dist=24)
b += lines(372, DY - 24, ["attack or benign?", "which technique?", "which parameter?"],
           size=FS, fill=PURPLE, anchor="start")

# 3. a request that gets through reaches the application, which builds SQL from it
AppY = 545
b += webapp(80, AppY, s=0.95)
b += text(80, AppY + 56, "Application", size=F, weight="bold")
b += step(150, DY + 100, 96, AppY - 42, 3, ORANGE, side=1, dist=26, dash=True)
b += text(172, DY + 132, "if not stopped", size=FS, fill=GREY, anchor="start")
q, qh = code_box(150, AppY - 34, 330, ["WHERE username='frank'-- '", "  AND password=..."],
                 size=FM, hl=[(0, 22, 27)])
b += arrow(124, AppY, 146, AppY)
b += q
b += database(560, AppY, s=0.95)
b += text(560, AppY + 60, "Database", size=F, weight="bold")
b += arrow(484, AppY, 524, AppY)
b += text(315, AppY + qh - 6, "goal: change the SQL the database runs", size=FS, fill=RED)

# out of scope
OY = AppY + 96
b += dotted_box(20, OY, W - 40, 92, color=GREY)
b += text(40, OY + 30, "Out of scope", size=FS, weight="bold", anchor="start")
b += lines(40, OY + 56, ["second-order injection  ·  non-relational back ends",
                         "attacks that need a prior authentication bypass"],
           size=FS, fill=GREY, anchor="start", gap=24)

H = OY + 92 + 14
open("fig_threat.svg", "w").write(svg(W, H, b))
