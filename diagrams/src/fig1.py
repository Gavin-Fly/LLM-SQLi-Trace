"""Figure 1: how each record is made.

python3 fig1.py          -> fig1_how_records_are_made.svg (with title, for the README)
python3 fig1.py --paper  -> fig1_paper.svg (no title; the paper's caption replaces it)
"""
import sys
from icons import *

PAPER = "--paper" in sys.argv
if PAPER:
    import icons
    icons.FONT_SCALE = 1.2
W = 1000
b = ""

# actors
AX, AY = 120, 250
UX, UY = 120, 395
WX, WY = 400, 300
DX, DY = 640, 300
OX, OY = 640, 140
RX, RY = 890, 300

b += legend(30, 105, [("Attacker", RED), ("Benign user", BLUE), ("Test application", ORANGE),
                      ("Oracle", GREEN)])

b += attacker(AX, AY)
b += text(AX, AY + 72, "Attacker", size=15, weight="bold")
b += user(UX, UY)
b += text(UX, UY + 58, "Benign user", size=15, weight="bold")

b += webapp(WX, WY)
b += text(WX, WY + 55, "Test application", size=14, weight="bold")
b += text(WX, WY + 74, "(one of four, see table)", size=13, fill=GREY)
b += database(DX, DY)
b += text(DX, DY + 58, "Database", size=14, weight="bold")
b += oracle(OX, OY)
b += text(OX + 52, OY - 22, "Oracle", size=15, weight="bold", anchor="start")
b += lines(OX + 52, OY, ["response difference, SQL error,", "delay, data marker, side effect"],
           size=13, anchor="start", fill=GREY)
b += document(RX, RY)
b += text(RX, RY + 58, "Labeled record", size=14, weight="bold")
b += lines(RX, RY + 78, ["request + executed", "query + label"], size=13, fill=GREY)

# 1: attack request (badge and label above the arrow)
b += step(AX + 48, AY + 10, WX - 52, WY - 22, 1, RED, side=1, dist=24,
          label="username=frank'--", label_dist=52, label_kw=dict(fill=RED, family=MONO))
# 1: benign twin (badge and label below the arrow)
b += step(UX + 45, UY - 5, WX - 52, WY + 25, 1, BLUE, side=-1, dist=24, dash=True,
          label="username=user5", label_dist=58, label_kw=dict(fill=BLUE, family=MONO))
_lx, _ly = side_point(UX + 45, UY - 5, WX - 52, WY + 25, 0.5, 58, -1)
b += text(_lx, _ly + 24, "(differs in one field)", size=13, fill=GREY)
# 2: the application sends its SQL query to the database
b += step(WX + 48, WY, DX - 40, DY, 2, ORANGE, side=1, dist=24,
          label="sends SQL", label_dist=24, label_side=-1, label_kw=dict(fill=GREY, size=13))
# 3: oracle observes the executed query and the response
b += step(DX, DY - 44, OX, OY + 38, 3, GREEN, side=-1, dist=24,
          label=["observes response", "and database"], label_dist=88, label_side=1,
          label_kw=dict(fill=GREY, size=13))
# 4: oracle writes the labeled record
b += step(OX + 40, OY + 30, RX - 32, RY - 40, 4, GREEN, side=-1, dist=24,
          label="writes", label_dist=58, label_kw=dict(fill=GREY, size=13))

# table of the four test applications
TY = 505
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
H = TY + 26 * len(rows) + 34

if PAPER:
    # no title: shift everything up and drop the top margin
    out = svg(W, H - 80, f'<g transform="translate(0,-80)">{b}</g>')
    open("fig1_paper.svg", "w").write(out)
else:
    head = text(W / 2, 38, "How each record is made", size=22, weight="bold")
    head += text(W / 2, 64, "Every request runs on a live testbed, and a runtime oracle records "
                 "whether the injection took effect", size=15, fill=GREY)
    open("fig1_how_records_are_made.svg", "w").write(svg(W, H, head + b))
