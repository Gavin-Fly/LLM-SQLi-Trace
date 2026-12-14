from icons import *

W, H = 1000, 470
b = ""
b += text(W / 2, 38, "How each record is made", size=22, weight="bold")
b += text(W / 2, 64, "Every request runs on a live testbed, and a runtime oracle records whether the injection took effect",
          size=15, fill=GREY)

b += legend(30, 105, [("Attacker", RED), ("Benign user", BLUE), ("Test web app", ORANGE),
                      ("Oracle", GREEN)])

# actors
AX, AY = 120, 250
UX, UY = 120, 395
WX, WY = 400, 300
DX, DY = 640, 300
OX, OY = 640, 140
RX, RY = 890, 300

b += attacker(AX, AY)
b += text(AX, AY + 72, "Attacker", size=15, weight="bold")
b += user(UX, UY)
b += text(UX, UY + 58, "Benign user", size=15, weight="bold")

b += webapp(WX, WY)
b += lines(WX, WY + 55, ["Test web app", "PHP · Flask · Express · GraphQL"], size=14)
b += lines(WX, WY + 55, ["Test web app"], size=14, weight="bold")
b += database(DX, DY)
b += lines(DX, DY + 58, ["MySQL / PostgreSQL"], size=14, weight="bold")
b += oracle(OX, OY)
b += text(OX + 52, OY - 22, "Oracle", size=15, weight="bold", anchor="start")
b += lines(OX + 52, OY, ["response diff, SQL error,", "delay, data marker, side effect"], size=13, anchor="start", fill=GREY)
b += document(RX, RY)
b += lines(RX, RY + 58, ["Labeled record"], size=14, weight="bold")
b += lines(RX, RY + 78, ["request + executed", "query + label"], size=13, fill=GREY)

# 1: attack request (badge and label above the arrow)
b += step(AX + 48, AY + 10, WX - 52, WY - 22, 1, RED, side=1, dist=24,
          label="username=frank'--", label_dist=52, label_kw=dict(fill=RED, family=MONO))
# 1: benign twin (badge and label below the arrow)
b += step(UX + 45, UY - 5, WX - 52, WY + 25, 1, BLUE, side=-1, dist=24, dash=True,
          label="username=user5", label_dist=58, label_kw=dict(fill=BLUE, family=MONO))
_lx, _ly = side_point(UX + 45, UY - 5, WX - 52, WY + 25, 0.5, 58, -1)
b += text(_lx, _ly + 24, "(differs in one field)", size=13, fill=GREY)
# 2: app runs the query
b += step(WX + 48, WY, DX - 40, DY, 2, ORANGE, side=1, dist=24,
          label="runs SQL", label_dist=24, label_side=-1, label_kw=dict(fill=GREY, size=13))
# 3: oracle observes the database and the response
b += step(DX, DY - 44, OX, OY + 38, 3, GREEN, side=-1, dist=24,
          label="observes", label_dist=70, label_kw=dict(fill=GREY, size=13))
# 4: oracle writes the labeled record
b += step(OX + 40, OY + 30, RX - 32, RY - 40, 4, GREEN, side=-1, dist=24,
          label="writes", label_dist=66, label_kw=dict(fill=GREY, size=13))

open("fig1_how_records_are_made.svg", "w").write(svg(W, H, b))
