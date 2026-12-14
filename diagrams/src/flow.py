"""Shared layout for the attack demos:
row 1: attacker -> WAF -> web app -> database
row 2: what came back (left) <- query the database actually ran (right)."""
from icons import *

TEAL = "#0b6e99"


def tag(x, y, s, color, size=13):
    w = len(s) * size * 0.56 + 18
    return (f'<rect x="{x - w / 2}" y="{y - size - 2}" width="{w}" height="{size + 10}" rx="9" '
            f'fill="{color}" opacity="0.12"/>' + text(x, y, s, size=size, weight="bold", fill=color))


def attack_flow(title, subtitle, payload, waf_tag, waf_tag_color, app_name, db_name,
                query_rows, query_hl, back_rows, back_label, step2_label, step3_label,
                back_hl=None, actor="attacker", actor_color=RED, legend_items=None,
                query_caption="query the database actually ran"):
    W = 1000
    b = text(W / 2, 38, title, size=22, weight="bold")
    b += text(W / 2, 64, subtitle, size=15, fill=GREY)
    b += legend(W - 200, 105, legend_items or
                [("Attacker", RED), ("Rule-based WAF", TEAL), ("Web app / database", ORANGE)])

    Y = 250
    AX, FX, PX, DX = 100, 340, 560, 790
    if actor == "attacker":
        b += attacker(AX, Y)
        b += text(AX, Y + 72, "Attacker", size=15, weight="bold")
    else:
        b += user(AX, Y)
        b += text(AX, Y + 62, "Benign user", size=15, weight="bold")
    b += waf(FX, Y)
    b += text(FX, Y + 60, "ModSecurity + CRS", size=14, weight="bold")
    b += tag(FX, Y + 88, waf_tag, waf_tag_color)
    b += webapp(PX, Y)
    b += text(PX, Y + 56, app_name, size=14, weight="bold")
    b += database(DX, Y)
    b += text(DX, Y + 60, db_name, size=14, weight="bold")

    b += step(AX + 48, Y, FX - 40, Y, 1, actor_color, side=1, dist=24,
              label=payload, label_dist=56, label_kw=dict(fill=actor_color, family=MONO))
    b += step(FX + 40, Y, PX - 48, Y, 2, TEAL, side=1, dist=24,
              label=step2_label, label_dist=24, label_side=-1, label_kw=dict(fill=GREY, size=13))
    b += step(PX + 48, Y, DX - 40, Y, 3, ORANGE, side=1, dist=24,
              label=step3_label, label_dist=24, label_side=-1, label_kw=dict(fill=GREY, size=13))

    QY = Y + 150
    out = ""
    if query_rows:
        qbox, qh = code_box(425, QY, 550, query_rows, size=13, hl=query_hl)
        out += text(700, QY - 10, query_caption, size=13, fill=GREY)
        out += qbox
    else:
        qh = 0
    rbox, rh = code_box(30, QY, 320, back_rows, size=12, fill="#fdf3e3", hl=back_hl)
    out += text(190, QY - 10, back_label, size=13, fill=GREY)
    out += rbox
    if query_rows:
        mid = QY + min(qh, rh) / 2
        out += step(417, mid, 358, mid, 4, ORANGE, side=1, dist=24)
    b += out
    H = QY + max(qh, rh) + 30
    return svg(W, H, b)
