from flow import *

W = 1000
b = text(W / 2, 38, "Demo 3: a normal GraphQL query that the WAF blocks", size=22, weight="bold")
b += text(W / 2, 64, "A variable named $sort looks like a MongoDB operator to one CRS rule", size=15, fill=GREY)
b += legend(W - 200, 105, [("Benign user", BLUE), ("Rule-based WAF", TEAL), ("LLM defender", PURPLE)])

Y = 250
UX, FX, PX, DX = 100, 340, 560, 790
b += user(UX, Y)
b += text(UX, Y + 62, "Benign user", size=15, weight="bold")
b += waf(FX, Y)
b += text(FX, Y + 60, "ModSecurity + CRS", size=14, weight="bold")
b += tag(FX, Y + 88, "blocked at every PL (rule 942290)", RED)
faded = f'<g opacity="0.28">{webapp(PX, Y)}{database(DX, Y)}</g>'
b += faded
b += text(PX, Y + 56, "graphql-api", size=14, weight="bold", fill=GREY)
b += text(DX, Y + 60, "PostgreSQL", size=14, weight="bold", fill=GREY)
b += f'<line x1="{PX + 48}" y1="{Y}" x2="{DX - 40}" y2="{Y}" stroke="{GREY}" stroke-width="2.5" stroke-dasharray="7 6" opacity="0.5"/>'
b += text((PX + DX) / 2, Y + 26, "never reached", size=13, fill=GREY)

b += step(UX + 45, Y, FX - 40, Y, 1, BLUE, side=1, dist=24,
          label="product list, sorted by id", label_dist=56, label_kw=dict(fill=BLUE, size=14))
# blocked: arrow back to the user would cross; show a stop sign between WAF and app
b += check((FX + PX) / 2, Y, ok=False, r=16)
bx, by = side_point(FX + 40, Y, PX - 48, Y, 0.5, 46, 1)
b += badge(bx, by, 2, TEAL)
b += text((FX + PX) / 2, Y + 38, "403 Forbidden", size=13, weight="bold", fill=RED)

QY = Y + 150
rows = ['POST /graphql HTTP/1.1',
        '{"query":"query Products($category: String!,',
        '   $sort: String) { products(category: $category,',
        '   sort: $sort) { id name price } }",',
        ' "variables":{"category":"Sports","sort":"id"}}']
hl = [(2, 3, 8), (3, 9, 14)]
box, qh = code_box(30, QY, 470, rows, size=13, hl=hl)
b += text(265, QY - 10, "the request", size=13, fill=GREY)
b += box

# LLM side
LX = 700
b += robot(LX, QY + 60, s=0.85)
b += step(500 + 14, QY + qh / 2, LX - 44, QY + qh / 2, 3, PURPLE, side=1, dist=24)
abox, ah = code_box(LX + 50, QY + 30, 220, ["BENIGN"], size=15, fill="#f3f0fc")
b += abox
b += arrow(LX + 46, QY + 30 + ah / 2, LX + 46 + 1, QY + 30 + ah / 2, head=False)
b += lines(LX + 160, QY + 30 + ah + 22, ["5 of 6 LLMs answer BENIGN"], size=13, fill=GREY)

H = QY + max(qh, ah + 60) + 30
open("fig5_demo_graphql_benign.svg", "w").write(svg(W, H, b))
