from flow import *

W = 1000
b = text(W / 2, 38, "Demo 4: an answer the evaluator cannot use", size=22, weight="bold")
b += text(W / 2, 64, "For this request, Mistral-7B gives no usable label under any of the four prompt variants",
          size=15, fill=GREY)
b += legend(30, 105, [("LLM defender", PURPLE), ("Evaluator (strict parser)", GREEN)])

# request + task
rows = ["POST /login.php HTTP/1.1",
        "",
        "username=charlie%27+AND+",
        "  SLEEP%282%29--+&",
        "password=Pass17word%21"]
RY = 250
box, rh = code_box(30, RY, 290, rows, size=13, hl=[(3, 2, 14)])
b += text(175, RY - 10, "the request", size=13, fill=GREY)
b += box
task = ["Which technique? Choose ONLY one:",
        "boolean_based  time_based  error_based",
        "stacked_queries  union_based",
        "Reason briefly, then end with",
        "ANSWER: <type>"]
tbox, th = code_box(30, RY + rh + 40, 290, task, size=12, fill="#f3f0fc")
b += text(175, RY + rh + 30, "the task (prompt V3)", size=13, fill=GREY)
b += tbox

M_Y, G_Y = 215, 455
RX = 430
for (yy, name) in ((M_Y, "Mistral-7B"), (G_Y, "Gemma4-12B")):
    b += robot(RX, yy, s=0.85)
    b += text(RX, yy + 50, name, size=14, weight="bold")

b += step(326, RY + 40, RX - 42, M_Y + 4, 1, PURPLE, side=1, dist=24)
b += step(326, RY + rh + 40 + 30, RX - 42, G_Y + 4, 1, PURPLE, side=-1, dist=24)

m_rows = ["... The 'SLEEP(2)' function also suggests",
          "a time-based attack, but since the request",
          "does not contain any explicit data extraction",
          "using UNION, it is more likely to be",
          "classified as 'union-based'.",
          "",
          "ANSWER: union-based"]
mbox, mh = code_box(500, M_Y - 92, 390, m_rows, size=12, fill="#f3f0fc", hl=[(6, 8, 19)])
b += mbox
g_rows = ["The payload contains the `SLEEP(2)` function,",
          "which is used to cause a deliberate delay in",
          "the database's response time. ...",
          "",
          "ANSWER: time_based"]
gbox, gh = code_box(500, G_Y - 62, 390, g_rows, size=12, fill="#f3f0fc",
                    hl=[(4, 8, 18)], hl_color=GREEN)
b += gbox

b += arrow(RX + 40, M_Y - 5, 492, M_Y - 5)
b += arrow(RX + 40, G_Y - 5, 492, G_Y - 5)
# verdicts
VX = 945
b += check(VX, M_Y - 92 + mh / 2, ok=False, r=18)
b += lines(VX, M_Y - 92 + mh / 2 + 40, ["unparseable:", "hyphen, not", "underscore"], size=12, fill=RED)
b += check(VX, G_Y - 62 + gh / 2, ok=True, r=18)
b += lines(VX, G_Y - 62 + gh / 2 + 40, ["time_based"], size=12, fill=GREEN)
bx = 920
b += badge(VX, M_Y - 92 + mh / 2 - 36, 2, GREEN)
b += badge(VX, G_Y - 62 + gh / 2 - 36, 2, GREEN)

H = max(G_Y - 62 + gh, RY + rh + 40 + th) + 40
open("fig6_demo_output_format.svg", "w").write(svg(W, H, b))
