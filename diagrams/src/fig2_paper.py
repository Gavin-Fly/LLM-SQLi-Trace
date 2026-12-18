"""Fig. 2 ("How the defenders are evaluated") laid out for one paper column, no title.

python3 fig2_paper.py -> fig2_paper.svg
"""
from icons import *

TEAL = "#0b6e99"
W = 640
F, FS, FM = 19, 17, 16
b = ""

# test request, centred at the top
req = ["POST /login.php HTTP/1.1",
       "Host: target.internal:8080",
       "",
       "username=frank%27--+&",
       "password=securePass%21"]
RW = 300
RX = (W - RW) / 2
b += text(W / 2, 22, "Test request", size=F, weight="bold")
box, rh = code_box(RX, 34, RW, req, size=FM, hl=[(3, 9, 19)])
b += box
b += text(W / 2, 34 + rh + 24, "payload or target unseen in training", size=FS, fill=GREY)

# two branches
LX, WX = 160, 480
IY = 34 + rh + 128
top = 34 + rh + 36
b += step(RX + 70, top, LX + 10, IY - 52, 1, PURPLE, side=1, dist=24)
b += text(LX - 52, IY - 82, "request +", size=FS, fill=GREY, anchor="end")
b += text(LX - 52, IY - 60, "task prompt", size=FS, fill=GREY, anchor="end")
b += step(RX + RW - 70, top, WX - 10, IY - 52, 3, TEAL, side=-1, dist=24)
b += text(WX + 52, IY - 82, "same", size=FS, fill=GREY, anchor="start")
b += text(WX + 52, IY - 60, "request", size=FS, fill=GREY, anchor="start")

b += robot(LX, IY, s=0.95)
b += text(LX, IY + 58, "LLM", size=F, weight="bold")
b += waf(WX, IY - 2, s=0.85)
b += lines(WX, IY + 58, ["ModSecurity + CRS,", "libinjection"], size=F, weight="bold", gap=23)

# answers
AY = IY + 150
b += step(LX, IY + 72, LX, AY - 8, 2, PURPLE, side=1, dist=24)
b += step(WX, IY + 96, WX, AY - 8, 4, TEAL, side=-1, dist=24)

llm = ["attack?     ATTACK", "technique?  boolean_based", "parameter?  username (form)"]
waf_ = ["attack?     passed (PL1)", "technique?  -", "parameter?  -"]
lb, lh = code_box(12, AY, 302, llm, size=FM, fill="#f3f0fc")
wb, wh = code_box(326, AY, 302, waf_, size=FM, fill="#eef6fa", hl=[(0, 12, 24)])
b += lb + wb
b += lines(163, AY + lh + 24, ["strict parser: any other", "output counts as wrong"],
           size=FS, fill=GREEN, gap=22)
b += lines(477, AY + wh + 24, ["a WAF can only", "block or pass"], size=FS, fill=GREY, gap=22)

H = AY + lh + 24 + 22 + 16
open("fig2_paper.svg", "w").write(svg(W, H, b))
