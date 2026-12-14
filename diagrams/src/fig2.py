from icons import *

TEAL = "#0b6e99"
W, H = 1000, 500
b = ""
b += text(W / 2, 38, "How the defenders are evaluated", size=22, weight="bold")
b += text(W / 2, 64, "The same unseen request goes to each LLM and to the rule-based WAF; answers are checked against the oracle label",
          size=15, fill=GREY)

b += legend(30, 105, [("LLM defender", PURPLE), ("Rule-based WAF", TEAL), ("Evaluator", GREEN)])

# request box
req = ["POST /login.php HTTP/1.1",
       "Host: target.internal:8080",
       "",
       "username=frank%27--+&",
       "password=securePass%21"]
RX, RY = 40, 230
box, rh = code_box(RX, RY, 250, req, size=13, hl=[(3, 9, 19)])
b += box
b += text(RX + 125, RY - 14, "Test request", size=15, weight="bold")
b += text(RX + 125, RY + rh + 22, "payload or target unseen in training", size=13, fill=GREY)

# defenders
LX, LY = 470, 190
WX_, WY_ = 470, 400
b += robot(LX, LY)
b += text(LX, LY + 56, "LLM", size=15, weight="bold")
b += waf(WX_, WY_)
b += text(WX_, WY_ + 56, "ModSecurity + OWASP CRS, libinjection", size=14, weight="bold")

# 1: request + prompt to the LLM
b += step(RX + 250, RY + 30, LX - 48, LY + 5, 1, PURPLE, side=1, dist=24,
          label="request + task prompt", label_dist=54, label_kw=dict(fill=GREY, size=13))
# 3: same request replayed through the WAF
b += step(RX + 250, RY + rh - 20, WX_ - 44, WY_, 3, TEAL, side=-1, dist=24,
          label="replayed byte for byte", label_dist=54, label_kw=dict(fill=GREY, size=13))

# answers
AX = 650
llm_ans = ["Attack or benign?  ATTACK",
           "Which technique?   boolean_based",
           "Which parameter?   username (form)"]
box, ah = code_box(AX, LY - 50, 320, llm_ans, size=13, fill="#f3f0fc")
b += box
b += step(LX + 44, LY - 2, AX - 6, LY - 2, 2, PURPLE, side=1, dist=24,
          label="answers", label_dist=24, label_side=-1, label_kw=dict(fill=GREY, size=13))

waf_ans = ["Attack or benign?  passed (PL1)",
           "Which technique?   -",
           "Which parameter?   -"]
box, wh = code_box(AX, WY_ - 38, 320, waf_ans, size=13, fill="#eef6fa",
                   hl=[(0, 19, 31)], hl_color=RED)
b += box
b += step(WX_ + 40, WY_, AX - 6, WY_, 4, TEAL, side=1, dist=24,
          label="decides", label_dist=24, label_side=-1, label_kw=dict(fill=GREY, size=13))

# evaluator note
b += lines(AX + 160, LY + ah - 26, ["strict parser: anything but one exact", "label counts as wrong"],
          size=13, fill=GREEN)
b += text(AX + 160, WY_ + wh - 14, "a WAF can only block or pass", size=13, fill=GREY)

open("fig2_how_defenders_are_evaluated.svg", "w").write(svg(W, H, b))
