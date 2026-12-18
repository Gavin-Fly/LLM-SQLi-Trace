"""Line-art icons and helpers for the README flow diagrams (SVG strings)."""

INK = "#1f1f1f"
RED = "#e5484d"      # attacker
BLUE = "#3b82f6"     # benign user
ORANGE = "#f59e0b"   # web app / testbed
PURPLE = "#7c5cd6"   # defender (LLM or WAF)
GREEN = "#2f9e5b"
GREY = "#8a8a8a"
FONT = "Inter, DejaVu Sans, Arial, sans-serif"
MONO = "DejaVu Sans Mono, monospace"

S = f'stroke="{INK}" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"'
SW = f'stroke="{INK}" stroke-width="3" fill="white" stroke-linecap="round" stroke-linejoin="round"'


def svg(w, h, body):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
            f'viewBox="0 0 {w} {h}" font-family="{FONT}">'
            f'<rect width="{w}" height="{h}" fill="white"/>{body}</svg>')


FONT_SCALE = 1.0


def text(x, y, s, size=15, weight="normal", fill=INK, anchor="middle", family=None, style=""):
    size = size * FONT_SCALE
    fam = f' font-family="{family}"' if family else ""
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return (f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" '
            f'text-anchor="{anchor}"{fam} xml:space="preserve" style="{style}">{s}</text>')


def lines(x, y, rows, size=15, gap=None, **kw):
    gap = gap or size * 1.3
    return "".join(text(x, y + i * gap, r, size=size, **kw) for i, r in enumerate(rows))


def badge(x, y, n, color):
    return (f'<circle cx="{x}" cy="{y}" r="13" fill="{color}"/>'
            + text(x, y + 5.5, str(n), size=15, weight="bold", fill="white"))


def arrow(x1, y1, x2, y2, color=INK, width=3, dash=False, head=True):
    import math
    ang = math.atan2(y2 - y1, x2 - x1)
    hl = 12
    ex, ey = x2 - 0.6 * hl * math.cos(ang), y2 - 0.6 * hl * math.sin(ang)
    d = ' stroke-dasharray="7 6"' if dash else ""
    out = (f'<line x1="{x1}" y1="{y1}" x2="{ex}" y2="{ey}" stroke="{color}" '
           f'stroke-width="{width}" stroke-linecap="round"{d}/>')
    if head:
        p1 = (x2 - hl * math.cos(ang - 0.42), y2 - hl * math.sin(ang - 0.42))
        p2 = (x2 - hl * math.cos(ang + 0.42), y2 - hl * math.sin(ang + 0.42))
        out += f'<polygon points="{x2},{y2} {p1[0]},{p1[1]} {p2[0]},{p2[1]}" fill="{color}"/>'
    return out


def dotted_box(x, y, w, h, color=INK):
    return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="none" '
            f'stroke="{color}" stroke-width="2.5" stroke-dasharray="2 6" stroke-linecap="round"/>')


def code_box(x, y, w, rows, size=13, hl=None, fill="#f6f6f4", hl_color=RED):
    """Monospace box. hl: list of (row, start_char, end_char) spans drawn in hl_color."""
    lh = size * 1.45
    h = len(rows) * lh + 14
    out = f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="#d8d8d4"/>'
    cw = size * 0.602
    for i, r in enumerate(rows):
        ty = y + 9 + (i + 0.78) * lh
        out += text(x + 10, ty, r, size=size, anchor="start", family=MONO)
        for (ri, a, b) in (hl or []):
            if ri == i:
                seg = r[a:b]
                out += (f'<rect x="{x + 10 + a * cw - 1}" y="{ty - size + 1}" width="{(b - a) * cw + 2}" '
                        f'height="{size + 4}" fill="{hl_color}" opacity="0.16"/>')
                out += text(x + 10 + a * cw, ty, seg, size=size, anchor="start", family=MONO,
                            fill=hl_color, weight="bold")
    return out, h


def legend(x, y, items, title="Action by"):
    out = text(x, y, title, size=15, weight="bold", anchor="start")
    for i, (label, color) in enumerate(items):
        cy = y + 26 + i * 24
        out += f'<circle cx="{x + 9}" cy="{cy - 5}" r="9" fill="{color}"/>'
        out += text(x + 26, cy, label, size=14, anchor="start")
    return out


# ---------------------------------------------------------------- icons (centred at cx, cy)
def attacker(cx, cy, s=1.0):
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<path d="M-30,10 C-32,-34 32,-34 30,10" {S}/>'                 # hood
    g += f'<path d="M-18,4 C-18,-22 18,-22 18,4 Z" {SW}/>'    # face opening
    g += f'<rect x="-15" y="-12" width="12" height="7" rx="3" fill="{INK}"/>'
    g += f'<rect x="3" y="-12" width="12" height="7" rx="3" fill="{INK}"/>'
    g += f'<line x1="-3" y1="-9" x2="3" y2="-9" stroke="{INK}" stroke-width="2.5"/>'
    g += f'<rect x="-30" y="12" width="60" height="30" rx="4" {SW}/>'  # laptop
    g += f'<line x1="-38" y1="46" x2="38" y2="46" stroke="{INK}" stroke-width="4" stroke-linecap="round"/>'
    g += f'<circle cx="0" cy="27" r="5" {S}/>'
    return g + '</g>'


def user(cx, cy, s=1.0):
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<circle cx="0" cy="-14" r="16" {S}/>'
    g += f'<path d="M-30,38 C-30,8 30,8 30,38" {S}/>'
    return g + '</g>'


def webapp(cx, cy, s=1.0, label_lines=None):
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<rect x="-38" y="-32" width="76" height="62" rx="6" {SW}/>'
    g += f'<line x1="-38" y1="-18" x2="38" y2="-18" {S}/>'
    for i, x in enumerate((-29, -21, -13)):
        g += f'<circle cx="{x}" cy="-25" r="2.6" fill="{INK}"/>'
    g += f'<path d="M-14,-4 L-24,7 L-14,18" {S}/><path d="M14,-4 L24,7 L14,18" {S}/>'
    g += f'<line x1="5" y1="-6" x2="-5" y2="20" {S}/>'
    return g + '</g>'


def database(cx, cy, s=1.0):
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<ellipse cx="0" cy="-26" rx="30" ry="10" {SW}/>'
    g += f'<path d="M-30,-26 L-30,26 C-30,40 30,40 30,26 L30,-26" {S}/>'
    g += f'<path d="M-30,-8 C-30,6 30,6 30,-8" {S}/><path d="M-30,9 C-30,23 30,23 30,9" {S}/>'
    return g + '</g>'


def waf(cx, cy, s=1.0):
    """Brick wall."""
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<rect x="-30" y="-36" width="60" height="72" rx="3" {SW}/>'
    for y in (-18, 0, 18):
        g += f'<line x1="-30" y1="{y}" x2="30" y2="{y}" {S}/>'
    for row, xs in enumerate(((0,), (-15, 15), (0,), (-15, 15))):
        y0 = -36 + row * 18
        for x in xs:
            g += f'<line x1="{x}" y1="{y0}" x2="{x}" y2="{y0 + 18}" {S}/>'
    return g + '</g>'


def robot(cx, cy, s=1.0):
    """LLM: robot head on a monitor stand."""
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<line x1="0" y1="-40" x2="0" y2="-30" {S}/><circle cx="0" cy="-43" r="4" fill="{INK}"/>'
    g += f'<rect x="-28" y="-30" width="56" height="42" rx="10" {SW}/>'
    g += f'<circle cx="-11" cy="-12" r="5" fill="{INK}"/><circle cx="11" cy="-12" r="5" fill="{INK}"/>'
    g += f'<path d="M-10,2 L10,2" {S}/>'
    g += f'<rect x="-34" y="-18" width="6" height="14" rx="2" fill="{INK}"/>'
    g += f'<rect x="28" y="-18" width="6" height="14" rx="2" fill="{INK}"/>'
    g += f'<path d="M-6,12 L-10,28 L10,28 L6,12" {S}/><line x1="-22" y1="30" x2="22" y2="30" {S}/>'
    return g + '</g>'


def oracle(cx, cy, s=1.0):
    """Magnifying glass with a check mark."""
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<circle cx="-6" cy="-6" r="24" {SW}/>'
    g += f'<line x1="11" y1="11" x2="30" y2="30" stroke="{INK}" stroke-width="7" stroke-linecap="round"/>'
    g += f'<path d="M-17,-6 L-9,3 L6,-15" stroke="{GREEN}" stroke-width="4" fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
    return g + '</g>'


def document(cx, cy, s=1.0):
    g = f'<g transform="translate({cx},{cy}) scale({s})">'
    g += f'<path d="M-24,-34 L12,-34 L26,-20 L26,34 L-24,34 Z" {SW}/>'
    g += f'<path d="M12,-34 L12,-20 L26,-20" {S}/>'
    for y in (-12, 0, 12):
        g += f'<line x1="-14" y1="{y}" x2="16" y2="{y}" {S}/>'
    g += f'<rect x="-14" y="20" width="22" height="9" rx="2" fill="{RED}"/>'
    return g + '</g>'


def check(cx, cy, ok=True, r=14):
    c = GREEN if ok else RED
    g = f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{c}"/>'
    if ok:
        g += f'<path d="M{cx-6},{cy} L{cx-1.5},{cy+5} L{cx+7},{cy-6}" stroke="white" stroke-width="3.5" fill="none" stroke-linecap="round" stroke-linejoin="round"/>'
    else:
        g += (f'<path d="M{cx-5.5},{cy-5.5} L{cx+5.5},{cy+5.5} M{cx+5.5},{cy-5.5} L{cx-5.5},{cy+5.5}" '
              f'stroke="white" stroke-width="3.5" stroke-linecap="round"/>')
    return g


def side_point(x1, y1, x2, y2, t=0.5, dist=26, side=1):
    """Point at fraction t along a segment, pushed `dist` px perpendicular to it.
    side=+1 is to the left of the direction of travel (up for a left-to-right arrow)."""
    import math
    L = math.hypot(x2 - x1, y2 - y1)
    nx, ny = (y2 - y1) / L, -(x2 - x1) / L      # left normal (screen coords)
    px, py = x1 + t * (x2 - x1), y1 + t * (y2 - y1)
    return px + side * dist * nx, py + side * dist * ny


def step(x1, y1, x2, y2, n, color, t=0.5, side=1, dist=26, label=None, label_dist=None,
         label_kw=None, label_side=None, **arrow_kw):
    """Arrow plus a numbered badge beside it (never on the line), plus an optional label
    on the same side, further out."""
    out = arrow(x1, y1, x2, y2, **arrow_kw)
    bx, by = side_point(x1, y1, x2, y2, t, dist, side)
    out += badge(bx, by, n, color)
    if label:
        lx, ly = side_point(x1, y1, x2, y2, t, label_dist or dist + 30, label_side or side)
        kw = dict(size=14)
        kw.update(label_kw or {})
        rows = label if isinstance(label, (list, tuple)) else [label]
        out += lines(lx, ly + 5 - (len(rows) - 1) * 9, rows, **kw)
    return out
