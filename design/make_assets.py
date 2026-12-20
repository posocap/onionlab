#!/usr/bin/env python3
"""Generate the onionlab visual assets as static SVG ("Concentric Evidence").

No JavaScript, no external resources. Text is baked to PNG for GitHub; the
website uses the text-free ornaments so it never depends on a visitor's fonts.
"""
import math
import os

OUT = os.path.dirname(os.path.abspath(__file__))

# ---- palette (one ground, one structural neutral, one spent accent) --------
GROUND = "#06080a"
RING = "#14222a"
RING_HI = "#1e333e"
LINE = "#2b4753"
TEXT = "#e8eef0"
MUTE = "#6b8793"
FAINT = "#121c22"
ACCENT = "#e3a94f"      # spent three times, no more


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def ticks(x0, x1, y, step, h, colour, every=5, tall=None):
    out = []
    n = 0
    x = x0
    while x <= x1:
        hh = (tall if (every and n % every == 0 and tall) else h)
        out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" '
                   'stroke-width="0.8"/>' % (x, y - hh, x, y, colour))
        x += step
        n += 1
    return "".join(out)


def crosses(w, h, inset, size, colour):
    out = []
    for (cx, cy) in ((inset, inset), (w - inset, inset),
                     (inset, h - inset), (w - inset, h - inset)):
        out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="0.8"/>'
                   % (cx - size, cy, cx + size, cy, colour))
        out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="0.8"/>'
                   % (cx, cy - size, cx, cy + size, colour))
    return "".join(out)


# =========================================================== 1. hero banner
def hero():
    W, H = 1200, 400
    cx, cy = 252.0, 200.0
    s = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
         'viewBox="0 0 %d %d" role="img" aria-label="onionlab">' % (W, H, W, H)]
    s.append('<defs><radialGradient id="halo" cx="50%%" cy="50%%" r="50%%">'
             '<stop offset="0%%" stop-color="%s" stop-opacity="0.55"/>'
             '<stop offset="100%%" stop-color="%s" stop-opacity="0"/></radialGradient>'
             '<linearGradient id="sky" x1="0" y1="0" x2="0" y2="1">'
             '<stop offset="0%%" stop-color="#080b0e"/><stop offset="100%%" stop-color="#050709"/>'
             '</linearGradient></defs>' % (ACCENT, ACCENT))
    s.append('<rect width="%d" height="%d" fill="url(#sky)"/>' % (W, H))

    # the specimen: concentric layers, every fourth brighter
    for i, r in enumerate(range(16, 165, 9)):
        col = RING_HI if i % 4 == 0 else RING
        s.append('<circle cx="%.1f" cy="%.1f" r="%d" fill="none" stroke="%s" '
                 'stroke-width="0.75"/>' % (cx, cy, r, col))
    # two peeled layers, drawn as measured arcs
    for r, a0, a1 in ((178.0, -38, 46), (192.0, 122, 212)):
        x0 = cx + r * math.cos(math.radians(a0)); y0 = cy + r * math.sin(math.radians(a0))
        x1 = cx + r * math.cos(math.radians(a1)); y1 = cy + r * math.sin(math.radians(a1))
        large = 1 if (a1 - a0) % 360 > 180 else 0
        s.append('<path d="M %.1f %.1f A %.1f %.1f 0 %d 1 %.1f %.1f" fill="none" '
                 'stroke="%s" stroke-width="0.75" stroke-dasharray="2 6"/>'
                 % (x0, y0, r, r, large, x1, y1, RING))

    # the circuit: three hops, routed clear of the type
    pts = [(cx, cy), (398, 300), (646, 322), (900, 300), (1128, 308)]
    s.append('<polyline points="%s" fill="none" stroke="%s" stroke-width="0.9"/>'
             % (" ".join("%.1f,%.1f" % p for p in pts), LINE))
    for (px, py) in pts[1:4]:
        s.append('<rect x="%.1f" y="%.1f" width="5" height="5" fill="%s"/>'
                 % (px - 2.5, py - 2.5, LINE))
    s.append('<rect x="%.1f" y="%.1f" width="5" height="5" fill="%s"/>'
             % (pts[-1][0] - 2.5, pts[-1][1] - 2.5, ACCENT))          # accent 1/3

    # the event: one luminous node at the core
    s.append('<circle cx="%.1f" cy="%.1f" r="30" fill="url(#halo)"/>' % (cx, cy))
    s.append('<circle cx="%.1f" cy="%.1f" r="3.1" fill="%s"/>' % (cx, cy, ACCENT))  # accent 2/3

    # the one typographic gesture
    s.append('<text x="470" y="196" fill="%s" font-family="Montserrat, Lato, sans-serif" '
             'font-weight="200" font-size="70" letter-spacing="13">onionlab</text>' % TEXT)
    s.append('<line x1="472" y1="226" x2="1128" y2="226" stroke="%s" stroke-width="0.8"/>' % RING_HI)
    s.append('<line x1="472" y1="226" x2="520" y2="226" stroke="%s" stroke-width="0.8"/>'
             % ACCENT)                                                   # accent 3/3
    s.append('<text x="474" y="252" fill="%s" font-family="Montserrat, Lato, sans-serif" '
             'font-weight="300" font-size="11.5" letter-spacing="3.6">'
             'HARDENED TOR ONION SERVICE &#183; INSTALLED IN ONE COMMAND</text>' % MUTE)

    # clinical annotation, never a sentence
    s.append('<text x="470" y="124" fill="%s" font-family="Liberation Mono, monospace" '
             'font-size="9.5" letter-spacing="2.2">FIG. 01 &#183; SERVICE / CIRCUIT / HOST</text>'
             % "#3d5a66")
    s.append('<text x="88" y="56" fill="%s" font-family="Liberation Mono, monospace" '
             'font-size="9.5" letter-spacing="2.2">01 &#8212; LAYERS</text>' % "#3d5a66")
    s.append('<text x="1112" y="56" text-anchor="end" fill="%s" '
             'font-family="Liberation Mono, monospace" font-size="9.5" letter-spacing="2.2">'
             'NO NAME ON THE HOST</text>' % "#3d5a66")

    # the quiet skeleton, felt not seen
    s.append(ticks(88, 1112, 364, 16, 4, FAINT, every=4, tall=9))
    s.append(crosses(W, H, 28, 5, "#1b2a32"))
    s.append("</svg>")
    return "\n".join(s)


# ==================================================== 2. architecture plate
def architecture():
    W, H = 1200, 430
    s = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
         'viewBox="0 0 %d %d" role="img" aria-label="onionlab architecture">' % (W, H, W, H)]
    s.append('<rect width="%d" height="%d" fill="%s"/>' % (W, H, GROUND))

    # the host boundary: everything of ours lives inside it
    s.append('<rect x="88" y="96" width="1024" height="236" fill="none" stroke="%s" '
             'stroke-width="0.9" stroke-dasharray="3 7"/>' % "#1d313c")
    s.append('<text x="100" y="86" fill="%s" font-family="Liberation Mono, monospace" '
             'font-size="9.5" letter-spacing="2.2">HOST &#183; DEFAULT-DENY FIREWALL &#183; '
             'KEY-ONLY SSH &#183; VOLATILE LOGS</text>' % "#3d5a66")

    def box(x, y, w, h, title, sub1, sub2):
        out = ['<rect x="%d" y="%d" width="%d" height="%d" fill="none" stroke="%s" '
               'stroke-width="0.9"/>' % (x, y, w, h, LINE)]
        out.append('<text x="%d" y="%d" fill="%s" font-family="Montserrat, Lato, sans-serif" '
                   'font-weight="300" font-size="15" letter-spacing="2.6">%s</text>'
                   % (x + 20, y + 38, TEXT, esc(title)))
        out.append('<text x="%d" y="%d" fill="%s" font-family="Liberation Mono, monospace" '
                   'font-size="9.5" letter-spacing="1.6">%s</text>' % (x + 20, y + 62, MUTE, esc(sub1)))
        out.append('<text x="%d" y="%d" fill="%s" font-family="Liberation Mono, monospace" '
                   'font-size="9.5" letter-spacing="1.6">%s</text>' % (x + 20, y + 80, MUTE, esc(sub2)))
        return "".join(out)

    s.append(box(136, 140, 272, 148, "TOR", "own user, own data dir", "PoW . bridges . no SocksPort"))
    s.append(box(464, 140, 272, 148, "UNIX SOCKET", "mode 660, one group", "PROXY v1 . no TCP port"))
    s.append(box(792, 140, 272, 148, "WEB APP", "no network namespace", "strict CSP . no banner"))

    # flow, with the direction stated once
    for x0, x1 in ((408, 464), (736, 792)):
        s.append('<line x1="%d" y1="214" x2="%d" y2="214" stroke="%s" stroke-width="0.9"/>'
                 % (x0, x1 - 9, LINE))
        s.append('<path d="M %d 214 l -8 -4 l 0 8 z" fill="%s"/>' % (x1, LINE))

    # the single luminous fact: the address lives here, named once, clear of the type
    s.append('<line x1="141" y1="288" x2="141" y2="306" stroke="%s" stroke-width="0.9"/>' % ACCENT)
    s.append('<text x="136" y="322" fill="%s" font-family="Liberation Mono, monospace" '
             'font-size="9.5" letter-spacing="1.8">&#8226; ONION KEY</text>' % ACCENT)

    s.append('<text x="88" y="378" fill="%s" font-family="Montserrat, Lato, sans-serif" '
             'font-weight="300" font-size="11.5" letter-spacing="3.4">'
             'THE APP CANNOT REACH THE NETWORK &#183; TOR CANNOT READ THE DISK '
             '&#183; THE HOST NAMES NOTHING</text>' % MUTE)
    s.append(ticks(88, 1112, 404, 16, 4, FAINT, every=4, tall=9))
    s.append(crosses(W, H, 28, 5, "#1b2a32"))
    s.append("</svg>")
    return "\n".join(s)


# ============================= 3. site ornaments (no text: font-independent)
def torch():
    """Refined emblem for the philosophy site: ivory ground, oxblood flame."""
    s = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="120" '
         'height="120" role="img" aria-label="A torch">']
    s.append('<circle cx="60" cy="60" r="56" fill="none" stroke="#9a7b2e" stroke-width="1"/>')
    s.append('<circle cx="60" cy="60" r="52" fill="none" stroke="#cdbf9f" stroke-width="0.5"/>')
    # rays, measured not scattered
    for d in range(0, 360, 15):
        a = math.radians(d)
        r0, r1 = (40, 48) if d % 45 == 0 else (44, 48)
        s.append('<line x1="%.2f" y1="%.2f" x2="%.2f" y2="%.2f" stroke="#9a7b2e" '
                 'stroke-width="0.7" opacity="0.5"/>'
                 % (60 + r0 * math.cos(a), 60 + r0 * math.sin(a),
                    60 + r1 * math.cos(a), 60 + r1 * math.sin(a)))
    s.append('<path d="M60 20 C71 33 71 44 60 56 C49 44 49 33 60 20 Z" fill="#7c1d1d"/>')
    s.append('<path d="M60 29 C66 37 66 44 60 52 C54 44 54 37 60 29 Z" fill="#9a7b2e"/>')
    s.append('<rect x="57" y="56" width="6" height="32" rx="1.6" fill="#211c15"/>')
    s.append('<rect x="50" y="86" width="20" height="6" rx="2.4" fill="#211c15"/>')
    s.append('<line x1="50" y1="96" x2="70" y2="96" stroke="#9a7b2e" stroke-width="0.8"/>')
    s.append("</svg>")
    return "\n".join(s)


def rule():
    """A measured divider: hairline, one diamond, counted ticks."""
    s = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 600 20" width="600" '
         'height="20" preserveAspectRatio="xMidYMid meet" role="img" aria-label="">']
    s.append('<line x1="10" y1="10" x2="268" y2="10" stroke="#cdbf9f" stroke-width="0.9"/>')
    s.append('<line x1="332" y1="10" x2="590" y2="10" stroke="#cdbf9f" stroke-width="0.9"/>')
    for i in range(6):
        for base, sign in ((268, -1), (332, 1)):
            x = base + sign * (10 + i * 8)
            s.append('<line x1="%.1f" y1="7" x2="%.1f" y2="13" stroke="#cdbf9f" '
                     'stroke-width="0.6" opacity="%.2f"/>' % (x, x, 0.65 - i * 0.1))
    s.append('<path d="M300 2 L308 10 L300 18 L292 10 Z" fill="#7c1d1d"/>')
    s.append('<circle cx="300" cy="10" r="2" fill="#9a7b2e"/>')
    s.append("</svg>")
    return "\n".join(s)


def crest():
    """A masthead plate: two concentric laurel arcs with leaves set exactly on
    the curve, over a field of ruled intervals. Geometry solved, not eyeballed."""
    W, H = 640, 150
    x0, x1, ybase, apex = 90.0, 550.0, 120.0, 40.0
    a = (x1 - x0) / 2.0                      # half chord
    sag = ybase - apex                       # sagitta
    R = (a * a + sag * sag) / (2 * sag)      # radius from chord + sagitta
    CX = (x0 + x1) / 2.0
    CY = ybase + math.sqrt(R * R - a * a)    # centre below the chord

    def on_arc(radius, t):
        """Point at fraction t along the arc, left to right."""
        a0 = math.atan2(ybase - CY, x0 - CX)
        a1 = math.atan2(ybase - CY, x1 - CX)
        ang = a0 + (a1 - a0) * t
        return CX + radius * math.cos(ang), CY + radius * math.sin(ang), ang

    s = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" '
         'height="%d" preserveAspectRatio="xMidYMid meet" role="img" aria-label="">'
         % (W, H, W, H)]
    # the quiet skeleton
    for i in range(41):
        x = 60 + i * 13
        h = 7 if i % 5 else 13
        s.append('<line x1="%d" y1="%d" x2="%d" y2="134" stroke="#cdbf9f" '
                 'stroke-width="0.6" opacity="0.42"/>' % (x, 134 - h, x))
    # two concentric arcs sharing one centre
    for radius, w, op in ((R, 0.9, 1.0), (R - 11.0, 0.55, 0.6)):
        sx, sy, _ = on_arc(radius, 0.0)
        ex, ey, _ = on_arc(radius, 1.0)
        s.append('<path d="M %.2f %.2f A %.2f %.2f 0 0 1 %.2f %.2f" fill="none" '
                 'stroke="#9a7b2e" stroke-width="%.2f" opacity="%.2f"/>'
                 % (sx, sy, radius, radius, ex, ey, w, op))
    # leaves seated on the inner arc, each turned to its own tangent
    mid = (R + (R - 11.0)) / 2.0
    for i in range(1, 16):
        t = i / 16.0
        lx, ly, ang = on_arc(mid, t)
        s.append('<ellipse cx="%.2f" cy="%.2f" rx="7.4" ry="2.5" fill="#7c1d1d" '
                 'opacity="0.72" transform="rotate(%.2f %.2f %.2f)"/>'
                 % (lx, ly, math.degrees(ang) + 90.0, lx, ly))
    # the keystone, at the apex, on the same curve
    kx, ky, _ = on_arc(mid, 0.5)
    s.append('<path d="M %.2f %.2f L %.2f %.2f L %.2f %.2f L %.2f %.2f Z" fill="#7c1d1d"/>'
             % (kx, ky - 11, kx + 7, ky, kx, ky + 11, kx - 7, ky))
    s.append("</svg>")
    return "\n".join(s)


if __name__ == "__main__":
    for name, body in (("hero.svg", hero()), ("architecture.svg", architecture()),
                       ("torch.svg", torch()), ("rule.svg", rule()), ("crest.svg", crest())):
        path = os.path.join(OUT, name)
        open(path, "w", encoding="utf-8").write(body + "\n")
        print("wrote", name, len(body), "bytes")
