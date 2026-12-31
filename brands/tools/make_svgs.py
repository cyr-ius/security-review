"""Write the SVG logos and banners of both identities into brands/<identity>/.

Usage (from the repository root, after ``npm --prefix web ci``): ``python3 brands/tools/make_svgs.py brands``.
The fonts are embedded in the SVG files, so that they render the same everywhere.
"""

# ruff: noqa: E501  (SVG markup and fixture data read better on one line)

import base64
import sys
from pathlib import Path

OUT = Path(sys.argv[1])
REPO = Path(__file__).resolve().parents[2]
FONTS = REPO / "web/node_modules/@fontsource-variable"


def font(family: str, path: str) -> str:
    data = base64.b64encode((FONTS / path).read_bytes()).decode()
    return (
        f"@font-face{{font-family:'{family}';font-weight:300 800;"
        f"src:url(data:font/woff2;base64,{data}) format('woff2');}}"
    )


GROTESK = font("SR Display", "space-grotesk/files/space-grotesk-latin-wght-normal.woff2")
MONO = font("SR Mono", "jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2")
INTER = font("SR Text", "inter/files/inter-latin-wght-normal.woff2")


def style(*faces: str) -> str:
    return f"<defs><style>{''.join(faces)}</style></defs>"


def svg(w, h, body, label, faces=()):
    head = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" role="img" aria-label="{label}">'
    return head + (style(*faces) if faces else "") + body + "</svg>\n"


def write(path: str, text: str) -> None:
    target = OUT / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


# ── Cobalt ──────────────────────────────────────────────────────────────────
INK, COBALT, GLOW, MIST = "#0b1220", "#1d4ed8", "#6e9bff", "#f4f6fa"
SHIELD = "M32 4 L55 11.5 V30 C55 44.5 45.5 54.5 32 60 C18.5 54.5 9 44.5 9 30 V11.5 Z"
CHEVRONS = "M24 19 15.5 32 24 45M40 19l8.5 13L40 45"
CHECK = "m26.5 32.5 4 4 7-8.5"
STROKE = 'fill="none" stroke-linecap="round" stroke-linejoin="round"'


def cobalt_tile(size=512):
    s = size / 64
    return (
        f'<rect width="{size}" height="{size}" rx="{14 * s}" fill="{INK}"/>'
        f'<g transform="scale({s})"><path d="{CHEVRONS}" {STROKE} stroke="{GLOW}" stroke-width="5.5"/>'
        f'<path d="{CHECK}" {STROKE} stroke="#ffffff" stroke-width="5.5"/></g>'
    )


def cobalt_symbol(on_dark: bool, x=0, y=0, s=1.0):
    shield = (
        f'<path d="{SHIELD}" fill="none" stroke="{GLOW}" stroke-width="3.2"/>'
        if on_dark
        else f'<path d="{SHIELD}" fill="{INK}"/>'
    )
    return (
        f'<g transform="translate({x} {y}) scale({s})">{shield}'
        f'<path d="M24 21 L16.5 32 L24 43 M40 21 L47.5 32 L40 43" {STROKE} stroke="{GLOW}" stroke-width="4.5"/>'
        f'<path d="M26.5 32.5 L30.5 36.5 L37.5 28" {STROKE} stroke="#ffffff" stroke-width="4.5"/></g>'
    )


write("cobalt/logo/mark.svg", svg(512, 512, cobalt_tile(), "Security Review"))
write(
    "cobalt/logo/favicon.svg",
    svg(
        32,
        32,
        f'<rect width="32" height="32" rx="7" fill="{INK}"/><path d="M11.5 9 6.5 16l5 7M20.5 9l5 7-5 7" {STROKE} stroke="{GLOW}" stroke-width="3.2"/>',
        "Security Review",
    ),
)
write("cobalt/logo/symbol-light.svg", svg(64, 64, cobalt_symbol(False), "Security Review"))
write("cobalt/logo/symbol-dark.svg", svg(64, 64, cobalt_symbol(True), "Security Review"))
for variant, on_dark, fg, sub in (
    ("light", False, INK, "#4a5361"),
    ("dark", True, "#f4f6fa", "#a4adba"),
):
    write(
        f"cobalt/logo/logo-{variant}.svg",
        svg(
            560,
            128,
            cobalt_symbol(on_dark, 0, 4, 1.875)
            + f'<text x="140" y="70" font-family="SR Display" font-weight="700" font-size="52" letter-spacing="-1.5" fill="{fg}">Security Review</text>'
            + f'<text x="142" y="104" font-family="SR Text" font-weight="500" font-size="19" fill="{sub}">AI-assisted security code review</text>',
            "Security Review",
            (GROTESK, INTER),
        ),
    )


def cobalt_code_card(x, y, w):
    return (
        f'<g transform="translate({x} {y})"><rect width="{w}" height="232" rx="14" fill="#121922" stroke="#1f2833"/>'
        f'<text x="20" y="34" font-family="SR Mono" font-size="14" fill="#8b95a3">orders/repository.py</text>'
        f'<line x1="0" y1="52" x2="{w}" y2="52" stroke="#1f2833"/>'
        f'<g font-family="SR Mono" font-size="16" fill="#e6e9ee">'
        f'<text x="20" y="86"><tspan fill="#5a6370">41</tspan><tspan x="60" fill="#c4b5fd">def</tspan> find_order(cursor, order_id):</text>'
        f'<rect x="0" y="100" width="{w}" height="34" fill="#ff8a80" fill-opacity=".10"/><rect x="0" y="100" width="3" height="34" fill="#ff8a80"/>'
        f'<text x="20" y="122"><tspan fill="#5a6370">42</tspan><tspan x="98">cursor.execute(</tspan><tspan fill="#7dd3fc">f"SELECT … id={{order_id}}"</tspan>)</text>'
        f'<text x="20" y="158"><tspan fill="#5a6370">43</tspan><tspan x="98" fill="#c4b5fd">return</tspan> cursor.fetchone()</text></g>'
        f'<line x1="0" y1="180" x2="{w}" y2="180" stroke="#1f2833"/>'
        f'<rect x="20" y="194" width="74" height="24" rx="12" fill="#ff8a80" fill-opacity=".16"/>'
        f'<text x="57" y="211" text-anchor="middle" font-family="SR Text" font-weight="600" font-size="12.5" fill="#ff8a80">Critical</text>'
        f'<text x="108" y="211" font-family="SR Mono" font-size="13.5" fill="#a4adba">PY-001</text>'
        f'<text x="172" y="211" font-family="SR Text" font-size="14" fill="#e6e9ee">SQL injection · CWE-89</text></g>'
    )


write(
    "cobalt/banner/banner.svg",
    svg(
        1280,
        320,
        f'<rect width="1280" height="320" fill="{INK}"/>'
        + cobalt_symbol(True, 64, 64, 1.25)
        + '<text x="64" y="208" font-family="SR Display" font-weight="700" font-size="50" letter-spacing="-1.5" fill="#f4f6fa">Security Review</text>'
        + f'<text x="66" y="248" font-family="SR Text" font-size="19" fill="#a4adba"><tspan fill="{GLOW}" font-weight="600">MCP server</tspan> for AI-assisted security code review</text>'
        + cobalt_code_card(600, 44, 616),
        "Security Review: MCP server for AI-assisted security code review",
        (GROTESK, MONO, INTER),
    ),
)
write(
    "cobalt/banner/social.svg",
    svg(
        1200,
        630,
        f'<rect width="1200" height="630" fill="{INK}"/>'
        + cobalt_symbol(True, 72, 72, 1.5)
        + '<text x="72" y="250" font-family="SR Display" font-weight="700" font-size="64" letter-spacing="-2" fill="#f4f6fa">Security Review</text>'
        + f'<text x="74" y="300" font-family="SR Text" font-size="24" fill="#a4adba"><tspan fill="{GLOW}" font-weight="600">MCP server</tspan> for AI-assisted security code review</text>'
        + cobalt_code_card(72, 348, 1056),
        "Security Review: MCP server for AI-assisted security code review",
        (GROTESK, MONO, INTER),
    ),
)

# ── Classic ─────────────────────────────────────────────────────────────────
LOCK = "M8 0c-.69 0-1.843.265-2.928.56-1.11.3-2.229.655-2.887.87a1.54 1.54 0 0 0-1.044 1.262c-.596 4.477.787 7.795 2.465 9.99a11.8 11.8 0 0 0 2.517 2.453c.386.273.744.482 1.048.625.28.132.581.24.829.24s.548-.108.829-.24a7 7 0 0 0 1.048-.625 11.8 11.8 0 0 0 2.517-2.453c1.678-2.195 3.061-5.513 2.465-9.99a1.54 1.54 0 0 0-1.044-1.263 63 63 0 0 0-2.887-.87C9.843.266 8.69 0 8 0m0 5a1.5 1.5 0 0 1 .5 2.915l.385 1.99a.5.5 0 0 1-.491.595h-.788a.5.5 0 0 1-.49-.595l.384-1.99A1.5 1.5 0 0 1 8 5"
GRAD = '<linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#6366f1"/><stop offset="1" stop-color="#0ea5e9"/></linearGradient>'
CLASSIC_FONT = "Segoe UI, SR Text, Helvetica Neue, Arial, sans-serif"


def classic_tile(x=0, y=0, size=32):
    s = size / 32
    return (
        f'<g transform="translate({x} {y}) scale({s})"><rect width="32" height="32" rx="7" fill="url(#g)"/>'
        f'<path transform="translate(6 5.5) scale(1.25)" fill="#fff" fill-rule="evenodd" d="{LOCK}"/></g>'
    )


def classic(w, h, body, label):
    return svg(w, h, f"<defs>{GRAD}</defs>" + body, label, (INTER,))


write("classic/logo/mark.svg", classic(512, 512, classic_tile(0, 0, 512), "Security Review"))
write("classic/logo/favicon.svg", (REPO / "src/security_review/favicon.svg").read_text())
for variant, fg in (("light", "#0f172a"), ("dark", "#f8fafc")):
    write(
        f"classic/logo/logo-{variant}.svg",
        classic(
            560,
            128,
            classic_tile(4, 16, 96)
            + f'<text x="124" y="72" font-family="{CLASSIC_FONT}" font-weight="700" font-size="48" fill="{fg}">Security <tspan fill="#6366f1">Review</tspan></text>'
            + f'<text x="126" y="104" font-family="{CLASSIC_FONT}" font-size="19" fill="#64748b">AI-assisted security code review</text>',
            "Security Review",
        ),
    )
write("classic/banner/banner.svg", (REPO / "docs/assets/banner.svg").read_text())
write(
    "classic/banner/social.svg",
    classic(
        1200,
        630,
        '<rect width="1200" height="630" fill="#0f172a"/><rect width="10" height="630" fill="url(#g)"/>'
        + classic_tile(80, 200, 120)
        + f'<text x="230" y="260" font-family="{CLASSIC_FONT}" font-weight="700" font-size="64" fill="#f8fafc">Security <tspan fill="#818cf8">Review</tspan></text>'
        + f'<text x="232" y="310" font-family="{CLASSIC_FONT}" font-size="26" fill="#94a3b8"><tspan fill="#f8fafc" font-weight="700">MCP server</tspan> for AI-assisted security code review</text>',
        "Security Review: MCP server for AI-assisted security code review",
    ),
)
print("svgs")
