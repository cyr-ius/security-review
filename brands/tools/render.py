"""Render the SVG logos and banners of brands/ to PNG at several resolutions.

Usage: ``uv run --with playwright python brands/tools/render.py brands`` (Chromium installed
with ``playwright install chromium``).
"""

# ruff: noqa: E501  (SVG markup and fixture data read better on one line)

import base64
import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(sys.argv[1])
MARK_SIZES = [16, 32, 48, 64, 128, 180, 192, 256, 512, 1024]
SCALES = [1, 2, 4]

with sync_playwright() as p:
    browser = p.chromium.launch()

    def render(svg: Path, target: Path, width: int, height: int, transparent: bool) -> None:
        page = browser.new_page(viewport={"width": width, "height": height})
        page.set_content(
            f"<html><body style='margin:0;background:transparent'>"
            f"<img src='data:image/svg+xml;base64,{base64.b64encode(svg.read_bytes()).decode()}' "
            f"style='display:block;width:{width}px;height:{height}px'></body></html>"
        )
        page.wait_for_function("document.images[0].complete")
        page.wait_for_timeout(300)
        target.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(target), omit_background=transparent)
        page.close()

    for svg in sorted(ROOT.glob("*/*/*.svg")):
        w, h = (
            int(float(v))
            for v in re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', svg.read_text()).groups()
        )
        png = svg.parent / "png"
        if svg.stem in ("mark", "favicon", "symbol-light", "symbol-dark"):
            sizes = (
                MARK_SIZES
                if svg.stem == "mark"
                else [16, 32, 48, 64]
                if svg.stem == "favicon"
                else [64, 128, 256, 512]
            )
            for size in sizes:
                render(svg, png / f"{svg.stem}-{size}.png", size, size, True)
        elif svg.parent.name == "logo":
            for s in SCALES:
                render(svg, png / f"{svg.stem}-{w * s}x{h * s}.png", w * s, h * s, True)
        else:
            for s in (1, 2):
                render(svg, png / f"{svg.stem}-{w * s}x{h * s}.png", w * s, h * s, False)
    browser.close()
print("rendered")
