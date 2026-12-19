"""Screenshots of the web interface for each identity, theme, page and resolution.

Usage: ``uv run --with playwright python brands/tools/shots.py brands``, against a Controller
server filled by ``seed.py`` (fictitious data); ``SHOTS_URL``, ``SHOTS_USER`` and
``SHOTS_PASSWORD`` override the defaults.
"""

# ruff: noqa: E501  (SVG markup and fixture data read better on one line)

import os
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE = os.environ.get("SHOTS_URL", "http://127.0.0.1:8765/ui/")
USER = os.environ.get("SHOTS_USER", "admin")
PASSWORD = os.environ.get("SHOTS_PASSWORD", "Brand-Shots-2026!")
OUT = Path(sys.argv[1])
SIZES = [("1280x800", 1280, 800, 1), ("1920x1080", 1920, 1080, 1), ("2880x1800", 1440, 900, 2)]
PAGES = [("login", "login"), ("projects", "projects"), ("findings", "findings")]

with sync_playwright() as p:
    browser = p.chromium.launch()
    for brand in ("cobalt", "classic"):
        for theme in ("light", "dark"):
            for label, w, h, scale in SIZES:
                ctx = browser.new_context(
                    viewport={"width": w, "height": h},
                    device_scale_factor=scale,
                    color_scheme=theme,
                    locale="en-US",
                )
                ctx.add_init_script(
                    f"localStorage.setItem('secreview.brand','{brand}');"
                    "localStorage.setItem('secreview.theme','auto');"
                    "localStorage.setItem('secreview.language','en');"
                )
                page = ctx.new_page()
                logged = False
                for name, route in PAGES:
                    if name != "login" and not logged:
                        page.goto(BASE + "login")
                        page.fill("#username", USER)
                        page.fill("#password", PASSWORD)
                        page.click("button[type=submit]")
                        page.wait_for_url("**/projects**")
                        logged = True
                    page.goto(BASE + route)
                    page.wait_for_load_state("networkidle")
                    page.evaluate("document.fonts.ready")
                    page.wait_for_timeout(600)
                    target = OUT / brand / "screenshots" / f"{name}-{theme}-{label}.png"
                    target.parent.mkdir(parents=True, exist_ok=True)
                    page.screenshot(path=str(target))
                ctx.close()
    browser.close()
print("done")
