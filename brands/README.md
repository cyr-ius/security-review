# Brand assets

[Français](README.fr.md)

Logos, banners and screenshots of **Security Review**, for each visual identity of the web
interface: **Cobalt** (default) and **Classic**. The identity is chosen in the web interface
([Web interface](https://cyr-ius.github.io/security-review/usage/)).

```text
brands/
├── cobalt/                 # current identity
│   ├── logo/               # SVG sources
│   │   ├── mark.svg            # app icon (tile)
│   │   ├── favicon.svg         # 16-32 px: the chevrons alone
│   │   ├── symbol-light.svg    # shield, on a light background
│   │   ├── symbol-dark.svg     # shield, on a dark background
│   │   ├── logo-light.svg      # shield + name, on a light background
│   │   ├── logo-dark.svg       # shield + name, on a dark background
│   │   └── png/                # mark 16-1024 px, symbols 64-512 px, logos @1x @2x @4x
│   ├── banner/
│   │   ├── banner.svg          # 1280x320 (README)
│   │   ├── social.svg          # 1200x630 (link previews)
│   │   └── png/                # @1x and @2x
│   └── screenshots/        # not versioned (.gitignore): login, projects, findings × light, dark × 1280x800, 1920x1080, 2880x1800
├── classic/                # previous identity, same layout (no symbol)
└── tools/                  # scripts that produce everything above
```

The SVG files embed their fonts (Space Grotesk, Inter, JetBrains Mono, under the SIL Open Font
License): they render the same everywhere. Transparent PNGs for the logos, opaque for the
banners and screenshots. The screenshots show fictitious data.

## Colors (Cobalt)

| Name | Value | Use |
|---|---|---|
| Ink | `#0b1220` | sidebar, brand panels, tiles |
| Mist | `#f4f6fa` | page background (light theme) |
| Cobalt | `#1d4ed8` | accent on a light background (buttons, links) |
| Glow | `#6e9bff` | accent on a dark background, chevrons of the logo |

## Regenerating

From the repository root, with the web dependencies installed (`npm --prefix web ci`) and a
Chromium for Playwright (`uv run --with playwright playwright install chromium`):

```bash
python3 brands/tools/make_svgs.py brands                        # SVG logos and banners
uv run --with playwright python brands/tools/render.py brands   # their PNG versions
```

Screenshots, ignored by git (too heavy for the repository): build the interface (`npm --prefix web run build`), start a throwaway Controller
server filled with fictitious data (instructions at the top of `tools/seed.py`, never on a real
database), then:

```bash
uv run --with playwright python brands/tools/shots.py brands
```
