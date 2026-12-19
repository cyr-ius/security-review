# Éléments de marque

[English](README.md)

Logos, bandeaux et captures d'écran de **Security Review**, pour chaque identité visuelle de
l'interface web : **Cobalt** (par défaut) et **Classique**. L'identité se choisit dans
l'interface web ([Interface web](https://cyr-ius.github.io/security-review/fr/usage/)).

```text
brands/
├── cobalt/                 # identité actuelle
│   ├── logo/               # sources SVG
│   │   ├── mark.svg            # icône d'application (tuile)
│   │   ├── favicon.svg         # 16-32 px : les chevrons seuls
│   │   ├── symbol-light.svg    # bouclier, sur fond clair
│   │   ├── symbol-dark.svg     # bouclier, sur fond sombre
│   │   ├── logo-light.svg      # bouclier + nom, sur fond clair
│   │   ├── logo-dark.svg       # bouclier + nom, sur fond sombre
│   │   └── png/                # icône 16-1024 px, symboles 64-512 px, logos @1x @2x @4x
│   ├── banner/
│   │   ├── banner.svg          # 1280x320 (README)
│   │   ├── social.svg          # 1200x630 (aperçus de liens)
│   │   └── png/                # @1x et @2x
│   └── screenshots/        # non versionné (.gitignore) : connexion, projets, findings × clair, sombre × 1280x800, 1920x1080, 2880x1800
├── classic/                # identité précédente, même organisation (sans symbole)
└── tools/                  # scripts qui produisent tout ce qui précède
```

Les SVG embarquent leurs polices (Space Grotesk, Inter, JetBrains Mono, sous licence SIL Open
Font License) : ils s'affichent pareil partout. PNG transparents pour les logos, opaques pour les
bandeaux et les captures. Les captures montrent des données fictives.

## Couleurs (Cobalt)

| Nom | Valeur | Usage |
|---|---|---|
| Encre | `#0b1220` | barre latérale, panneaux de marque, tuiles |
| Brume | `#f4f6fa` | fond des pages (thème clair) |
| Cobalt | `#1d4ed8` | accent sur fond clair (boutons, liens) |
| Lueur | `#6e9bff` | accent sur fond sombre, chevrons du logo |

## Régénérer

Depuis la racine du dépôt, avec les dépendances web installées (`npm --prefix web ci`) et un
Chromium pour Playwright (`uv run --with playwright playwright install chromium`) :

```bash
python3 brands/tools/make_svgs.py brands                        # logos et bandeaux SVG
uv run --with playwright python brands/tools/render.py brands   # leurs versions PNG
```

Captures, ignorées par git (trop lourdes pour le dépôt) : compilez l'interface (`npm --prefix web run build`), lancez un serveur Controller
jetable rempli de données fictives (instructions en tête de `tools/seed.py`, jamais sur une vraie
base), puis :

```bash
uv run --with playwright python brands/tools/shots.py brands
```
