# Documentation

La documentation est écrite en Markdown dans `docs/`, en **anglais et en français**, et
construite avec [MkDocs Material](https://squidfunk.github.io/mkdocs-material/) et le plugin
[mkdocs-static-i18n](https://ultrabug.github.io/mkdocs-static-i18n/).

```bash
uv sync --inexact --extra docs   # --inexact garde les autres extras installés
uv run mkdocs serve              # aperçu sur http://127.0.0.1:8000, rechargement à chaud
uv run mkdocs build --strict     # ce que fait la CI : un lien cassé fait échouer le build
```

- Chaque page existe deux fois, côte à côte : `page.md` en anglais (langue par défaut, servie à
  la racine du site) et `page.fr.md` en français (servie sous `/fr/`). Modifiez les deux dans le
  même commit.
- Les liens entre pages visent le fichier anglais (`../reference/cli.md`) : depuis une page
  française, le plugin les fait pointer vers la page française. Les ancres suivent les titres de
  chaque langue (`#report-language` en anglais, `#langue-des-rapports` en français).
- Le menu suit l'ordre d'une mise en œuvre :
    - **Démarrage** (`getting-started/`), **Revue de sécurité** (`review/`) et **Application**
      (`usage/`) ne contiennent que l'essentiel pour travailler ;
    - **Connecteurs** (`usage/connectors/`, sous-menu d'**Application**) a une page par connecteur
      intégré ;
    - **Avancé** (`advanced/`) regroupe les détails et les fonctions facultatives.
- Pour ajouter une page, créez les deux fichiers dans `docs/`, déclarez le fichier anglais dans
  la section `nav` de `mkdocs.yml` et traduisez son titre dans `nav_translations` (langue `fr`
  du plugin `i18n`).
- Pour montrer un fichier de `examples/`, incluez-le plutôt que de le copier :
  `--8<-- "kubernetes/postgres.yaml"` (`pymdownx.snippets`, chemins relatifs à `examples/`). Un
  fichier absent fait échouer le build.
- Pour citer la version documentée, utilisez ces marqueurs, remplacés par le hook
  `scripts/mkdocs_hooks.py` à partir de `pyproject.toml` :
    - `\{{ release_tag }}` (`v3.0.0`) au lieu de `master` dans un lien vers un fichier du dépôt ;
    - `\{{ release_version }}` (`3.0.0`) pour épingler le paquet (`security-review==3.0.0`).

## Règles de rédaction

### Lisibilité

Écrivez pour une personne qui découvre le produit et cherche une réponse, pas pour celle qui a
écrit le code.

- **La pratique d'abord, la technique dans Avancé** : hors de la section **Avancé**, une page dit
  comment faire au quotidien et garde l'essentiel. Fonctionnement interne, cas limites, réglages fins
  et API vont dans `advanced/`, avec un lien depuis la page pratique. Déplacez-les, ne les
  supprimez pas.
- **Commencez par l'utile** : à quoi sert la page ou la section, puis un exemple, puis les détails.
- **Une idée par paragraphe**, trois phrases au plus, soit moins de 60 mots environ. Au-delà,
  découpez en liste, en étapes numérotées ou en sous-titres.
- **Une phrase courte plutôt qu'une parenthèse ou une incise** : pas de suite de propositions
  séparées par des points-virgules.
- **Un tableau se parcourt** : une ligne par option ou par commande, une phrase courte par
  cellule (25 mots au plus). L'explication va sous le tableau.
- **Un encadré** (`!!! note`, `!!! warning`) pour ce qu'il ne faut pas manquer, un par section au
  plus.
- **Des mots simples** : dites l'effet pour le lecteur avant le mécanisme interne. Un détail
  d'implémentation qui ne change rien pour lui n'a pas sa place dans la page.
- **Un lien plutôt qu'une répétition** quand une autre page explique déjà le sujet.

La page [Ligne de commande](../reference/cli.md) sert de modèle.

### Conventions

- Les deux versions d'une page disent la même chose : pas de section qui n'existe que dans une
  langue. Les exemples (commandes, sorties, JSON) sont identiques ; seuls le texte et les
  commentaires sont traduits.
- L'interface web est traduite (anglais, français, espagnol) : chaque version cite les libellés
  de l'interface dans sa langue, tels qu'ils s'affichent (**Tokens** en anglais, **Jetons** en
  français).
- Le processus qui sert l'interface web et l'API REST s'appelle toujours **Controller server** en
  anglais et **serveur Controller** en français : « Controller » garde sa forme anglaise et sa
  majuscule, et n'est jamais employé seul. Les commandes, noms de fichiers et identifiants
  (`security-review-controller`, `SECREVIEW_CONTROLLER_URL`) ne changent pas.
- Le produit s'appelle **Security Review** dans le texte, présenté d'abord comme le **serveur
  MCP de revue de code sécurité assistée par l'IA**, et `secreview` quand il faut un nom
  court technique (labels, répertoires). Les commandes (`security-review-mcp`,
  `security-review-controller`, `security-review-ci`) et l'image `security-review` gardent
  leur nom.
- L'IA qui relit ou écrit le code s'appelle un **agent** (ou « agent IA »), jamais un « assistant »,
  sauf dans un nom de produit (JetBrains AI Assistant).
- Une vue de l'interface web s'appelle une **page** (la page **Jetons**), jamais un « écran »,
  sauf dans « plein écran ».
- Les exemples sont copiables tels quels : options, noms de variables et sorties correspondent au
  code actuel.
- Un changement du code met à jour sa documentation dans le même commit. Le tableau « Si vous
  modifiez... » d'`AGENTS.md` donne les pages à mettre à jour pour chaque type de changement
  (outil MCP, règle de scan, option CLI, paramètre `SECREVIEW_*`, API REST…).
- Une capture de l'interface web va dans `docs/assets/screenshots/`, prise dans chaque langue avec
  le thème clair et des données fictives : `nom.png` (anglais) et `nom.fr.png` (français). Les deux
  pages pointent vers `nom.png` ; le plugin i18n sert la version française sous `/fr/`.

## README

`README.md` (anglais, affiché sur PyPI et GitHub) et `README.fr.md` (français) sont des vitrines
synthétiques, pas une seconde documentation. Ils ont le même contenu, traduit, et ne contiennent
qu'une courte description, les capacités principales (une ligne chacune), une installation
minimale, un exemple de configuration d'hôte et des liens vers la documentation.

- Tout ce qui figure dans le README figure aussi dans `docs/` ; l'inverse n'est pas vrai.
- Une capacité visible ajoutée (outil, prompt, commande, transport) reçoit **une ligne** dans le
  README, avec un lien vers sa page ; une capacité retirée ou renommée y est corrigée.
- Modifiez les deux fichiers ensemble. Les liens visent le site publié :
  `https://docs.security-review.net/...` depuis `README.md`,
  `https://docs.security-review.net/fr/...` (ancres françaises) depuis
  `README.fr.md`.

## Publication

Le workflow `.github/workflows/docs.yml` :

- sur une **pull request** qui touche `docs/`, `mkdocs.yml`, `examples/`, `pyproject.toml`
  (version des liens) ou le hook `scripts/mkdocs_hooks.py` : construit le site en mode
  `--strict` (vérification seulement) ;
- sur un **push sur `master`** : construit le site et le publie sur GitHub Pages.

Activation unique dans le dépôt GitHub : **Settings → Pages → Build and deployment → Source :
GitHub Actions**.
