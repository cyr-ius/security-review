# Normes de développement

Les **normes de développement** sont les conventions de votre organisation pour chaque
technologie (Python, Angular, FastAPI, Spring…) : nommage, structure, typage, tests, gestion des
erreurs, dépendances, sécurité. Les administrateurs les rédigent dans
l'[interface web](../usage/index.md#pages) ; le serveur MCP les transmet à l'assistant IA du
développeur **avant qu'il écrive du code**, pour que le code produit les respecte dès le départ.

Elles complètent la revue de sécurité : les normes guident l'écriture, les prompts de revue
contrôlent le résultat.

## Pourquoi centraliser

- Les normes sont stockées **en base**, comme les règles. Elles ne sont pas dans votre dépôt.
- Un administrateur les écrit dans la page **Normes** de l'interface web. Il peut aussi les
  importer depuis un fichier TOML.
- Chaque norme indique ses technologies et ses motifs de fichiers (`*.py`, `angular.json`).
- Tous les projets reçoivent les mêmes normes. Une mise à jour s'applique tout de suite à tous
  les agents.

Avantage : vous écrivez vos conventions **une fois**, pour toute l'organisation. Chaque dépôt
n'a plus besoin de les recopier.

### Aucun skill à maintenir

Sans le serveur, partager des conventions avec les agents passe en général par des **skills** ou
des fichiers d'instructions : un skill Claude Code, des instructions Copilot, des règles
Cursor... Chaque agent a son propre format, et chaque fichier doit être copié dans chaque dépôt ou
sur chaque poste, puis tenu à jour partout.

Les normes centralisées évitent cela pour les conventions :

| Skills ou fichiers d'instructions | Normes centralisées |
|---|---|
| Un format par agent | Tout agent MCP (Claude Code, GitHub Copilot, Codex, Cursor...) les lit par le serveur `security-review` |
| Copiés dans chaque dépôt ou sur chaque poste | Écrites une fois, dans la page **Normes** |
| Mis à jour à la main partout | Une mise à jour s'applique tout de suite à tous les agents |
| Tous chargés, ou choisis par l'agent | Sélectionnées par technologie ou par fichier (`*.py`, `angular.json`) |

Un skill reste utile pour ce qui n'est pas une convention : une procédure, un script, un
déroulé propre à l'équipe. Les normes ne remplacent que les règles de code.

## Contenu d'une norme

| Champ | Rôle |
|---|---|
| Identifiant (`slug`) | Nom court et stable, en minuscules : `python`, `angular`, `node.js`, `c++`. Il sert dans l'URL de la ressource `standard://<slug>` et ne peut pas être changé |
| Titre, description | Affichés dans la liste et dans le catalogue transmis à l'assistant |
| Technologies | Noms et alias reconnus, séparés par des virgules (`python, fastapi`). L'identifiant est toujours reconnu |
| Motifs de fichiers | Globs qui révèlent la technologie (`*.py`, `pyproject.toml`, `angular.json`, `Dockerfile*`). Sans tenir compte de la casse, un motif contenant `/` (`.github/workflows/*`) est comparé au chemin complet, les autres au nom du fichier |
| Contenu | Les règles, en Markdown (50 000 caractères au plus) |
| Active | Une norme désactivée reste visible des administrateurs mais n'est plus servie aux assistants |

Exemple de contenu :

```markdown
### Style
- PEP 8, longueur de ligne 100, formatage `ruff format`.
- Annotations de type sur toutes les fonctions publiques.

### Erreurs
- Pas de `except Exception` silencieux : journaliser puis relancer.

### Tests
- Un test `pytest` par comportement modifié ; pas d'accès réseau.
```

Rédigez des règles **courtes, vérifiables et impératives** : l'assistant reçoit le texte tel
quel. Une norme ne doit jamais affaiblir la sécurité ; le prompt demande d'ailleurs à
l'assistant de garder le comportement sûr et de signaler le conflit le cas échéant.

## Côté développeur (MCP)

| Élément | Rôle |
|---|---|
| Prompt `development-standards` | Arguments `technologies` (par ex. `python, angular`), `files` (par ex. `pyproject.toml, angular.json`), `task`, `context`, tous facultatifs. Avec des technologies ou des fichiers, le prompt contient les normes correspondantes ; sans argument, il contient le catalogue et demande à l'assistant de détecter la pile de l'espace de travail puis d'appeler `get_development_standards` |
| Outil `list_development_standards` | Catalogue des normes actives (sans le contenu) |
| Outil `get_development_standards` | Normes à appliquer pour une liste de `technologies` et/ou de `files` (Markdown par défaut, ou JSON). Indique aussi les technologies qu'aucune norme ne couvre |
| Ressource `standards://catalog` | Catalogue, en Markdown |
| Ressource `standard://{slug}` | Une norme, en Markdown |
| [Agent Skill](../reference/prompts-tools.md#agent-skills) `skill://secreview/<slug>-standard/SKILL.md` | Une norme, pour les hôtes qui lisent les skills par MCP |

Exemple de demande à l'assistant : « Applique les normes de développement (prompt
`development-standards`) puis ajoute l'endpoint de recherche. »

Les instructions du serveur MCP demandent à l'assistant de lire, une fois au début de chaque session,
les normes de la technologie `agents` : mettez-y les règles communes à tous les dépôts (branches,
commits, exceptions de l'équipe). Créez cette norme avec `agents` dans ses technologies ; sans
elle, l'appel ne renvoie aucune norme et la session continue.

Les normes sont lues en base à chaque appel : une modification faite dans l'interface web
s'applique immédiatement à toutes les instances du serveur MCP. Elles ne sont pas limitées par
projet : tout client autorisé sur `/mcp` les lit.

## Gestion (interface web et API REST)

La page **Normes** de l'interface web liste les normes avec leurs technologies et motifs de
fichiers, et permet de les rechercher, contenu compris, et de lire chacune, avec son rendu
Markdown (permission
`standards.read`). Les utilisateurs avec `standards.manage` les créent, les modifient, les
désactivent ou les suppriment. Le champ du contenu s'ouvre en plein écran, à côté de son aperçu
Markdown. Les assistants IA, eux, reçoivent les normes actives par le serveur MCP (prompt et
outils ci-dessus), quel que soit le rôle web de l'utilisateur.

### Consignes de l'agent

Avant d'écrire une norme, vérifiez que les agents ne reçoivent pas déjà la consigne : le bouton
**Consignes de l'agent** (présent aussi dans le formulaire d'une norme) affiche, en lecture
seule, ce que le serveur MCP donne à chaque agent :

- les **instructions** données à chaque connexion, avec les réglages en vigueur ;
- la **méthode de revue** que l'outil `request_project` renvoie avant chaque revue et qui les
  complète ;
- les **prompts** (`security-review`, `codebase-review`...), tels qu'un agent les reçoit sans
  argument.

Les [checklists](checklists.md) et les [règles de scan](rules.md) couvrent déjà de nombreux
points de sécurité : le panneau renvoie à leurs pages (permission `rules.read`) et ne répète pas
les checklists que contiennent les prompts de revue. Chaque texte affiche son nombre de
caractères, sans ces checklists.

Le panneau utilise les réglages du serveur Controller. Si le serveur MCP est lancé avec une autre
valeur de `SECREVIEW_SCAN_CODE_MAX_LINES`, `SECREVIEW_AGENT_CI_CLIENT_ENABLED`,
`SECREVIEW_REPORT_LANGUAGE` ou `SECREVIEW_FIX_MIN_SEVERITY`, les agents reçoivent un texte
légèrement différent. Le fichier `AGENTS.md` d'un dépôt et les instructions de l'hôte ne sont pas
affichés.

### API REST

| Méthode | Route | Rôle requis |
|---|---|---|
| `GET` | `/api/v1/agent-guidance` | `standards.read` (instructions et prompts donnés aux agents) |
| `GET` | `/api/v1/standards` | `standards.read` (normes désactivées comprises) |
| `GET` | `/api/v1/standards/{slug}` | `standards.read` |
| `POST` | `/api/v1/standards` | `standards.manage` (`409` si l'identifiant existe déjà) |
| `PUT` | `/api/v1/standards/{slug}` | `standards.manage` (l'identifiant ne change pas) |
| `DELETE` | `/api/v1/standards/{slug}` | `standards.manage` |

```bash
curl -X POST https://secreview.example.com/api/v1/standards \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"slug": "python", "title": "Normes Python", "technologies": ["python", "fastapi"],
       "file_patterns": ["*.py", "pyproject.toml"], "content": "- PEP 8, ruff, typage."}'
```

### Import et export

Le bouton **Exporter** de la page **Normes** télécharge toutes les normes, désactivées
comprises, dans un fichier TOML (`security-review-standards.toml`), sans les champs d'audit
(auteur et date de la dernière modification). Le bouton **Importer** lit un tel fichier, **tout
ou rien** : une norme est créée, ou remplacée si son identifiant (`slug`) existe ; les autres
normes sont conservées. Utilisez-le pour copier les normes d'un serveur à l'autre, ou pour les
versionner dans un dépôt.

```toml
[[standards]]
slug = "python"
title = "Normes Python"
description = "Conventions maison"
technologies = ["python", "fastapi"]
file_patterns = ["*.py", "pyproject.toml"]
enabled = true                     # facultatif (true par défaut)
content = """
- PEP 8, ruff, typage.
"""
```

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/v1/packs/standards` | `standards.read` : fichier TOML de toutes les normes |
| `POST` | `/api/v1/packs/standards` | `standards.manage` : corps `{"name": "standards.toml", "content": "<TOML>"}` ; renvoie les identifiants créés (`created`) et remplacés (`updated`), `422` avec les erreurs si le fichier est invalide |

## Limites

- 200 normes au plus ; 32 technologies et 32 motifs de fichiers par norme.
- Un fichier importé est limité à 4 Mio.
- Recherche par l'outil ou le prompt : 50 technologies et 500 noms de fichiers au plus, et
  `SECREVIEW_MAX_CONTENT_CHARS` caractères au total.
- Le contenu est du texte transmis à l'assistant : n'y mettez ni secret ni donnée sensible.
