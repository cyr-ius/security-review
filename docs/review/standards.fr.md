# Normes de développement

Les **normes de développement** sont les conventions de votre organisation pour chaque
technologie (Python, Angular, FastAPI, Spring…) : nommage, structure, typage, tests, gestion des
erreurs, dépendances, sécurité. Les administrateurs les rédigent dans
l'[interface web](../usage/index.md#pages) ; le serveur MCP les transmet à l'agent IA du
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
| Titre, description | Affichés dans la liste et dans le catalogue transmis à l'agent |
| Technologies | Noms et alias reconnus, séparés par des virgules (`python, fastapi`). L'identifiant est toujours reconnu |
| Motifs de fichiers | Globs qui révèlent la technologie (`*.py`, `angular.json`, `Dockerfile*`) |
| Contenu | Les règles, en Markdown (50 000 caractères au plus) |
| Active | Une norme désactivée reste visible des administrateurs mais n'est plus servie aux agents |

Les motifs ignorent la casse. Un motif contenant `/` (`.github/workflows/*`) est comparé au
chemin complet, les autres (comme `pyproject.toml`) au nom du fichier.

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

Rédigez des règles **courtes, vérifiables et impératives** : l'agent reçoit le texte tel
quel. Une norme ne doit jamais affaiblir la sécurité ; le prompt demande d'ailleurs à
l'agent de garder le comportement sûr et de signaler le conflit le cas échéant.

## Côté développeur (MCP)

Demandez à votre agent, par exemple : « Applique les normes de développement (prompt
`development-standards`) puis ajoute l'endpoint de recherche. »

| Élément | Rôle |
|---|---|
| Prompt `development-standards` | Donne les normes avant d'écrire le code |
| Outil `list_development_standards` | Catalogue des normes actives, sans le contenu |
| Outil `get_development_standards` | Normes pour des `technologies` et/ou `files` (Markdown ou JSON), et technologies non couvertes |
| Ressource `standards://catalog` | Catalogue, en Markdown |
| Ressource `standard://{slug}` | Une norme, en Markdown |
| [Agent Skill](../reference/prompts-tools.md#agent-skills) `skill://secreview/<slug>-standard/SKILL.md` | Une norme, pour les hôtes qui lisent les skills par MCP |

Le prompt accepte `technologies` (`python, angular`), `files` (`pyproject.toml, angular.json`),
`task` et `context`, tous facultatifs. Sans technologies ni fichiers, il donne le catalogue et
demande à l'agent de détecter votre pile.

**Règles communes à tous les dépôts.** Créez une norme avec `agents` dans ses technologies :
l'agent la lit une fois au début de chaque session. Mettez-y branches, commits et exceptions
de l'équipe. Sans elle, la session continue simplement.

Les changements s'appliquent aussitôt à tous les serveurs MCP. Les normes ne sont pas limitées
par projet : tout client autorisé sur `/mcp` les lit.

## Gestion (interface web et API REST)

La page **Normes** liste les normes avec leurs technologies et motifs de fichiers. Avec
`standards.read`, vous les recherchez (contenu compris) et les lisez. Avec `standards.manage`,
vous les créez, modifiez, désactivez ou supprimez.

Le champ du contenu s'ouvre en plein écran, à côté de son aperçu Markdown. Les agents
reçoivent les normes actives quel que soit votre rôle web.

### Consignes de l'agent

Avant d'écrire une norme, vérifiez que les agents ne reçoivent pas déjà la consigne. Le bouton
**Consignes de l'agent** affiche, en lecture seule :

- les **instructions** données à chaque connexion, avec les réglages en vigueur ;
- la **méthode de revue** que `request_project` renvoie avant chaque revue ;
- les **prompts** (`security-review`, `codebase-review`...), sans argument.

Il renvoie aux pages des [checklists](checklists.md) et des [règles de scan](rules.md)
(`rules.read`) au lieu de les répéter. Chaque texte affiche son nombre de caractères.
[Réglages utilisés](../advanced/rules.md#reglages-des-consignes-de-lagent).

### API REST

Voir [les normes par l'API REST](../advanced/rules.md#normes-de-developpement).

### Import et export

Il sert à copier les normes d'un serveur à l'autre, ou à les versionner dans un dépôt.

- **Exporter** (page **Normes**) télécharge toutes les normes, désactivées comprises, dans
  `security-review-standards.toml`, sans l'auteur ni la date de la dernière modification.
- **Importer** lit un tel fichier, **tout ou rien** : une norme est créée, ou remplacée si son
  `slug` existe. Les autres sont conservées.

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

## Limites

- 200 normes au plus ; 32 technologies et 32 motifs de fichiers par norme.
- Un fichier importé est limité à 4 Mio.
- Recherche par l'outil ou le prompt : 50 technologies et 500 noms de fichiers au plus, et
  `SECREVIEW_MAX_CONTENT_CHARS` caractères au total.
- Le contenu est du texte transmis à l'agent : n'y mettez ni secret ni donnée sensible.
