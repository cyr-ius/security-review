# Intégration aux IDE (note de conception)

!!! note "Statut : implémenté"
    La fonctionnalité est implémentée sur la branche `feat/ide-integration`. Cette page reste
    la **note de conception** (décisions, contrat, écarts). Pour l'usage, voir
    [Éditeurs (VS Code, IntelliJ)](../getting-started/ide.md) et
    [Éditeurs, serveur de langage](../advanced/ide.md).

## Contexte

La grande majorité des développeurs travaillent avec un agent IA, qui utilise le serveur MCP
pour les revues. Une partie n'en a pas. Les éditeurs utilisés sont **VS Code** et
**IntelliJ** ; Cursor et Windsurf ne le sont pas.

Aujourd'hui, un développeur voit les findings dans l'interface web, dans la sortie de
`security-review-ci` ou, s'il l'a configuré, dans un visualiseur SARIF. Rien ne les affiche
directement dans l'éditeur, à la ligne concernée, sans agent.

## Objectifs

1. **Afficher les findings ouverts dans l'éditeur** : soulignements et panneau des problèmes,
   à la ligne enregistrée, avec la règle, la CWE et la recommandation.
2. **Scanner le fichier à l'enregistrement**, avec les règles du serveur Controller, sans
   enregistrer de rapport.
3. **Signaler le texte caché** (règles `AI-*`) hors ligne, comme `security-review-ci guard`.
4. **Proposer des actions rapides** : insérer un `secreview:ignore <ID>` justifié, ouvrir le
   finding dans l'interface web.
5. **Faciliter la connexion au serveur MCP** dans VS Code.

## Hors périmètre

- **Le triage dans l'éditeur.** `accepted` et `false_positive` restent décidés par une personne
  connectée à l'interface web (session, jamais un jeton Bearer). L'éditeur ne fait que proposer
  un lien vers le finding.
- **Remplacer le serveur MCP.** Les développeurs qui ont un agent continuent leurs revues par
  MCP ; l'éditeur affiche les résultats.
- **Exécuter les règles sur le poste**, en dehors des règles `AI-*` déjà copiées dans le client.
  Les règles restent sur le serveur Controller.
- Cursor, Windsurf et Open VSX.

## Architecture

La logique est écrite **une seule fois**, dans un serveur LSP (Language Server Protocol)
fourni par le client de pipeline : `security-review-ci lsp`. Chaque éditeur n'a qu'une
**enveloppe mince**, qui lance ce serveur, garde le jeton dans le coffre de l'éditeur et
ajoute quelques commandes.

```mermaid
flowchart LR
    subgraph poste["Poste du développeur"]
        vscode["Extension VS Code<br/>(TypeScript)"]
        intellij["Plugin IntelliJ<br/>(Kotlin)"]
        lsp["security-review-ci lsp<br/>(Python, bibliothèque standard)"]
        vscode -- "LSP (stdio)" --> lsp
        intellij -- "LSP (stdio)" --> lsp
    end
    controller["Serveur Controller<br/>/api/v1/..."]
    mcp["Serveur MCP<br/>/mcp"]
    lsp -- "HTTPS + jeton" --> controller
    vscode -. "déclaration du serveur MCP" .-> mcp
```

**Pourquoi dans `security-review-ci`** :

- il sait déjà joindre le serveur Controller (`call`, `controller_endpoint`, HTTPS obligatoire
  hors boucle locale, réponses bornées), lire un jeton sans le journaliser, détecter le langage
  d'un fichier (`detect_language`) et appliquer les exclusions ;
- il contient déjà les règles `AI-*` de `guard`, utilisables hors ligne ;
- il est publié seul sur PyPI et téléchargeable depuis le serveur Controller
  (`/api/ci-client/`) : sa distribution est réglée ;
- JSON-RPC sur stdio s'écrit avec la bibliothèque standard : la contrainte du client est
  respectée ;
- il se teste avec pytest, comme le reste du client (`main(argv, fetch=...)`).

**Le compromis** : le poste doit avoir Python, ou `uv`, qui l'installe. C'est déjà le cas pour
les hooks de commit et pour `guard`.

### Structure du client : un petit paquet

`ci_client.py` (près de 1 500 lignes) devient un paquet. Le serveur LSP, qui tourne en continu,
puis le flux OAuth (M4) en doubleraient la taille, et ils n'ont rien à voir avec les commandes de
pipeline.

```
src/security_review/ci_client/
├── __init__.py   # commandes de pipeline, guard, main : le contenu actuel de ci_client.py
├── __main__.py   # python -m
├── lsp.py        # protocole JSON-RPC, diagnostics, actions rapides
└── oauth.py      # flux OAuth du rôle ide (M4)
```

- **Imports relatifs uniquement** (`from . import ...`) : le même code fonctionne sous
  `security_review.ci_client` (paquet complet) et sous `security_review_ci` (distribution seule).
- **Bibliothèque standard uniquement**, vérifiée par un test sur les imports de tout le paquet.
- `main` charge `lsp` seulement pour la commande `lsp` : les commandes de pipeline ne chargent
  rien de plus qu'aujourd'hui.
- Le point d'entrée (`security_review.ci_client:main`) et les modules qui importent `ci_client`
  (`codescan`, `cli`, `server`...) ne changent pas : `__init__.py` garde les mêmes noms.
- `scripts/build_ci_client.py` copie le répertoire en `security_review_ci/`, et
  `clients/ci_wheel.py` met chaque fichier `.py` du paquet dans la roue servie par le serveur
  Controller.
- Ce qui change pour l'utilisateur : on ne copie plus un seul fichier sur un agent de build
  (`python3 ci_client.py`), mais un répertoire (`python3 -m ci_client`). L'installation par
  `uv tool install security-review-ci` ou par le serveur Controller est inchangée.
  `docs/advanced/architecture/ci` sera mis à jour.

## Le serveur LSP

### Configuration

L'enveloppe transmet au serveur, dans `initializationOptions` :

| Option | Rôle | Défaut |
|---|---|---|
| `controllerUrl` | URL du serveur Controller | `SECREVIEW_CONTROLLER_URL` |
| `project` | Projet des findings | nom du dépôt (`git remote get-url origin`), normalisé par le serveur |
| `scanOnSave` | Scanner le fichier à l'enregistrement | `false` tant que le projet n'est pas confirmé |
| `minSeverity` | Sévérité minimale affichée | `low` |
| `refreshMinutes` | Intervalle de rafraîchissement des findings | `10` |
| `fallbackBranch` | Branches de base séparées par des virgules, dont la branche courante hérite les findings (la première qui a des rapports) | trouvée dans l'historique git parmi les branches des rapports (jeton `ci` : branche par défaut du dépôt, `git symbolic-ref refs/remotes/origin/HEAD`) |
| `readSecret` | `true` quand l'enveloppe répond à `secreview/readSecret` (coffre partagé par ses fenêtres) | `false` |

Le jeton n'est **jamais** une option LSP ni un argument de commande : l'enveloppe le passe dans
la variable d'environnement `SECREVIEW_CI_TOKEN` au lancement du processus (voir
[Authentification](#authentification)).

### Findings ouverts

Au démarrage, puis tous les `refreshMinutes`, à chaque changement de branche, sur commande et à
chaque nouvelle révision du [flux d'événements](../advanced/ide.md#mises-a-jour-en-direct) (jeton `ide`), le serveur lit les findings ouverts **de la branche courante** et publie des
diagnostics (`textDocument/publishDiagnostics`) :

| Champ LSP | Valeur |
|---|---|
| `range` | `line_start` à `line_end` du finding |
| `severity` | `critical`, `high` → Error ; `medium` → Warning ; `low` → Information ; `info` → Hint |
| `code` | identifiant de la règle (`PY-012`, `OPENGREP:...`) |
| `codeDescription.href` | `<controllerUrl>/ui/findings/<id>` (voir [Adresse d'un finding](#adresse-dun-finding)) |
| `source` | `secreview` |
| `message` | titre, CWE, recommandation, puis `Report of branch <nom>` (avec `(inherited)` pour une autre branche que la branche courante) ou `Report without branch`, plus `, commit abc1234` quand il est connu |

**Branche courante** :

- la branche est lue par `git rev-parse --abbrev-ref HEAD`, et relue quand `.git/HEAD` change
  (`workspace/didChangeWatchedFiles`) ;
- les findings des rapports de cette branche sont affichés, avec ceux des rapports enregistrés
  sans branche (`scan-deps` ou `report` sans `--branch`, anciens rapports) : `unbranched=include` ;
- les findings hérités de la **branche de base** (celle dont la branche courante est partie) sont
  toujours ajoutés, que la branche courante ait des rapports qui lui soient propres ou non (voir
  [Branche de base](#branche-de-base)) ;
- un finding hérité d'un rapport de scan (`scan-codebase`, `dependency-scan`) dont un rapport plus
  récent du même type sur la branche courante a scanné le fichier porte `fixed_on_branch_at` :
  si le scan l'avait retrouvé, son occurrence l'aurait remplacé. Son diagnostic est un indice
  (`Not found again by the scan of <branche> of <date>`) ; il reste ouvert et dans la gate ;
- un HEAD détaché (rebase en cours, tag extrait) affiche la branche de base, sinon les rapports sans
  branche seuls (`unbranched=only`), jamais toutes les branches mélangées. La gate suit le même
  périmètre ;
- chaque diagnostic nomme la branche de son propre rapport (ou « sans branche »).

#### Branche de base

La requête est `base=<branche>` de `ide/findings` et `ide/gate`. Elle garde les problèmes connus sur
l'une ou l'autre branche (par empreinte), quelle que soit la branche de leur dernière occurrence.
Un serveur Controller qui ne répond pas `base` (plus ancien), ou le SARIF du jeton `ci`, donne
chaque branche à part : le serveur fusionne les deux listes, chaque finding une fois.

**Comment la branche est choisie**

Avec la liste de `GET /api/v1/ide/branches`, c'est le premier candidat de `fallbackBranch` qui y
figure. Sans cette option, le serveur prend, dans la liste (20 au plus, la plus récemment analysée
d'abord) :

1. la branche dont le commit manque le moins de commits de `HEAD`
   (`git rev-list --left-right --count <commit>...HEAD`) ;
2. puis la plus proche ;
3. puis la plus récemment analysée.

Deux sortes de branches sont ignorées :

- une branche sans référence locale ni `origin/<branche>` : supprimée après sa fusion, ses rapports
  en feraient la plus proche ;
- une branche dont le `first_report_at` est postérieur à celui de la branche courante : elle en est
  issue (sauf la branche par défaut, `origin/HEAD`).

Le commit est celui du dernier rapport de la branche quand le clone l'a, sinon `origin/<branche>` ou
la branche locale. Le résultat est gardé tant que `HEAD`, la liste et les branches existantes ne
changent pas.

Avec le jeton `ci` (pas de liste), c'est le premier candidat de `fallbackBranch` qui a des rapports
qui lui sont propres, sinon la branche par défaut du dépôt quand elle en a.

**Source v0** : `GET /api/v1/ci/sarif?project=...&branch=...`. Cette route donne déjà les
findings ouverts (décisions expirées comprises), avec leur emplacement, leur sévérité et
`properties.findingId` ; il lui manque le filtre `branch` (voir
[Changements côté serveur Controller](#changements-cote-serveur-controller)).

**Lignes décalées** : un finding pointe vers la ligne du commit du rapport. Si le fichier a
changé depuis ce commit (`git diff --quiet <commit> -- <fichier>`), le diagnostic est rétrogradé
en Hint, avec la mention « ligne au commit `abc1234` ». Les fichiers absents du poste sont
ignorés.

### Scan à l'enregistrement

Sur `textDocument/didSave`, si `scanOnSave` est actif :

- le fichier doit être dans l'espace de travail, suivi par git ou non ignoré, sans lien
  symbolique, d'un langage reconnu par `detect_language`, et sous la taille maximale ;
- un délai de 2 secondes regroupe les enregistrements rapprochés, avec une seule requête en
  cours par fichier ;
- le contenu part vers `POST /api/v1/ci/scan/code` avec **un seul fichier** et `save: false` :
  rien n'est enregistré ;
- les résultats remplacent les diagnostics `secreview (scan)` de ce fichier, distincts des
  findings enregistrés ;
- un 503 avec `Retry-After` ou un 429 suspend les scans pendant le délai demandé, sans afficher
  d'erreur à chaque enregistrement.

### Texte caché, hors ligne

Sur `textDocument/didOpen` et `didChange`, le serveur applique les règles `AI-*` de `guard`
(`guard_matches`) au contenu ouvert, sans réseau. Les correspondances sont des diagnostics
Warning de source `secreview (ai)`.

### Actions rapides et commandes

| Action | Effet |
|---|---|
| Ignorer avec justification | Insère `secreview:ignore <ID> (<motif saisi>)` en commentaire, dans la syntaxe du langage |
| Ouvrir dans l'interface web | `window/showDocument` (externe) vers le finding |
| `secreview.refresh` | Relit les findings ouverts |
| `secreview.scanFile` | Scanne le fichier courant, même sans `scanOnSave` |

Aucune action ne change un statut, ne propose de statut ni n'enregistre de rapport.

### Journalisation

stdout est réservé au protocole LSP, comme pour le serveur MCP en stdio : les journaux vont sur
stderr ou par `window/logMessage`, sans jeton ni URL avec identifiants.

### Contrat avec les enveloppes

Ce contrat est commun au serveur LSP, à l'extension VS Code et au plugin IntelliJ. Toute
modification se fait ici d'abord.

**Lancement** : `security-review-ci lsp`, en stdio. Variables d'environnement lues au
démarrage :

| Variable | Rôle |
|---|---|
| `SECREVIEW_CONTROLLER_URL` | URL du serveur Controller, si `controllerUrl` n'est pas donné |
| `SECREVIEW_CI_TOKEN` | Jeton `ci` personnel (v0, et repli après M4) |
| `SECREVIEW_IDE_REFRESH_TOKEN` | Jeton de rafraîchissement OAuth du rôle `ide`, gardé par l'enveloppe (M4) |

**Réponse à `initialize`** : `serverInfo` = `{"name": "security-review-ci", "version": "<version>"}`.
L'enveloppe compare cette version à sa version minimale.

**Commandes** (`workspace/executeCommand`, annoncées dans `executeCommandProvider`) :

| Commande | Arguments | Effet |
|---|---|---|
| `secreview.refresh` | aucun | Relit les findings et le gate |
| `secreview.scanFile` | `[uri]` | Scanne ce fichier, même sans `scanOnSave` |
| `secreview.openFinding` | `[findingId]` | Ouvre `/ui/findings/<id>` par `window/showDocument` (`external: true`) |
| `secreview.signIn` | aucun | Connexion OAuth du rôle `ide` (M4) |
| `secreview.signOut` | aucun | Oublie les jetons OAuth (M4) |

**Notification du serveur `secreview/status`**, envoyée après chaque rafraîchissement :

```json
{
  "project": "security-review",
  "branch": "feat/ide-integration",
  "shownBranch": "feat/ide-integration",
  "baseBranch": "dev",
  "baseSource": "auto",
  "findings": 12,
  "inheritedFindings": 9,
  "fixedOnBranch": 1,
  "hiddenFindings": 3,
  "gate": {"passed": false, "failOn": "high", "blocking": 2},
  "authenticated": true,
  "error": null,
  "codebaseReview": {"due": true, "reasons": ["requested"], "lastReviewAt": "2026-11-02T10:00:00+00:00"},
  "newCode": {"passed": true, "headCommit": "3f1c…", "blocking": 0, "new": 1, "existing": 4, "indeterminate": 0, "baseFallback": false, "evaluatedAt": "2026-12-22T10:00:00+00:00"},
  "summary": {
    "code": {"info": 0, "low": 3, "medium": 5, "high": 2, "critical": 0},
    "dependency": {"info": 0, "low": 0, "medium": 1, "high": 3, "critical": 1}
  }
}
```

Les champs de cette notification :

| Champ | Signification |
|---|---|
| `baseBranch` | Branche de base dont les findings sont hérités (`null` : aucune) |
| `baseSource` | Façon dont elle a été choisie : `auto` (historique git ou branche par défaut) ou `setting` (`fallbackBranch`) |
| `inheritedFindings` | Diagnostics des rapports d'une autre branche que la courante (pas ceux sans branche) |
| `fixedOnBranch` | Ceux d'entre eux qui portent `fixed_on_branch_at` |
| `hiddenFindings` | Findings ouverts des autres branches écartés par le filtre de branche |
| `authenticated` | `false` sans jeton ou quand le serveur Controller l'a refusé (401) |
| `gate` | `null` quand il n'a pas pu être lu |
| `error` | Message court, sans jeton ni URL avec identifiants |
| `codebaseReview` | Indique si une revue de tout le dépôt est due |
| `newCode` | Verdict de la gate diff-aware pour le `HEAD` extrait |
| `summary` | Findings ouverts de la branche affichée, par groupe et sévérité |
| `findings` | Nombre de diagnostics affichés |

- **`hiddenFindings`** vient de `other_branches` de `ide/findings`. Il vaut `null` avec le jeton
  `ci` (route SARIF) ou un serveur Controller plus ancien.
- **`authenticated`** : à `false`, VS Code ne propose que la connexion dans son menu.
- **`error`** : l'enveloppe l'affiche dans la barre d'état.
- **`codebaseReview`** :
  [revue de tout le dépôt](../usage/projects.md#revue-complete-du-code), avec `reasons` à
  `requested` et/ou `interval`. Il n'est lu qu'avec le jeton OAuth, et vaut `null` sinon ou s'il n'a
  pas pu être lu. Les enveloppes l'affichent dans la barre d'état et proposent la revue.
- **`newCode`** : la [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff) de
  `ide/new-code`, qu'appliquent un hook pre-push ou une pull request, et que `gate` (la gate
  historique des rapports enregistrés) peut contredire. Il n'est lu qu'avec le jeton OAuth, et vaut
  `null` sinon, sur un `HEAD` détaché, quand `HEAD` n'a pas été évalué ou avec un serveur
  Controller plus ancien.
- **`summary`** compte à partir de `minSeverity`, même quand le fichier manque en local :
  `dependency` pour les findings de catégorie `dependency` (dépendances vulnérables), `code` pour
  toutes les autres catégories. Il vaut `null` quand le rafraîchissement a échoué.

Les diagnostics des findings `dependency` ont la source `secreview (dependency)`, les autres
`secreview`.

**Requête du client `secreview/findings`** (sans paramètre) : les findings ouverts lus au dernier
rafraîchissement, quel que soit `minSeverity`, pour une vue de l'enveloppe. Du plus grave au moins grave, 5000 au plus quel que soit le jeton (le résumé de `secreview/status` n'est pas plafonné, mais écarte ceux sous `minSeverity`) :

```json
{
  "project": "security-review",
  "branch": "feat/x",
  "shownBranch": "feat/x",
  "baseBranch": "dev",
  "findings": [
    {"id": 42, "title": "Vulnerable lodash 4.17.20", "severity": "critical", "category": "dependency",
     "ruleId": "GHSA-xxxx", "file": "web/package-lock.json", "line": 1, "branch": "dev",
     "inherited": true, "fixedOnBranchAt": null,
     "uri": "file:///work/web/package-lock.json", "url": "https://sr.example.com/ui/findings/42"}
  ],
  "error": null
}
```

`error` est l'erreur du dernier rafraîchissement (comme dans `secreview/status`), `null` s'il a
réussi. Quand il est renseigné, `findings` est la liste du rafraîchissement précédent, vide s'il n'y
en a pas eu : l'enveloppe doit afficher l'erreur, jamais « aucun finding ouvert ».

Champs de chaque finding :

- `branch` : branche du rapport du finding, `null` pour un rapport sans branche ;
- `inherited` : c'est une autre branche que la branche courante ;
- `fixedOnBranchAt` : date du scan de la branche courante qui ne l'a plus trouvé ;
- `uri` : `null` quand le fichier manque en local ;
- `url` : page du finding, `null` sans URL du Controller ou sans identifiant de finding.

Avant le premier rafraîchissement, `findings` est vide. Chaque finding porte aussi son explication,
`null` quand elle est inconnue : `description` (pourquoi c'est un problème), `evidence` (l'extrait,
secrets masqués), `recommendation`, `cwe`, `owasp` et `reportId` (pour `get_security_report`).

**Survol** (`textDocument/hover`, `hoverProvider`) : sur la ligne d'un finding enregistré, une
fiche Markdown : sévérité, règle, CWE (lien vers MITRE), OWASP, titre, pourquoi c'est un problème,
l'extrait dans un bloc de code, comment corriger et le lien vers sa page. Le texte du finding est
échappé : aucun lien, image ni HTML venant de lui.

**Requête du serveur `secreview/storeSecret`** (M4) : `{"name": "refreshToken", "value": "..."}`,
ou `"value": null` pour l'effacer. L'enveloppe le garde dans son coffre et le repasse dans
`SECREVIEW_IDE_REFRESH_TOKEN` au lancement suivant. Elle répond `null` une fois le coffre écrit.

**Requête du serveur `secreview/readSecret`** : `{"name": "refreshToken"}`. L'enveloppe répond la
valeur présente dans son coffre à cet instant, ou `null`. Envoyée seulement quand `readSecret` vaut
`true` : toutes les fenêtres de l'éditeur partagent une autorisation, dont le rafraîchissement
remplace les deux jetons ; le serveur lit donc le coffre avant de rafraîchir et après un refus.

**Notification de l'enveloppe `secreview/secretChanged`** : `{}`, quand la valeur du coffre change
(VS Code : `secrets.onDidChange`), quelle que soit la fenêtre. Le serveur relit le coffre et
recharge les findings si l'utilisateur s'est connecté ou déconnecté. La valeur n'est jamais dans
la notification.

## Changements côté serveur Controller

Deux changements, compatibles avec l'existant, sont nécessaires dès M1.

### Filtre par branche du SARIF

`GET /api/v1/ci/sarif` (et `security-review-ci sarif`) accepte un paramètre facultatif `branch`
(borné comme le champ `branch` d'un rapport). Avec lui, seuls les findings des rapports de cette
branche sont renvoyés, avec les mêmes règles qu'aujourd'hui : ouverts par défaut, décision
expirée comptée comme ouverte, occurrences remplacées exclues. Sans lui, rien ne change. Le
filtre est appliqué dans `reports/services/` (`collect_sarif_items`), pas dans la route.

Le paramètre `unbranched` (`include`, `exclude` ou `only`) dit ce qu'un filtre de branche fait des
rapports sans branche : `include` les ajoute, `exclude` les écarte, `only` ne renvoie qu'eux
(`branch` ignoré). Il vaut `exclude` par défaut sur `ci/sarif` : les pipelines ne changent pas.
Chaque résultat SARIF porte la `branch` de son rapport dans `properties` (`null` sans branche).

### Adresse d'un finding

Une nouvelle adresse de l'interface web, **`/ui/findings/<id>`**, ouvre directement un finding :

- route Angular protégée par la permission `reports.read`, derrière la connexion habituelle,
  avec retour à l'adresse demandée après la connexion ;
- elle lit `GET /api/v1/findings/{id}`, qui existe déjà et renvoie 404 hors du périmètre de
  l'utilisateur : l'adresse ne révèle rien à qui n'a pas accès au projet ;
- elle affiche le détail du finding tel que le montre la page **Findings** du projet
  (réutilisation du composant existant), avec les actions de triage habituelles ;
- un identifiant inconnu ou hors périmètre affiche le même message « finding introuvable » ;
- tout nouveau texte passe par les catalogues de traduction, dans les trois langues.

Cette adresse sert aussi ailleurs : `helpUri` ou lien des résultats SARIF, messages des
connecteurs, rapports Markdown.

## Authentification

### v0 : jeton `ci` personnel

Un développeur crée un jeton `ci` personnel dans **Mon compte**, s'ils sont activés. L'enveloppe
le demande une fois, le garde dans le coffre de l'éditeur (`SecretStorage` dans VS Code,
`PasswordSafe` dans IntelliJ) et le passe au serveur LSP par `SECREVIEW_CI_TOKEN`.

Limite : un jeton `ci` peut aussi enregistrer des rapports (`POST /api/v1/ci/reports`,
`save: true`). Un jeton volé sur le poste permet donc d'écrire des rapports sur les projets du
développeur. C'est acceptable pour une v0, pas comme cible.

### Cible : rôle `ide` délivré par OAuth

Le serveur Controller est déjà un serveur d'autorisation OAuth 2.1 pour les clients MCP
(enregistrement dynamique, code + PKCE, redirection vers la boucle locale, jetons de
rafraîchissement, page de consentement, révocation dans **Mon compte**). Proposition :

- un **second scope**, `ide`, lié à l'URL du serveur Controller (RFC 8707), à côté de `mcp` ;
- un **nouveau rôle `ide`**, qui n'atteint que les routes `/api/v1/ide/*` : lecture des findings
  ouverts et scan sans enregistrement. Aucune route d'écriture ;
- le serveur MCP refuse un jeton `ide`, et le serveur Controller refuse un jeton `mcp` sur
  `/api/v1/ide/*` ;
- le serveur LSP mène le flux (navigateur ouvert par `window/showDocument`, écoute sur la boucle
  locale avec `http.server`), puis demande à l'enveloppe de garder le jeton de rafraîchissement
  par une requête LSP propre (`secreview/storeSecret`) : la logique OAuth n'est écrite qu'une
  fois ;
- la page de consentement indique qu'il s'agit d'un éditeur, et non d'un agent MCP.

Ce travail touche `auth/oauth_server.py`, `auth/token_store.py`, `http_server.py` (rôle et
ensemble de rôles), `web_api/deps.py`, l'audit, probablement une migration (scope d'une
autorisation) et la page de consentement.

### Routes à ajouter (cible)

**État : fait côté serveur (M4).** Servi avec la connexion OAuth des clients MCP (aucun
paramètre distinct). Voir [Connexion OAuth, éditeurs](../advanced/mcp-oauth.md#editeurs-portee-ide).

| Route | Rôles | Effet |
|---|---|---|
| `GET /api/v1/ide/findings?project=&branch=&unbranched=&file=&limit=&offset=` | `ide`, rôles web | Findings ouverts, paginés (voir ci-dessous) |
| `GET /api/v1/ide/gate?project=&branch=&unbranched=&fail_on=` | `ide`, rôles web | Gate, comme `/api/v1/ci/gate`, limité aux rapports de la branche quand elle est donnée et, par défaut (`unbranched=include`), à ceux sans branche |
| `GET /api/v1/ide/codebase-review?project=` | `ide`, rôles web | Si une revue de tout le dépôt est due, comme `GET /api/v1/projects/{project}/codebase-review` (lecture seule) |
| `GET /api/v1/ide/new-code?project=&branch=&head_commit=` | `ide`, rôles web | Dernière [évaluation New Code](../review/gate.md#gate-new-code-tenant-compte-du-diff) de la branche et de son commit de tête (SHA complet), comme `GET /api/v1/projects/{project}/new-code` ; 404 tant que le commit n'est pas évalué |
| `GET /api/v1/ide/events?project=` | `ide`, rôles web | Flux qui signale que le projet a changé (voir ci-dessous) |
| `POST /api/v1/ide/scan` | `ide`, rôles web | Scan d'un fichier `{project, path, content, fail_on?}`, jamais enregistré, taille bornée ; réponse de `/api/v1/ci/scan/code` (sans `fail_on`, son verdict suit le seuil de la [gate](../review/gate.md)) |

**`ide/findings`** est borné par `SECREVIEW_MAX_LIST_LIMIT`. Chaque finding vient avec son URL
(`url` : `/ui/findings/<id>`, relative), sa catégorie, sa description, son extrait, sa CWE, son
OWASP et sa recommandation. `unbranched` (`include` par défaut) est renvoyé, et `other_branches`
compte les findings ouverts du projet (et de `file`) écartés par le filtre de branche (0 sans
filtre).

**`ide/events`** envoie des Server-sent events `revision`, dont la donnée est une valeur opaque : la
valeur courante d'abord, puis chaque nouvelle (rapport, triage, évaluation New Code). Aucun finding
n'est dans le flux. Il est fermé après 4 à 5 minutes, et répond 503 s'il est désactivé ou si trop de
flux sont ouverts.

Chaque route déclare son modèle de réponse dans `web_api/schemas/ide.py` (le scan et le gate
reprennent `CodeScanResult` et `GateResult`). Le filtre par branche et par fichier évite de
télécharger tout le SARIF d'un gros projet.

`ide/findings`, `ide/gate` et `ide/branches` répondent 404 pour un projet qui n'existe pas, comme
pour un projet que l'appelant ne lit pas. Le serveur de langage signale alors le nom de projet
utilisé (`error` de `secreview/status`) au lieu d'afficher aucun finding et une gate passée.

Choix faits pendant la réalisation de M4 :

- **Paramètres OAuth** : enregistrement avec `scope=ide` (ou `mcp ide`) ; `/authorize` avec
  `scope=ide` et `resource=<URL du serveur Controller>/api/v1/ide` (ressource par défaut de la
  portée si elle est omise) ; une portée par demande ; une portée et une ressource de natures
  différentes sont refusées (`invalid_target`), une portée non servie `invalid_scope`. La
  réponse du jeton donne `"scope": "ide"`.
- **Portée enregistrée** sur la demande et l'autorisation (colonne `scope`, migration `0059`).
- **Rôle `ide`** : jamais un jeton stocké ; mêmes projets que l'utilisateur (comme `mcp`), aucune
  permission ; les jetons `ci`, `mcp` et `metrics` sont refusés sur `/api/v1/ide/*`.
- **Le scan ne prend pas de `language`** : le langage est déduit de `path`, comme pour
  `/api/v1/ci/scan/code` (un champ en trop est ignoré).
- **Aucun paramètre distinct** : la portée `ide` suit la connexion OAuth des clients MCP
  (variable ou interface web).

Choix faits à l'implémentation côté LSP (`ci_client/oauth.py`) :

- **Secret conservé par le wrapper** : JSON compact
  `{"issuer":"https://...","client_id":"...","refresh_token":"..."}`
  (`value` de `storeSecret` et `SECREVIEW_IDE_REFRESH_TOKEN`).
    - Quand `readSecret` vaut `true`, il contient aussi `access_token` et `expires_at` (secondes
      epoch), pour qu'un redémarrage se rafraîchisse sans nouvel enregistrement.
    - `issuer` est l'URL du serveur Controller qui a émis les jetons : un serveur de langage réglé
      sur une autre URL ne les envoie pas et ne les efface pas.
    - Un secret sans `issuer` (version antérieure) est accepté, puis complété à la rotation
      suivante.
    - Chaque connexion enregistre un nouveau client (le port de la boucle locale change).
- **Connexion** : un écouteur à usage unique sur `127.0.0.1` (port éphémère, 5 minutes) prend le
  premier `GET /callback` ; un `state` incorrect met fin à la connexion. Si l'éditeur refuse
  `window/showDocument`, l'adresse est affichée avec `window/showMessage`.
- **Routes** : avec un jeton OAuth valide, le serveur lit `ide/findings` (pages de 500, 5000 au
  plus), `ide/gate` (de la branche affichée), `ide/codebase-review`, `ide/new-code` et `ide/scan` ; sinon les routes `ci`. Un 401
  renouvelle une fois le jeton d'accès. Chaque finding porte son propre commit pour la rétrogradation
  des lignes décalées.

## Les enveloppes

Toutes deux sont dans le dépôt [sec-review/security-review-ide](https://github.com/sec-review/security-review-ide).

### Extension VS Code (`vscode/`)

- TypeScript, `vscode-languageclient`, lockfile npm, Dependabot.
- Lance `security-review-ci lsp` : chemin configuré, sinon
  `uvx --from security-review-ci security-review-ci lsp`, sinon l'index du serveur Controller
  (`uv --find-links <controller>/api/ci-client/`).
- Commande **Security Review: Set token** → `SecretStorage`.
- **Serveur MCP** : déclaré par `contributes.mcpServerDefinitionProviders`, avec l'URL du serveur
  MCP ; VS Code mène lui-même la connexion OAuth MCP existante.
- Barre d'état : résultat du gate du projet (`GET /api/v1/ci/gate`).
- Publiée sur le Marketplace de VS Code.

### Plugin IntelliJ (`intellij/`)

- Kotlin, Gradle, IntelliJ Platform Gradle Plugin, vérification par le Plugin Verifier.
- Client LSP : l'API LSP de la plateforme, ou le plugin LSP4IJ s'il faut couvrir les éditions
  où cette API n'est pas disponible (à vérifier, voir [Questions ouvertes](#questions-ouvertes)).
- Jeton dans `PasswordSafe`, page de réglages.
- La connexion MCP dépend de l'agent utilisé dans IntelliJ : hors v0, documentée seulement.
- Publié sur le JetBrains Marketplace.

## Sécurité

| Invariant | Application |
|---|---|
| Aucun triage hors de l'interface web | Aucune action LSP ne change ni ne propose un statut |
| Jeton jamais exposé | Coffre de l'éditeur, variable d'environnement, jamais dans les réglages, l'argv ou les journaux |
| HTTPS | Obligatoire, sauf vers la boucle locale (règle actuelle de `controller_endpoint`) |
| Contenu envoyé maîtrisé | Fichiers de l'espace de travail seulement, sans lien symbolique, sous la taille maximale, exclusions appliquées, scan à l'enregistrement désactivé par défaut |
| Réponses bornées | Taille maximale lue, plus basse que pour la CI |
| Secrets masqués | Déjà fait par le serveur Controller dans les extraits renvoyés |
| Séparation MCP / Controller | Le serveur LSP ne parle qu'au serveur Controller ; aucune route ajoutée au serveur MCP |
| Chaîne d'approvisionnement | Lockfiles, Dependabot npm et Gradle, actions épinglées par SHA, secrets de publication dans un environnement GitHub protégé |

## Versions et publication

- Le serveur LSP suit la version du paquet Python et du client `security-review-ci`.
- L'extension et le plugin sont publiés depuis leur propre dépôt, chacun avec son composant
  Release Please et sa version : une correction de l'enveloppe ne publie pas le paquet Python.
  Leur publication refuse une version minimale du serveur absente de PyPI.
- L'enveloppe vérifie la version du serveur LSP (`serverInfo.version` dans la réponse à
  `initialize`) et propose une mise à jour sous la version minimale.
- Nouveaux workflows : construction et tests sur PR ; publication sur le tag du composant
  (jeton du Marketplace VS Code, jeton du JetBrains Marketplace).

## Tests

- **Serveur LSP** : pytest, messages JSON-RPC en entrée et en sortie, `fetch` simulé (aucun
  réseau) ; un cas par fonctionnalité et un cas d'erreur (jeton refusé, serveur indisponible).
- **Extension VS Code** : test de fumée avec `@vscode/test-electron` (le serveur démarre, un
  diagnostic s'affiche).
- **Plugin IntelliJ** : Plugin Verifier et un test de démarrage.
- **Routes `ide`** : `tests/test_web_api.py` (rôles acceptés et refusés, modèle de réponse,
  bornes).
- **Filtre par branche** : un test du service (findings d'une seule branche, décision
  expirée comptée comme ouverte) et un test de la route SARIF.
- **Paquet du client** : un test vérifie que tout le paquet n'importe que la bibliothèque
  standard ou des modules relatifs, et que la roue servie contient chaque fichier.
- **Adresse d'un finding** : `npm --prefix web run build` ; la route d'API est déjà testée.

## Jalons

| Jalon | Contenu | Changement serveur |
|---|---|---|
| M0 | Doc : SARIF Viewer avec `security-review-ci sarif`, modèle `.vscode/mcp.json` | aucun |
| M1 | Client en paquet ; `security-review-ci lsp` v0 : findings de la branche courante (SARIF), scan à l'enregistrement, texte caché, actions rapides | filtre `branch` du SARIF, adresse `/ui/findings/<id>` |
| M2 | Extension VS Code v0 | aucun |
| M3 | Plugin IntelliJ v0 | aucun |
| M4 | Rôle `ide`, scope OAuth `ide`, routes `/api/v1/ide/*` ; le serveur LSP les utilise, le jeton `ci` reste un repli | oui |
| M5 | (intégré à M1 : gate dans `secreview/status`) | aucun |

M0 peut être livré tout de suite, sur `dev`. M1 demande deux petits changements compatibles
du serveur Controller ; M2 et M3 aucun.

## Décisions

| Question | Décision |
|---|---|
| Un fichier ou un paquet pour le client | Un petit paquet, avec des imports relatifs (voir [Structure du client](#structure-du-client-un-petit-paquet)) |
| Findings affichés | Ceux de la branche courante, avec ceux hérités de sa branche de base (historique git ou `fallbackBranch`) |
| Adresse d'un finding | Oui : `/ui/findings/<id>` (voir [Adresse d'un finding](#adresse-dun-finding)) |
| Client LSP d'IntelliJ | LSP4IJ, qui fonctionne avec les éditions Community et Ultimate |
| Gate du projet | Dans la notification `secreview/status`, dès M1 (ancien M5) |

## Questions ouvertes

1. **Jeton `ci` personnel** : les jetons personnels sont-ils activés sur votre instance ? Sinon,
   la v0 attend M4 ou passe par un jeton créé par un administrateur.
2. **Limite de débit** : le scan à l'enregistrement de nombreux postes reste-t-il dans les
   limites du `RateLimitMiddleware`, qui compte par adresse cliente (un NAT d'entreprise
   regroupe les postes) ?
