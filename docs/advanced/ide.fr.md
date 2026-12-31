# Éditeurs, serveur de langage

L'[extension VS Code et le plugin IntelliJ](../getting-started/ide.md) sont de fines couches autour
d'un serveur de langage fourni par le client de pipeline, `security-review-ci lsp`. Tout éditeur doté
d'un client LSP peut l'utiliser.

Les deux extensions n'ajoutent que la partie éditeur : réglages, coffre du jeton, commandes et barre
d'état. Cette page donne leur détail, puis le serveur de langage lui-même.

## Les extensions

### Recherche du client et versions

`security-review-ci` est cherché dans cet ordre :

1. le réglage **Server path** ;
2. le `PATH` ;
3. `uvx`, depuis PyPI, ou depuis `--find-links <controller>/api/ci-client/` quand le serveur
   Controller [sert son client](architecture/ci.md#depuis-le-serveur-controller).

Sans `uv`, installez vous-même `security-review-ci` (Python 3.14 requis) : l'extension le trouve dans
le `PATH`, ou à l'emplacement donné par **Server path**.

Les extensions actuelles attendent `security-review-ci` **15.3.0 ou plus récent** et avertissent quand
il est plus ancien.

La 14.2.2 est la première version avec la commande `lsp`. Le serveur Controller en a besoin aussi,
pour le filtre par branche, la page `/ui/findings/<id>` et **Sign in**. Avec un plus ancien, les
findings de toutes les branches sont affichés et seul un jeton `ci` personnel fonctionne.

La vue Security Review, la fiche d'explication et le rapport des findings demandent
`security-review-ci` 14.5.0 ou plus récent, comme le décompte séparé des dépendances dans la barre
d'état.

### Portée des réglages

- Dans une fenêtre distante (dev container, SSH, WSL), les réglages **Remote** surchargent
  `controllerUrl` et `mcpUrl`. `serverPath`, un chemin de la machine distante, n'est lu que là.
- Une valeur de ces trois réglages dans le `settings.json` d'un espace de travail est ignorée.
- Les autres réglages peuvent être définis par espace de travail. `project`, `scanOnSave`,
  `minSeverity` et `fallbackBranch` peuvent aussi l'être par dossier.
- Dans une fenêtre distante, l'extension et le serveur de langage tournent côté distant : Python ou
  `uv` doivent exister là, pas sur votre ordinateur.
- Pour une version de développement, pointez vers son environnement virtuel :
  `"securityReview.serverPath": "/path/to/.venv/bin/security-review-ci"`.

L'extension déclare aussi le serveur MCP à VS Code (`mcpUrl`), qui gère lui-même la
[connexion MCP](mcp-oauth.md).

### Dossiers et serveurs

Chaque dossier lance son propre serveur de langage. Un dossier placé dans un autre partage son
serveur, sauf s'il est lui-même un dépôt git.

Ouvrez la racine d'un dépôt plutôt que plusieurs de ses sous-dossiers : les chemins des findings sont
relatifs à cette racine. Un projet défini dans les réglages de l'espace de travail s'appliquerait à
tous les dossiers.

### Demandes de revue

Chaque revue suit un [prompt](../reference/prompts-tools.md#prompts) du serveur MCP :

| Revue | Prompt |
|---|---|
| Mes changements avant le push, un fichier | `security-review` |
| Les dépendances | `dependency-review` |
| Tout le code | `codebase-review` |

La demande ne contient que :

- le nom du prompt et le projet ;
- le nom du dossier du dépôt (revue avant le push, dans VS Code) ;
- les chemins des fichiers et les lignes de la sélection.

Un chemin contenant un accent grave, un guillemet, un saut de ligne ou `..` est refusé. La demande ne
contient jamais le contenu d'un fichier : l'agent le lit lui-même.

Une revue des dépendances porte sur un manifeste ou un lockfile : `package.json`, `pyproject.toml`,
`uv.lock`, `pom.xml`, `go.mod`, `Cargo.toml`...

Depuis la palette de commandes, une revue des dépendances prend les manifestes de l'espace de travail
(20 au plus).

**Menu de la barre d'état (VS Code).** Il propose les revues, **Report of the findings** et
**Refresh findings**.

| État | Le menu ne propose que |
|---|---|
| Non connecté, ou jeton refusé | **Sign in** et **Set token** |
| Pas de **Controller server URL** valide | Ce réglage |
| Serveur de langage arrêté | **Restart server** |

### Revue de chaque commit

!!! warning "Déprécié"
    Ce réglage est désactivé par défaut depuis l'extension VS Code 1.1.0 et le plugin IntelliJ 0.10.0
    (`ask` auparavant), et la prochaine version majeure de chacun le retire. Le
    [serveur MCP](../getting-started/host.md) demande déjà à l'agent de relire ses changements.

Après un nouveau commit (`commit`, `amend` ou `merge`, lu dans `.git/logs/HEAD`), l'extension prépare
une demande pour votre agent de code. Un checkout, un pull ou un rebase ne déclenche rien.

La demande invite l'agent à lire le commit avec `git show`, suivre le prompt `security-review`, puis
appeler `save_security_report` avec le projet, la branche et le commit.

| Mode | VS Code | IntelliJ |
|---|---|---|
| `off` | Rien | Rien |
| `ask` | Une notification propose **Review** (ouvre l'agent avec la demande) ou **Copy prompt** | Une notification propose **Copy review prompt** |
| `auto` | L'agent s'ouvre avec la demande | La demande est copiée dans le presse-papiers |

- Dans VS Code, des commits faits à quelques secondes d'intervalle donnent une seule demande, et deux
  fenêtres ouvertes sur le même dépôt ne la font qu'une fois.
- Dans VS Code, les commits signés par un agent de code (`Co-Authored-By` de Claude, Copilot, Cursor
  ou Codex) ne déclenchent rien : l'agent relit ses propres changements.
- Dans IntelliJ, le commit est détecté par le plugin Git de l'IDE.
- La demande ne contient que le SHA des commits, le projet et, dans VS Code, le nom du dossier du
  dépôt : jamais le message du commit ni le contenu d'un fichier.

### Connexion et stockage des jetons

- VS Code garde un jeton personnel dans `SecretStorage`, IntelliJ dans son coffre de mots de passe.
- La connexion est liée à l'éditeur, pas au projet. VS Code la garde sur votre ordinateur et la
  partage entre ses fenêtres, dev containers compris. IntelliJ la partage entre ses projets ouverts.
- La connexion est liée au serveur Controller qui l'a émise : ses jetons ne sont jamais envoyés à un
  autre. Se connecter à un second serveur Controller remplace la première connexion.
- Les anciennes versions ne partagent pas les jetons renouvelés (extension VS Code 1.0.1, plugin
  IntelliJ 0.9.0 et antérieurs, ou vieux `security-review-ci`). Plusieurs fenêtres ou projets se
  déconnectent alors entre eux : utilisez un jeton `ci` personnel (**Clear token**, puis
  **Set token**).

### Détail de la barre d'état

- L'infobulle donne le projet, la branche et le gate. Avec des findings hérités, elle les compte
  aussi, ainsi que ceux probablement corrigés sur la branche et ceux d'autres branches non affichés.
- Avec `security-review-ci` 14.5.0 ou plus récent, findings du code et dépendances vulnérables sont
  comptés à part. Le décompte porte sur les findings ouverts de la branche à partir de
  **Minimum severity**, y compris dans des fichiers absents en local. L'infobulle les donne par
  sévérité ; la vue liste aussi ceux en dessous.
- `NC` apparaît quand le pipeline ou le hook pre-push a évalué le commit extrait avec la
  [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff). L'infobulle donne ses
  findings nouveaux, existants et indéterminés. Il faut la connexion par le navigateur et des
  versions assez récentes.
- `review due` signale une revue demandée par une personne ou périodique, et une notification la
  propose une fois par session. Elle n'est lue qu'avec la connexion OAuth.

### Sources des problèmes

| Source | Contenu |
|---|---|
| `secreview` | Findings ouverts enregistrés sur le serveur Controller ; le lien de la règle ouvre `/ui/findings/<id>` |
| `secreview (dependency)` | Dépendances vulnérables ouvertes enregistrées sur le serveur Controller, sur le manifeste ou le lockfile |
| `secreview (scan)` | Pistes du scan à l'enregistrement, non enregistrées |
| `secreview (ai)` | Texte caché trouvé hors ligne (règles `AI-*`) |

Une ligne affichée à un commit plus ancien que votre fichier est rétrogradée en simple indication
(« ligne au commit ... »). C'est vérifié à nouveau à chaque enregistrement, sans interroger le serveur
Controller.

Un finding de la vue ouvre son fichier à sa ligne, ou sa page dans l'interface web quand le fichier
manque en local. Les boutons de la vue actualisent, lancent une revue des dépendances et ouvrent le
rapport.

La fiche au survol donne la sévérité, la règle, la CWE (lien vers MITRE), la catégorie OWASP, pourquoi
c'est un problème, l'extrait de code, comment corriger et le lien vers sa page. L'infobulle de la vue
donne la même fiche. **Show details** (VS Code) ou le panneau de détails (IntelliJ) l'affiche pour un
finding sans fichier local, comme une dépendance.

### Correction par l'agent

Le finding part vers votre agent de code (`reviewAgent` ; IntelliJ : le presse-papiers). L'agent le
lit avec `get_security_report`, l'explique et propose une correction minimale.

La demande ne contient que les identifiants du finding et de son rapport, sa règle, son fichier et sa
ligne : jamais le texte du finding. L'agent ne change pas le statut ; au plus, il propose `fixed` avec
`propose_finding_status`.

L'ampoule nomme la règle de chaque finding : sur une ligne qui en a plusieurs, elle les distingue.
**Fix with the agent** est aussi proposé sur un finding de la vue.

### Contenu du rapport

Le rapport donne le projet, la branche affichée (avec sa branche de base : `feat/x ← dev`), la date
(UTC) et le nombre de findings ouverts. Viennent ensuite un tableau de synthèse par groupe (**Code**,
**Dependencies**) et par sévérité, puis l'explication de chaque finding, du plus grave au moins grave.

- VS Code l'ouvre dans un aperçu Markdown, en lecture seule, et le ferme sans demander à
  l'enregistrer. IntelliJ ouvre un fichier en mémoire dans un onglet d'éditeur, rendu si le plugin
  Markdown est installé.
- Il reprend les findings déjà chargés par la vue.
- Le texte des findings est échappé (ni lien, ni image, ni HTML venant d'un finding). Les seuls liens
  sont ceux des CWE et les pages du serveur Controller configuré.

## Démarrage du serveur

`security-review-ci lsp` parle LSP sur stdio (stdout est réservé au protocole, les journaux passent
par `window/logMessage` et stderr). Il lit son environnement au démarrage :

| Variable | Rôle |
|---|---|
| `SECREVIEW_CONTROLLER_URL` | Adresse du serveur Controller, quand `controllerUrl` n'est pas donnée |
| `SECREVIEW_CI_TOKEN` | Jeton `ci` personnel |
| `SECREVIEW_IDE_REFRESH_TOKEN` | Jeton de rafraîchissement OAuth du périmètre `ide`, gardé par l'éditeur |

Le jeton n'est jamais une option ni un argument. L'éditeur donne les autres réglages dans les
`initializationOptions` de `initialize` : `controllerUrl`, `project`, `scanOnSave`, `minSeverity`,
`refreshMinutes`, `fallbackBranch` (même sens que les [réglages](../getting-started/ide.md#reglages)),
et `readSecret: true` quand il répond à `secreview/readSecret`.
La réponse porte `serverInfo` avec la version du client.

Un serveur gère **un seul dossier** : le premier de `workspaceFolders`, sinon `rootUri`. Pour une
fenêtre à plusieurs dossiers, l'éditeur lance un serveur par dossier, comme le fait l'extension
VS Code.

## Ce qu'il offre

- `textDocument/publishDiagnostics` :
    - les findings ouverts de la branche courante, de sa branche de base et des rapports sans
      branche (source `secreview`) ;
    - le scan du fichier enregistré (`secreview (scan)`) ;
    - le texte caché (`secreview (ai)`).

    Chaque message `secreview` se termine par `Report of branch <nom>` (suivi de `(inherited)` pour
    une autre branche), ou `Report without branch`.
- Commandes (`workspace/executeCommand`) : `secreview.refresh`, `secreview.scanFile`,
  `secreview.openFinding`, `secreview.signIn`, `secreview.signOut`.
- Notification `secreview/status`, pour la barre d'état :
    - projet, branche et branche affichée ;
    - branche de base (`baseBranch`) et façon dont elle a été choisie (`baseSource` : `auto` ou
      `setting`) ;
    - nombre de findings, de findings hérités (`inheritedFindings`), de ceux probablement corrigés
      sur la branche (`fixedOnBranch`) et de findings ouverts d'autres branches écartés
      (`hiddenFindings`) ;
    - gate, authentification et dernière erreur.
- Requête `secreview/storeSecret` : le serveur demande à l'éditeur de garder le jeton de
  rafraîchissement dans son coffre.
- Requête `secreview/readSecret` (avec `readSecret: true`) : le serveur demande le secret tel qu'il
  est à cet instant dans le coffre. Les fenêtres de l'éditeur partagent une seule connexion : le
  jeton d'accès est alors gardé lui aussi dans le coffre, et une fenêtre reprend les jetons qu'une
  autre a renouvelés.
- Notification `secreview/secretChanged`, envoyée par l'éditeur : le coffre a changé (connexion,
  déconnexion ou renouvellement dans une autre fenêtre) ; le serveur le relit.

## Mises à jour en direct

Connecté avec OAuth, le serveur garde un flux ouvert vers le serveur Controller
(`GET /api/v1/ide/events`, server-sent events). Quand un rapport est enregistré ou un finding
trié, les findings sont relus en quelques secondes (au plus un rafraîchissement toutes les 10 secondes).

Le flux dit seulement que le projet a changé : les findings sont lus par les routes habituelles. Le
serveur Controller le ferme après 4 à 5 minutes et le serveur le rouvre, ce qui vérifie à nouveau
le jeton et ses projets.

**Le rafraîchissement périodique (`refreshMinutes`, 10 minutes par défaut) reste toujours actif.** Il est le
seul :

- avec un jeton `ci`, qui n'atteint pas le flux ;
- avec un serveur Controller plus ancien, ou quand `SECREVIEW_IDE_EVENTS_MAX_STREAMS` vaut `0` ou est atteint ;
- quand un proxy retient ou coupe le flux : le serveur réessaie 3 fois, puis à chaque
  rafraîchissement périodique. `No live updates` dans son journal en donne la raison.

Il prend aussi en compte ce qui n'envoie aucun événement, comme une acceptation qui expire.

## Findings affichés

- La branche courante, avec les rapports enregistrés **sans branche** (par exemple
  `scan-deps --save` sans `--branch`). Ils comptent aussi dans la gate, comme dans le pipeline.
- **Plus les findings hérités de sa branche de base**, la branche dont elle est partie, même si la
  branche courante a déjà des rapports qui lui sont propres.
- Les findings hérités sont fusionnés problème par problème : un problème de la branche de base
  signalé de nouveau sur une troisième branche reste affiché, une seule fois. Ils comptent dans la
  gate de l'éditeur, comme après la fusion.

### Comment la branche de base est choisie

La branche de base est le premier candidat de `fallbackBranch` qui a des rapports.

Sans ce réglage (par défaut), elle est trouvée dans l'historique git, parmi les branches des rapports
(`GET /api/v1/ide/branches`). La gagnante est celle dont le dernier rapport manque le moins de commits
de `HEAD`, puis la plus proche.

- Une branche supprimée du clone (ni locale, ni `origin/<branche>`), par exemple après sa fusion, est
  ignorée. Lancez `git fetch --prune` pour oublier celles supprimées du dépôt distant.
- Git compare le commit de ce rapport quand le clone l'a, sinon la pointe de `origin/<branche>`. Un
  clone superficiel peut n'en trouver aucune : renseignez alors `fallbackBranch`.
- Une branche dont le premier rapport est postérieur au premier de la branche courante en est issue,
  et non l'inverse. Elle est ignorée, sauf la branche par défaut du dépôt. Sur `dev`, une branche
  `feat/x` fusionnée mais encore présente n'est donc pas une base.
- Avec un jeton `ci`, la base est la branche par défaut du dépôt (`origin/HEAD`) quand elle a des
  rapports.

### Findings corrigés, HEAD détaché et autres branches

- Un finding hérité est **probablement corrigé** sur la branche quand un scan (`scan-codebase`,
  `scan-deps`) l'avait trouvé, et qu'un scan plus récent de la branche courante a couvert son fichier
  sans le retrouver.
- Il est alors affiché comme indice (`Not found again by the scan of <branche>`), et le serveur le
  compte dans `fixedOnBranch`. Il reste ouvert, et dans la gate, jusqu'à ce qu'une personne le trie :
  proposez-le comme `fixed`.
- Sur un HEAD détaché (rebase en cours, tag extrait), les findings de la branche de base, sinon les
  rapports sans branche seuls ; jamais toutes les branches mélangées.
- Les findings des autres branches ne sont pas affichés : leur nombre est donné par
  `hiddenFindings`, et l'éditeur peut l'afficher à côté de la branche.

Le contrat complet est dans la [note de conception](../contributing/ide-integration.md).

## Routes du serveur Controller

Avec un jeton `ci`, le serveur lit `GET /api/v1/ci/sarif` (findings d'une branche, voir l'
[export SARIF](reports/sarif.md)), `GET /api/v1/ci/gate` et, à l'enregistrement,
`POST /api/v1/ci/scan/code` avec un seul fichier et `save: false`. Un jeton du périmètre `ide`
n'atteint que les [routes `/api/v1/ide/*`](mcp-oauth.md#editeurs-portee-ide) en lecture seule. Aucune
route n'enregistre un rapport ni ne change un statut depuis l'éditeur.
