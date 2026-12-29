# Éditeurs, serveur de langage

L'[extension VS Code et le plugin IntelliJ](../getting-started/ide.md) sont de fines couches autour
d'un serveur de langage fourni par le client de pipeline : `security-review-ci lsp`. Tout éditeur
doté d'un client LSP peut l'utiliser.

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

- `textDocument/publishDiagnostics` : les findings ouverts de la branche courante, de sa branche de
  base et des rapports sans branche (source `secreview` ; chaque message se termine par
  `Report of branch <nom>`, suivi de `(inherited)` pour une autre branche, ou `Report without branch`), le scan du fichier enregistré (`secreview (scan)`) et le texte caché
  (`secreview (ai)`).
- Commandes (`workspace/executeCommand`) : `secreview.refresh`, `secreview.scanFile`,
  `secreview.openFinding`, `secreview.signIn`, `secreview.signOut`.
- Notification `secreview/status` : projet, branche, branche affichée, branche de base
  (`baseBranch`) et la façon dont elle a été choisie (`baseSource` : `auto` ou `setting`), nombre de
  findings, de findings hérités (`inheritedFindings`), de ceux probablement corrigés sur la branche
  (`fixedOnBranch`) et de findings ouverts des autres branches écartés (`hiddenFindings`), gate,
  authentification et dernière erreur, pour la barre d'état.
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
  `scan-deps --save` sans `--branch`) : ils comptent aussi dans la gate, comme dans le pipeline.
- **Plus les findings hérités de sa branche de base**, la branche dont elle est partie, que la
  branche courante ait déjà des rapports qui lui soient propres ou non : un développeur qui
  travaille sur sa propre branche continue de voir les problèmes du code dont il est parti. Ils sont
  fusionnés problème par problème : un problème de la branche de base signalé de nouveau sur une
  troisième branche reste affiché, une seule fois. Ils comptent dans la gate de l'éditeur, comme ils
  compteront après la fusion.
- La branche de base est le premier candidat de `fallbackBranch` qui a des rapports. Sans ce
  réglage (par défaut), elle est trouvée dans l'historique git parmi les branches des rapports
  (`GET /api/v1/ide/branches`) : celle dont le dernier rapport manque le moins de commits de `HEAD`,
  puis la plus proche. Une branche supprimée du clone (ni locale, ni `origin/<branche>`), par
  exemple après sa fusion, est ignorée ; lancez `git fetch --prune` pour oublier celles supprimées
  du dépôt distant. Git compare le commit de ce rapport quand le clone l'a, sinon la pointe de
  `origin/<branche>` ; un clone superficiel peut n'en trouver aucune : renseignez alors
  `fallbackBranch`. Une branche dont le premier rapport est postérieur au premier de la branche
  courante en est issue, et non l'inverse : elle est ignorée aussi, sauf la branche par défaut du
  dépôt. Sur `dev`, une branche `feat/x` fusionnée mais encore présente n'est donc pas une base.
  Avec un jeton `ci`, la branche par défaut du dépôt (`origin/HEAD`) quand elle a
  des rapports.
- Un finding hérité trouvé par un scan (`scan-codebase`, `scan-deps`) dont un scan plus récent de la
  branche courante a couvert le fichier sans le retrouver est **probablement corrigé** sur la
  branche : il est affiché comme indice (`Not found again by the scan of <branche>`), et le serveur
  le compte dans `fixedOnBranch`. Il reste ouvert, et dans la gate, jusqu'à ce qu'une personne le
  trie : proposez-le comme `fixed`.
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
