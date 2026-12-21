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
`refreshMinutes`, `fallbackBranch` (même sens que les [réglages](../getting-started/ide.md#reglages)).
La réponse porte `serverInfo` avec la version du client.

## Ce qu'il offre

- `textDocument/publishDiagnostics` : les findings ouverts de la branche courante et des rapports sans
  branche (source `secreview` ; chaque message se termine par `Report of branch <nom>` ou
  `Report without branch`), le scan du fichier enregistré (`secreview (scan)`) et le texte caché
  (`secreview (ai)`).
- Commandes (`workspace/executeCommand`) : `secreview.refresh`, `secreview.scanFile`,
  `secreview.openFinding`, `secreview.signIn`, `secreview.signOut`.
- Notification `secreview/status` : projet, branche, branche affichée, nombre de findings, nombre de
  findings ouverts des autres branches écartés (`hiddenFindings`), gate, authentification et dernière
  erreur, pour la barre d'état.
- Requête `secreview/storeSecret` : le serveur demande à l'éditeur de garder le jeton de
  rafraîchissement dans son coffre.

## Findings affichés

- La branche courante, avec les rapports enregistrés **sans branche** (par exemple
  `scan-deps --save` sans `--branch`) : ils comptent aussi dans la gate, comme dans le pipeline.
- Une branche sans finding venant d'un rapport qui lui soit propre (nouvelle branche de
  fonctionnalité) se rabat sur le premier candidat de `fallbackBranch` qui a des rapports qui lui
  sont propres ; si aucun n'en a, il ne reste que les rapports sans branche.
- Sur un HEAD détaché (rebase en cours, tag extrait), le premier candidat de `fallbackBranch` qui a
  des rapports qui lui sont propres, sinon les rapports sans branche seuls ; jamais toutes les
  branches mélangées.
- Les findings des autres branches ne sont pas affichés : leur nombre est donné par
  `hiddenFindings`, et l'éditeur peut l'afficher à côté de la branche.

Le contrat complet est dans la [note de conception](../contributing/ide-integration.md).

## Routes du serveur Controller

Avec un jeton `ci`, le serveur lit `GET /api/v1/ci/sarif` (findings d'une branche, voir l'
[export SARIF](reports/sarif.md)), `GET /api/v1/ci/gate` et, à l'enregistrement,
`POST /api/v1/ci/scan/code` avec un seul fichier et `save: false`. Un jeton du périmètre `ide`
n'atteint que les [routes `/api/v1/ide/*`](mcp-oauth.md#editeurs-portee-ide) en lecture seule. Aucune
route n'enregistre un rapport ni ne change un statut depuis l'éditeur.
