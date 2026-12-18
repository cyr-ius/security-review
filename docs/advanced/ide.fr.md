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

- `textDocument/publishDiagnostics` : les findings ouverts de la branche courante (source
  `secreview`), le scan du fichier enregistré (`secreview (scan)`) et le texte caché
  (`secreview (ai)`).
- Commandes (`workspace/executeCommand`) : `secreview.refresh`, `secreview.scanFile`,
  `secreview.openFinding`, `secreview.signIn`, `secreview.signOut`.
- Notification `secreview/status` : projet, branche, branche affichée, nombre de findings, gate,
  authentification et dernière erreur, pour la barre d'état.
- Requête `secreview/storeSecret` : le serveur demande à l'éditeur de garder le jeton de
  rafraîchissement dans son coffre.

Le contrat complet est dans la [note de conception](../contributing/ide-integration.md).

## Routes du serveur Controller

Avec un jeton `ci`, le serveur lit `GET /api/v1/ci/sarif` (findings d'une branche, voir l'
[export SARIF](reports/sarif.md)), `GET /api/v1/ci/gate` et, à l'enregistrement,
`POST /api/v1/ci/scan/code` avec un seul fichier et `save: false`. Un jeton du périmètre `ide`
n'atteint que les [routes `/api/v1/ide/*`](mcp-oauth.md#editeurs-portee-ide) en lecture seule. Aucune
route n'enregistre un rapport ni ne change un statut depuis l'éditeur.
