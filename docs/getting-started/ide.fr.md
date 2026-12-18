# Éditeurs (VS Code, IntelliJ)

L'extension VS Code et le plugin IntelliJ affichent dans l'éditeur, à la bonne ligne, les findings
du [serveur Controller](../advanced/architecture/controller.md), sans agent IA. Tous deux lancent le
même serveur de langage, `security-review-ci lsp`, et n'ajoutent que la partie éditeur (réglages,
coffre du jeton, commandes, barre d'état).

## Ce que vous obtenez

- **Findings de la branche courante** : soulignés dans le fichier et listés dans le panneau des
  problèmes, avec la règle, la CWE et la recommandation. Une branche sans rapport (nouvelle
  branche de fonctionnalité) affiche les findings de la branche de repli, et le message le dit.
- **Scan à l'enregistrement** (désactivé par défaut) : le fichier enregistré est scanné avec les
  règles du serveur Controller ; rien n'est stocké.
- **Texte caché, hors ligne** : les règles `AI-*` de la [garde de lecture](../review/analysis/read-guard.md)
  signalent les caractères cachés et les textes adressés à un assistant pendant la frappe, sans réseau.
- **Actions rapides** : insérer un commentaire `secreview:ignore <ID>` justifié, ou ouvrir le
  finding dans l'interface web (`/ui/findings/<id>`).
- **Gate dans la barre d'état** : le résultat du [gate](../review/gate.md) du projet.
- **Déclaration du serveur MCP** (VS Code) : le serveur MCP de votre projet est proposé à VS Code,
  qui gère lui-même la [connexion MCP](../advanced/mcp-oauth.md).

Une ligne affichée à un commit plus ancien que votre fichier est rétrogradée en simple indication
(« ligne au commit ... »).

## Prérequis

- Un [serveur Controller](deploy.md) joignable depuis le poste (HTTPS, sauf adresse de bouclage).
- Python 3.14 ou [uv](https://docs.astral.sh/uv/getting-started/installation/), qui l'installe.
- `security-review-ci` est cherché dans cet ordre : le réglage **Server path**, le `PATH`, puis
  `uvx` (depuis PyPI, ou depuis `--find-links <controller>/api/ci-client/` quand le serveur
  Controller sert son client, voir le [client de pipeline](../advanced/architecture/ci.md#depuis-le-serveur-controller)).
- Un projet au nom du dépôt, ou le réglage **Project**.

## Installation

**VS Code** (1.101 ou plus) : installez l'extension `Security Review` depuis le Marketplace, ou le
`.vsix` joint à la release (**Extensions : Installer à partir de VSIX...**). L'extension ne
fonctionne pas dans un espace de travail non approuvé.

**IntelliJ** (2025.3 ou plus) : installez le plugin **LSP4IJ** (obligatoire), puis **Security
Review** depuis le JetBrains Marketplace ou le `.zip` joint à la release (**Settings > Plugins >
Install Plugin from Disk**). Les réglages sont dans **Settings > Tools > Security Review**, les
actions dans **Tools > Security Review**.

## Réglages

| Clé VS Code | Champ IntelliJ | Rôle | Défaut |
|---|---|---|---|
| `securityReview.controllerUrl` | Controller server URL | Adresse du serveur Controller | `SECREVIEW_CONTROLLER_URL` |
| `securityReview.mcpUrl` | (aucun) | Adresse du serveur MCP (`/mcp`), déclarée à VS Code si renseignée | vide |
| `securityReview.project` | Project | Projet des findings | nom du dépôt |
| `securityReview.scanOnSave` | Scan on save | Scanner le fichier à l'enregistrement | désactivé |
| `securityReview.minSeverity` | Minimum severity | Sévérité minimale affichée | `low` |
| `securityReview.refreshMinutes` | Refresh every (minutes) | Intervalle d'actualisation des findings | `10` |
| `securityReview.fallbackBranch` | Fallback branch | Branche affichée si la branche courante n'a pas de rapport | branche par défaut du dépôt |
| `securityReview.serverPath` | Server path | Chemin de `security-review-ci` | `PATH`, puis `uvx` |

Le jeton n'est jamais un réglage : il reste dans le coffre de l'éditeur.

## Authentification

- **Connexion** (quand l'administrateur a activé la connexion OAuth des clients MCP, voir
  [connexion OAuth, éditeurs](../advanced/mcp-oauth.md#editeurs-portee-ide)) : lancez
  **Security Review: Sign in** dans VS Code, ou **Tools > Security Review > Sign In** dans
  IntelliJ. Le navigateur s'ouvre sur le serveur Controller ; **Sign out** oublie les jetons.
- **Jeton `ci` personnel** sinon : créez-le dans **Mon compte** > **Jetons personnels**, puis lancez
  **Security Review: Set token** dans VS Code, ou renseignez **CI token** dans les réglages
  IntelliJ. VS Code le garde dans `SecretStorage`, IntelliJ dans son coffre de mots de passe.
  **Security Review: Clear token** le supprime.

## Ce qui quitte le poste

- Le serveur Controller reçoit le nom du projet, la branche et, pour un scan à l'enregistrement, le
  contenu du fichier enregistré (un seul fichier, jamais un lien symbolique, sous la limite de
  taille, rien n'est stocké).
- La détection du texte caché s'exécute en local et n'envoie rien.
- **Aucun triage dans l'éditeur** : le statut d'un finding est décidé par une personne dans
  l'[interface web](../usage/triage.md). L'éditeur ne fait qu'y renvoyer.

Détails pour d'autres éditeurs : [Éditeurs, serveur de langage](../advanced/ide.md).
