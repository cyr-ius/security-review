# Éditeurs (VS Code, IntelliJ)

L'extension VS Code et le plugin IntelliJ affichent les findings de votre projet dans votre éditeur,
à la bonne ligne. Ils utilisent l'API REST du serveur Controller : aucun agent IA n'est nécessaire pour
afficher les findings.

!!! info "Prérequis"
    - Un [serveur Controller](deploy.md) **15.3.0 ou plus récent** (mode partagé), joignable depuis votre
      poste en HTTPS (HTTP seulement sur `127.0.0.1` ou `localhost`). Les extensions ne fonctionnent pas
      avec le mode local seul.
    - [uv](https://docs.astral.sh/uv/getting-started/installation/) sur votre poste. L'extension s'en
      sert pour télécharger et lancer le client `security-review-ci` : vous n'avez rien d'autre à
      installer ([sans `uv`](../advanced/ide.md#recherche-du-client-et-versions)).
    - Avoir fait une [première revue](../review/index.md) du dépôt avec votre agent, pour que l'extension
      trouve le projet et ses findings.

## Ce que vous obtenez

- **Les findings de votre branche**, soulignés dans le fichier et listés dans le panneau des
  problèmes. Une nouvelle branche affiche aussi les findings
  [hérités](../advanced/ide.md#findings-affiches) de la branche dont elle est partie.
- **Des [actions rapides](#actions-rapides) sur un finding** : l'ignorer avec une justification,
  l'ouvrir dans l'interface web, ou le faire corriger par votre agent.
- **Des [revues par votre agent](#demander-une-revue-a-votre-agent)**, lancées depuis les menus, pour
  chercher de nouveaux problèmes.
- **Scan à l'enregistrement** (désactivé par défaut) : le fichier enregistré est scanné, et rien
  n'est stocké.
- **Texte caché, hors ligne** : caractères cachés et textes adressés à un agent sont signalés
  pendant la frappe (règles `AI-*` de la [garde de lecture](../review/analysis/read-guard.md)).
- **Un [rapport des findings](#rapport-des-findings)** de la branche, en Markdown.
- **Gate dans la barre d'état** : le résultat du [gate](../review/gate.md) du projet.

## Installation

=== "VS Code (1.101 ou plus)"

    1. Installez l'extension `Security Review` depuis le Marketplace. Vous pouvez aussi utiliser le
       `.vsix` de la release (**Extensions : Installer à partir de VSIX...**).
    2. Approuvez l'espace de travail : l'extension ne fonctionne pas sinon.
    3. Renseignez l'[URL du serveur Controller](#reglages), puis
       [connectez-vous](#authentification).

=== "IntelliJ (2025.3 ou plus)"

    1. Installez le plugin **LSP4IJ** (obligatoire).
    2. Installez **Security Review** depuis le JetBrains Marketplace, ou depuis le `.zip` de la
       release (**Settings > Plugins > Install Plugin from Disk**).
    3. Renseignez l'URL du serveur dans **Settings > Tools > Security Review**, puis
       [connectez-vous](#authentification).

    Les actions sont dans **Tools > Security Review**.

## Authentification

=== "Connexion (recommandée)"

    1. Lancez **Security Review: Sign in** (VS Code) ou **Tools > Security Review > Sign In**
       (IntelliJ).
    2. Approuvez dans le navigateur, qui s'ouvre sur le serveur Controller.

    **Sign out** oublie les jetons. La connexion ne fonctionne que si votre administrateur a activé
    la [connexion OAuth](../advanced/mcp-oauth.md#editeurs-portee-ide).

=== "Jeton `ci` personnel"

    1. Créez-le dans **Mon compte** > **Jetons personnels**.
    2. Dans VS Code, lancez **Security Review: Set token**. Dans IntelliJ, renseignez **CI token**
       dans les réglages.

    **Security Review: Clear token** le supprime.

L'éditeur garde une seule connexion, pour un seul serveur Controller. Voir le
[détail de la connexion](../advanced/ide.md#connexion-et-stockage-des-jetons), notamment si vos
fenêtres se déconnectent entre elles.

## Ce que vous voyez

Voici ce que l'extension ajoute à votre éditeur, endroit par endroit.

=== "VS Code"

    ![VS Code avec l'extension : lignes soulignées, panneau Security Review et barre d'état](../assets/screenshots/ide-overview.png)

=== "IntelliJ"

    ![IntelliJ avec le plugin : lignes soulignées, fenêtre Security Review et barre d'état](../assets/screenshots/ide-intellij-overview.png)

### Dans la barre d'état

=== "VS Code"

    ![La barre d'état : 4 findings du code, 1 dépendance, gate bloqué par 4 findings](../assets/screenshots/ide-status-bar.png)

=== "IntelliJ"

    ![La barre d'état d'IntelliJ : 4 findings du code, 1 dépendance, gate bloqué](../assets/screenshots/ide-intellij-status-bar.png)

| Texte | Sens |
|---|---|
| `secreview: 12 ✓` | 12 findings ouverts, gate passé |
| `secreview: 12 ✗ 3` | Gate bloqué par 3 findings (IntelliJ n'affiche que `✗`) |
| `secreview: 3 ✓ feat/x ← dev` | Inclut les findings hérités de `dev` |
| `secreview: 8 · deps 4 ✓` | Findings du code et dépendances vulnérables comptés à part (VS Code affiche une icône au lieu de `deps`) |
| `secreview: 12 ✗ 3 · NC ✓` | Le gate du projet bloque, le New Code de votre commit passe |
| `review due` | Une [revue complète du code](../usage/projects.md#revue-complete-du-code) est due |
| `secreview: !` | La dernière actualisation a échoué |
| `secreview: not started` | Le serveur de langage n'a pas pu démarrer |

Un clic ouvre le menu des revues (ou la connexion) dans VS Code, et actualise dans IntelliJ.
L'infobulle donne le détail. Voir le
[détail de la barre d'état](../advanced/ide.md#detail-de-la-barre-detat).

![Le menu de la barre d'état dans VS Code : actualiser, lancer une revue, ouvrir le rapport](../assets/screenshots/ide-menu.png)

### Dans le code

- **Un soulignement** sur chaque ligne qui a un finding.
- **Une fiche au survol** de la ligne : pourquoi c'est un problème et comment le corriger.
- **Une ampoule** sur la ligne, avec les [actions rapides](#actions-rapides).

=== "VS Code"

    ![La fiche d'un finding au survol de la ligne](../assets/screenshots/ide-hover.png)

=== "IntelliJ"

    ![La fiche d'un finding au survol de la ligne](../assets/screenshots/ide-intellij-hover.png)

Une fois la ligne corrigée et le fichier enregistré, le soulignement disparaît. Le finding reste
ouvert jusqu'à ce qu'une personne le [trie](../usage/triage.md), par exemple en `fixed`.

#### Actions rapides

L'ampoule affiche :

=== "VS Code"

    ![Les trois actions rapides de l'ampoule](../assets/screenshots/ide-quick-actions.png)

=== "IntelliJ"

    ![Les actions rapides de l'ampoule dans IntelliJ](../assets/screenshots/ide-intellij-quick-actions.png)

| Action | Ce qu'elle fait |
|---|---|
| **Ignore &lt;règle&gt; with a justification** | Ajoute un commentaire `secreview:ignore <ID>` dans le code |
| **Open &lt;règle&gt; in Security Review** | Ouvre le finding dans l'interface web |
| **Fix &lt;règle&gt; with the agent** (VS Code) | Demande à votre agent une explication et une correction minimale, que vous acceptez ou non |

Dans IntelliJ, la correction par l'agent se lance par un clic droit sur la ligne (**Fix Finding with the
Agent**) ou par le bouton en forme d'ampoule du panneau **Security Review**. **Fix with AI** est une
action de JetBrains, sans lien avec Security Review.

**Fix with the agent** ne change jamais le statut du finding. Voir
[ce que reçoit l'agent](../advanced/ide.md#correction-par-lagent).

### Dans les panneaux

| Panneau | VS Code | IntelliJ | Ce qu'il montre |
|---|---|---|---|
| **Security Review** | Dans l'**Explorateur** | Fenêtre d'outil en bas | Tous les findings ouverts de la branche, en deux groupes (**Code** et **Dependencies**), puis par sévérité |
| **Problems** | Panneau du bas | Fenêtre d'outil | Les findings à leur ligne, [par source](../advanced/ide.md#sources-des-problemes) |

Dans le panneau **Security Review**, un clic sur un finding (double-clic dans IntelliJ) ouvre le
fichier à la bonne ligne. Ses
boutons actualisent la liste, lancent une revue des dépendances et ouvrent le
[rapport des findings](#rapport-des-findings).

### Dans le clic droit

=== "VS Code"

    ![Le clic droit dans l'éditeur, avec la revue du fichier par l'agent](../assets/screenshots/ide-context-menu.png)

=== "IntelliJ"

    ![Le clic droit sur un finding dans IntelliJ : revue du fichier et correction par l'agent](../assets/screenshots/ide-intellij-context-menu.png)

| Où | Ce qui s'ajoute |
|---|---|
| Dans l'éditeur, ou sur un fichier | Faire relire le fichier par votre agent |
| Sur un manifeste ou un lockfile | Faire relire les dépendances par votre agent |
| Sur un finding (panneau **Security Review** de VS Code, éditeur d'IntelliJ) | Le faire corriger par votre agent |

Les libellés exacts sont dans [Demander une revue à votre agent](#ou-la-lancer).

### Dans les menus

![Le menu Tools > Security Review dans IntelliJ](../assets/screenshots/ide-intellij-menu.png)

Toutes les commandes sont dans la palette de commandes de VS Code (tapez `Security Review`) et dans
**Tools > Security Review** d'IntelliJ :

- lancer une [revue par votre agent](#demander-une-revue-a-votre-agent) ;
- scanner le fichier courant, sans rien enregistrer ;
- actualiser les findings ;
- ouvrir le [rapport des findings](#rapport-des-findings) ;
- se connecter ou se déconnecter.

## Demander une revue à votre agent

Depuis les menus de l'éditeur, vous demandez à votre agent de code (Copilot, Claude Code...) de
**chercher de nouveaux problèmes** dans votre code. Les findings du rapport s'affichent ensuite dans
l'éditeur.

Pour agir sur un finding **déjà affiché**, utilisez plutôt les
[actions rapides](#actions-rapides).

L'agent doit être connecté au [serveur MCP](host.md) Security Review.

### Quelle revue choisir

| Revue | Quand l'utiliser |
|---|---|
| **Mes changements avant le push** | Vous avez modifié du code à la main. Couvre les commits à pousser et ce qui n'est pas commité |
| **Un fichier** | Vous voulez vérifier un fichier, ou seulement les lignes sélectionnées |
| **Les dépendances** | Vous avez ajouté ou mis à jour une bibliothèque |
| **Tout le code** | Vous voulez un état complet du dépôt, sur sa branche par défaut. Prend du temps et consomme les jetons de votre agent |

### Où la lancer

=== "VS Code"

    | Revue | Menu |
    |---|---|
    | Mes changements | Palette de commandes > **Security Review: Review my changes before the push (agent)** |
    | Un fichier | Clic droit dans l'éditeur ou l'explorateur > **Security Review: Security review of the file (agent)** |
    | Les dépendances | Clic droit sur un manifeste ou un lockfile (`package.json`, `pom.xml`...) > **Security Review: Dependency review (agent)** |
    | Tout le code | Palette de commandes > **Security Review: Review the whole codebase (agent)**, après confirmation |

    Un clic sur la barre d'état ouvre aussi un menu avec ces revues.

    La demande part ensuite vers l'agent choisi par le réglage `reviewAgent` :

    - **`copilot`** : le chat s'ouvre en mode agent et la demande est envoyée.
    - **`claude-code`** : l'extension [Claude Code](https://code.claude.com/docs/en/vs-code) s'ouvre
      avec la demande pré-remplie. Appuyez sur Entrée. Si elle ne peut pas s'ouvrir, la demande est
      copiée dans le presse-papiers.

=== "IntelliJ"

    | Revue | Menu |
    |---|---|
    | Mes changements | **Tools > Security Review > Review My Changes Before the Push (Agent)** |
    | Un fichier | Clic droit dans l'éditeur ou la vue projet > **Security Review of the File (Agent)** |
    | Les dépendances | Clic droit sur un manifeste ou un lockfile, ou **Tools > Security Review > Dependency Review (Agent)** |
    | Tout le code | **Tools > Security Review > Review the Whole Codebase (Agent)**, après confirmation |

    La demande est copiée dans le presse-papiers. Collez-la dans l'agent de votre choix.

La demande ne contient jamais le contenu d'un fichier : voir
[ce qu'elle contient](../advanced/ide.md#demandes-de-revue).

## Rapport des findings

**Report of the findings** rassemble les findings ouverts de la branche dans un document Markdown :
un tableau de synthèse, puis l'explication de chaque finding, du plus grave au moins grave.

![Le rapport des findings ouvert dans VS Code](../assets/screenshots/ide-report.png)

| Éditeur | Où |
|---|---|
| VS Code | Bouton de la vue Security Review, menu de la barre d'état ou **Security Review: Report of the findings** |
| IntelliJ | Bouton de la fenêtre d'outil **Security Review**, ou **Tools > Security Review > Report of the Findings** |

Actualisez d'abord pour avoir l'état le plus récent. Rien n'est écrit sur le disque. Voir le
[contenu du rapport](../advanced/ide.md#contenu-du-rapport).

## Réglages

Seule l'URL du serveur Controller est nécessaire pour commencer.

| Clé VS Code | Champ IntelliJ | Rôle | Défaut |
|---|---|---|---|
| `securityReview.controllerUrl` | Controller server URL | Adresse du serveur Controller | `SECREVIEW_CONTROLLER_URL` |
| `securityReview.mcpUrl` | (aucun) | Facultatif : connecte Copilot au serveur MCP sans fichier `mcp.json` ([quand le remplir](#quand-remplir-mcpurl)) | vide |
| `securityReview.project` | Project | Projet des findings | nom du dépôt |
| `securityReview.scanOnSave` | Scan on save | Scanner le fichier à l'enregistrement | désactivé |
| `securityReview.minSeverity` | Minimum severity | Sévérité minimale affichée | `low` |
| `securityReview.refreshMinutes` | Refresh every (minutes) | Délai maximal entre deux actualisations ([mises à jour en direct](../advanced/ide.md#mises-a-jour-en-direct) une fois connecté) | `10` |
| `securityReview.fallbackBranch` | Base branches | Branches dont hériter les findings, séparées par des virgules, la préférée en premier | aucune (trouvée dans l'historique git) |
| `securityReview.serverPath` | Server path | Chemin de `security-review-ci` | `PATH`, puis `uvx` |
| `securityReview.reviewAgent` | (aucun) | Agent qui reçoit vos demandes : `copilot` (chat de VS Code) ou `claude-code` | `copilot` |
| `securityReview.reviewOnCommit` | Review each commit (deprecated) | **Déprécié** : `off`, `ask` ou `auto` (voir [Revue de chaque commit](#revue-de-chaque-commit)) | `off` |

Le jeton n'est jamais un réglage : il reste dans le coffre de l'éditeur.

Dans VS Code, renseignez `controllerUrl`, `mcpUrl` et `serverPath` dans les réglages **utilisateur**
(ou **Remote**). Un espace de travail ne peut pas changer ces trois réglages : un dépôt ouvert ne
peut ni lancer un autre programme ni envoyer votre jeton ailleurs. Voir la
[portée des réglages](../advanced/ide.md#portee-des-reglages).

### Exemple (VS Code)

Dans **Settings** (recherchez `Security Review`), ou dans le `settings.json` utilisateur :

```json
{
  "securityReview.controllerUrl": "https://controller.example.com",
  "securityReview.scanOnSave": true
}
```

et, si besoin, dans le `settings.json` de l'espace de travail :

```json
{
  "securityReview.project": "my-project"
}
```

**Server path** n'est utile que si `security-review-ci` est introuvable, ou pour une version de
développement. Dans une fenêtre distante, c'est un chemin de la machine distante.

### Quand remplir `mcpUrl`

L'affichage des findings n'en a pas besoin. Ce réglage sert seulement à connecter GitHub Copilot au
serveur MCP, dans tous vos dépôts, sans y ajouter de fichier.

| Votre cas | `mcpUrl` |
|---|---|
| Le dépôt contient déjà un `.mcp.json` ou un `.vscode/mcp.json` ([étape 2](host.md)) | Laissez vide, sinon le serveur est déclaré deux fois |
| Copilot, aucun fichier dans le dépôt, connexion OAuth activée sur le serveur | Remplissez : `https://secreview.example.internal/mcp` |
| Connexion au serveur MCP avec un jeton personnel | Laissez vide et utilisez [`.vscode/mcp.json`](host.md) : ce réglage n'envoie pas de jeton |
| Claude Code | Laissez vide : il lit sa propre configuration |

### Plusieurs dossiers dans une fenêtre

Dans un espace de travail multi-racine, chaque dossier a son projet, sa branche et ses findings. Vous
ne vous connectez qu'une fois.

- La barre d'état montre le dossier du fichier actif (`secreview [web]: 3`).
- La vue **Security Review** regroupe les findings par dossier.
- Une revue porte sur un seul dossier : celui du fichier actif, sinon celui que vous choisissez.
  **Report of the findings** le demande toujours.

Renseignez `securityReview.project` dans les réglages de chaque **dossier** (son
`.vscode/settings.json`), pas de l'espace de travail. Voir
[la gestion des dossiers](../advanced/ide.md#dossiers-et-serveurs).

## Revue de chaque commit (dépréciée) { #revue-de-chaque-commit }

!!! warning "Déprécié"
    Désactivé par défaut, et retiré par la prochaine version majeure de chaque extension. Utilisez
    plutôt **Review my changes before the push** ([Demander une revue à votre agent](#demander-une-revue-a-votre-agent)).

Le réglage `reviewOnCommit` fonctionne encore d'ici là. Voir
[revue de chaque commit](../advanced/ide.md#revue-de-chaque-commit).

## Dépannage

Les journaux sont dans **View > Output > Security Review** (VS Code) ou la fenêtre
**Language Servers** de LSP4IJ (IntelliJ). Ils ne contiennent jamais de jeton.

| Symptôme | Cause | Solution |
|---|---|---|
| `secreview: not started`, « cannot start the server » | `security-review-ci` introuvable, ou une version sans la commande `lsp` | Installez `uv`, ou `security-review-ci` 15.3.0 ou plus récent, ou réglez **Server path** ; dans VS Code, lancez ensuite **Security Review: Restart server** |
| « the server is not running » (VS Code) | Le serveur de langage a planté plusieurs fois de suite et n'est plus relancé | Lisez le canal de sortie **Security Review**, puis lancez **Security Review: Restart server** |
| « security-review-ci ... is older than ... » | Le serveur de langage est plus ancien que ce qu'attend l'extension | `uv tool upgrade security-review-ci`, ou mettez à jour l'environnement de **Server path** ; dans VS Code, lancez ensuite **Security Review: Restart server** |
| `secreview: !` | Serveur Controller injoignable, URL refusée (HTTP vers un hôte distant) ou jeton refusé (401) | Lisez les journaux ; vérifiez **Controller server URL** ; relancez **Set token** ou **Sign in** |
| `secreview: !`, « Project '...' not found on the Controller server » | Le nom du dépôt (remote git `origin`) n'est pas le projet des rapports | Réglez **Project** sur le nom affiché dans l'interface web |
| Aucun finding, `secreview: 0` | Mauvais projet, aucun rapport pour cette branche ou sa branche de base, ou **Minimum severity** trop haute | Vérifiez **Project** et la branche dans l'infobulle. Clone superficiel : renseignez **Base branches** |
| **Sign in** échoue | La connexion OAuth des clients MCP est désactivée, ou le serveur Controller est antérieur à la 14.2.2 | Utilisez un jeton `ci` personnel, ou demandez à l'administrateur ([connexion OAuth, éditeurs](../advanced/mcp-oauth.md#editeurs-portee-ide)) |
| Rien après un enregistrement | **Scan on save** est désactivé, le fichier n'est pas scannable, ou le serveur Controller est occupé | Activez **Scan on save**, ou lancez **Security Review: Scan current file** |

Signalez un problème de l'extension ou du plugin dans
[ses issues](https://github.com/sec-review/security-review-ide/issues). Un problème de findings, de
scan ou du serveur Controller se signale dans celles de Security Review.

## Ce qui quitte le poste

- **Vers le serveur Controller** : le nom du projet, la branche et, pour un scan à l'enregistrement,
  le contenu du fichier enregistré. C'est un seul fichier, jamais un lien symbolique, sous la limite
  de taille, et rien n'est stocké.
- **Rien** : la détection du texte caché et le rapport des findings restent sur votre poste.
- **Revues** : votre agent de code les fait, avec son serveur MCP. L'extension n'envoie rien
  elle-même.
- **Aucun triage dans l'éditeur** : une personne décide du statut d'un finding dans
  l'[interface web](../usage/triage.md).

Autres éditeurs et fonctionnement interne : [Éditeurs, serveur de langage](../advanced/ide.md).
