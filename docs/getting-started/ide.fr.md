# Éditeurs (VS Code, IntelliJ)

L'extension VS Code et le plugin IntelliJ affichent dans l'éditeur, à la bonne ligne, les findings
du [serveur Controller](../advanced/architecture/controller.md), sans agent IA. Tous deux lancent le
même serveur de langage, `security-review-ci lsp`, et n'ajoutent que la partie éditeur (réglages,
coffre du jeton, commandes, barre d'état). Leur code source est dans le dépôt
[sec-review/security-review-ide](https://github.com/sec-review/security-review-ide).

## Ce que vous obtenez

- **Findings de la branche courante** : soulignés dans le fichier et listés dans le panneau des
  problèmes, avec la règle, la CWE et la recommandation, plus ceux des rapports enregistrés sans
  branche. Une branche à vous (nouvelle branche de fonctionnalité) affiche aussi les findings
  qu'elle **hérite** de la branche dont elle est partie, trouvée dans l'historique git, et la barre
  d'état la nomme (`feat/x ← dev`, [détails](../advanced/ide.md#findings-affiches)).
- **Scan à l'enregistrement** (désactivé par défaut) : le fichier enregistré est scanné avec les
  règles du serveur Controller ; rien n'est stocké.
- **Revues à la demande** : revue de vos changements avant le push, revue de sécurité d'un fichier
  ou d'une sélection, revue des dépendances ou revue de tout le code, confiées à votre agent de
  code depuis les menus (voir [Revues à la demande](#revues-a-la-demande)).
- **Texte caché, hors ligne** : les règles `AI-*` de la [garde de lecture](../review/analysis/read-guard.md)
  signalent les caractères cachés et les textes adressés à un assistant pendant la frappe, sans réseau.
- **Rapport des findings** : les findings ouverts de la branche dans un seul rapport Markdown, à
  lire ou à enregistrer (voir [Rapport des findings](#rapport-des-findings)).
- **Actions rapides** : insérer un commentaire `secreview:ignore <ID>` justifié, ou ouvrir le
  finding dans l'interface web (`/ui/findings/<id>`).
- **Gate dans la barre d'état** : le résultat du [gate](../review/gate.md) du projet.
- **Déclaration du serveur MCP** (VS Code) : le serveur MCP de votre projet est proposé à VS Code,
  qui gère lui-même la [connexion MCP](../advanced/mcp-oauth.md).

Une ligne affichée à un commit plus ancien que votre fichier est rétrogradée en simple indication
(« ligne au commit ... »). C'est vérifié à nouveau à chaque enregistrement du fichier, sans
interroger le serveur Controller : une ligne corrigée quitte aussitôt le panneau des problèmes. Le
finding reste ouvert sur le serveur Controller jusqu'à ce qu'une personne le
[trie](../usage/triage.md) (par exemple en `fixed`).

## Prérequis

- Un [serveur Controller](deploy.md) joignable depuis le poste (HTTPS, sauf adresse de bouclage).
- Python 3.14 ou [uv](https://docs.astral.sh/uv/getting-started/installation/), qui l'installe.
- `security-review-ci` est cherché dans cet ordre : le réglage **Server path**, le `PATH`, puis
  `uvx` (depuis PyPI, ou depuis `--find-links <controller>/api/ci-client/` quand le serveur
  Controller sert son client, voir le [client de pipeline](../advanced/architecture/ci.md#depuis-le-serveur-controller)).
- Un projet au nom du dépôt, ou le réglage **Project**.
- La version **14.2.2 ou plus récente** de `security-review-ci` (la première avec la commande
  `lsp`) et du serveur Controller (filtre par branche, page `/ui/findings/<id>`, **Sign in**). Avec
  un serveur Controller plus ancien, les findings de toutes les branches sont affichés et seul un
  jeton `ci` personnel fonctionne.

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
| `securityReview.refreshMinutes` | Refresh every (minutes) | Délai maximal entre deux actualisations des findings ; une fois connecté, ils sont aussi actualisés [dès qu'un rapport est enregistré](../advanced/ide.md#mises-a-jour-en-direct) | `10` |
| `securityReview.fallbackBranch` | Base branches | Branches de base dont hériter les findings, séparées par des virgules, par ordre de préférence ; vide : trouvée dans l'historique git | aucune (trouvée dans l'historique git) |
| `securityReview.serverPath` | Server path | Chemin de `security-review-ci` | `PATH`, puis `uvx` |
| `securityReview.reviewAgent` | (aucun) | Agent qui reçoit les demandes (revues, correction d'un finding) : `copilot` (chat de VS Code) ou `claude-code` | `copilot` |
| `securityReview.reviewOnCommit` | Review each commit (deprecated) | **Déprécié** : `off`, `ask` ou `auto` (voir [Revue de chaque commit](#revue-de-chaque-commit)) | `off` |

Le jeton n'est jamais un réglage : il reste dans le coffre de l'éditeur.

Dans VS Code, renseignez `controllerUrl`, `mcpUrl` et `serverPath` dans les réglages
**utilisateur**. Dans une fenêtre distante (dev container, SSH, WSL), les réglages **Remote**
surchargent les deux URL, et `serverPath`, un chemin de la machine distante, n'est lu que là. Une
valeur de ces trois réglages dans le `settings.json` d'un espace de travail est ignorée : un dépôt ouvert
ne peut ni lancer un autre programme ni envoyer votre jeton à un autre serveur. Les autres
réglages peuvent être définis par espace de travail ; `project`, `scanOnSave`, `minSeverity` et
`fallbackBranch` peuvent aussi l'être par dossier (voir
[Plusieurs dossiers dans une fenêtre](#plusieurs-dossiers-dans-une-fenetre)).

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

- **Server path** n'est utile que si `security-review-ci` n'est ni dans le `PATH` ni installable
  avec `uvx`, ou pour utiliser une version de développement, par exemple celle d'un environnement
  virtuel : `"securityReview.serverPath": "/path/to/.venv/bin/security-review-ci"`.
- Dans une fenêtre distante (dev container, SSH, WSL), l'extension et le serveur de langage
  tournent côté distant : le chemin, Python ou `uv` doivent exister là, pas sur votre ordinateur.
- **MCP server URL** (`securityReview.mcpUrl`) déclare le serveur MCP à VS Code : laissez-le vide
  si votre `.vscode/mcp.json` le déclare déjà (voir [Connexion de l'hôte](host.md)), pour éviter un
  doublon.

### Plusieurs dossiers dans une fenêtre

Dans une fenêtre VS Code à plusieurs dossiers (espace de travail multi-racine), chaque dossier a son
projet, sa branche et ses findings, avec une seule connexion pour tous :

- la barre d'état montre le dossier du fichier actif (`secreview [web]: 3`) ;
- la vue **Security Review** regroupe les findings par dossier ;
- une revue porte sur un seul dossier : celui du fichier actif, sinon celui que vous choisissez.
  **Report of the findings** demande toujours le dossier.

Renseignez `securityReview.project` dans les réglages du **dossier** (son `.vscode/settings.json`),
pas dans ceux de l'espace de travail, qui donneraient le même projet à tous les dossiers.

Chaque dossier lance son propre serveur de langage. Un dossier placé dans un autre partage son
serveur, sauf s'il est lui-même un dépôt git. Ouvrez la racine d'un dépôt plutôt que plusieurs de ses
sous-dossiers : les chemins des findings sont relatifs à cette racine.

## Revues à la demande

L'extension confie un prompt de revue du serveur MCP à votre agent de code. L'agent fait
la revue et enregistre le rapport : le [serveur MCP](host.md) Security Review doit y être configuré.

| Revue | Prompt | VS Code | IntelliJ |
|---|---|---|---|
| Revue de mes changements avant le push | `security-review` | Palette de commandes > **Security Review: Review my changes before the push (agent)** | **Tools > Security Review > Review My Changes Before the Push (Agent)** |
| Revue de sécurité du fichier | `security-review` | Clic droit dans l'éditeur (la sélection seule, s'il y en a une) ou sur des fichiers de l'explorateur > **Security Review: Security review of the file (agent)** | Clic droit dans l'éditeur ou la vue projet > **Security Review of the File (Agent)** |
| Revue des dépendances | `dependency-review` | Clic droit sur un manifeste ou un lockfile (`package.json`, `pyproject.toml`, `uv.lock`, `pom.xml`, `go.mod`, `Cargo.toml`...) > **Dependency review (agent)** ; depuis la palette de commandes, les manifestes de l'espace de travail (20 au plus) | Clic droit sur un manifeste ou un lockfile, ou **Tools > Security Review > Dependency Review (Agent)** |
| Revue de tout le code | `codebase-review` | Palette de commandes > **Security Review: Review the whole codebase (agent)**, après confirmation | **Tools > Security Review > Review the Whole Codebase (Agent)**, après confirmation |

La revue avant le push couvre tous les commits à pousser, ensemble, et ce qui n'est pas encore
commité. Utilisez-la pour les changements que vous faites à la main.

La demande arrive à l'agent du réglage `reviewAgent` :

- **`copilot`** : le chat de VS Code s'ouvre en mode agent et la demande est envoyée.
- **`claude-code`** : l'extension [Claude Code](https://code.claude.com/docs/en/vs-code) s'ouvre
  dans la fenêtre courante avec la demande pré-remplie ; appuyez sur Entrée pour la lancer. Si elle
  ne peut pas être ouverte, la demande est copiée dans le presse-papiers.
- **IntelliJ** n'a pas d'API pour piloter un agent : la demande est copiée dans le presse-papiers,
  collez-la dans l'agent de votre choix.

Dans VS Code, un clic sur la barre d'état ouvre un menu avec ces revues, **Report of the findings**
et **Refresh findings**. Si vous n'êtes pas connecté, ou si le jeton a été refusé, il ne propose
que **Sign in** et **Set token** ; sans **Controller server URL** valide, il ouvre seulement ce réglage.
Quand le serveur de langage est arrêté, il ne propose que **Restart server**.
La demande ne contient que le nom du prompt, le projet, le nom du dossier du dépôt (revue avant le
push, dans VS Code), les chemins des fichiers (refusés s'ils contiennent un accent grave, un
guillemet, un saut de ligne ou `..`) et les lignes de la sélection : jamais le contenu d'un
fichier, que l'agent lit lui-même. Une revue de tout le code
scanne et lit chaque fichier : elle prend du temps et consomme les jetons de votre agent.

Quand une [revue complète du code](../usage/projects.md#revue-complete-du-code) est due sur le
projet (demandée par une personne ou périodique), la barre d'état affiche `review due` et une
notification propose la revue une fois par session. Elle n'est lue qu'avec la connexion OAuth.

## Revue de chaque commit (dépréciée) { #revue-de-chaque-commit }

!!! warning "Déprécié"
    Ce réglage est désactivé par défaut depuis l'extension VS Code 1.1.0 et le plugin IntelliJ
    0.10.0 (`ask` auparavant), et la prochaine version majeure de chacun le retire. Le
    [serveur MCP](host.md) demande déjà à l'agent de relire ses propres changements ; pour les
    commits que vous faites à la main, utilisez **Review my changes before the push**
    ([Revues à la demande](#revues-a-la-demande)).

Après un nouveau commit (`commit`, `amend` ou `merge`, lu dans `.git/logs/HEAD` ; un checkout, un
pull ou un rebase ne déclenche rien), l'extension prépare une demande pour votre agent de code :
lire le commit avec `git show`, suivre le prompt `security-review` du serveur MCP, puis appeler
`save_security_report` avec le projet, la branche et le commit.

| Mode | VS Code | IntelliJ |
|---|---|---|
| `off` | Rien | Rien |
| `ask` | Une notification propose **Review** (ouvre l'agent avec la demande) ou **Copy prompt** | Une notification propose **Copy review prompt** |
| `auto` | L'agent s'ouvre avec la demande | La demande est copiée dans le presse-papiers |

- Dans VS Code, des commits faits à quelques secondes d'intervalle donnent une seule demande, et
  deux fenêtres ouvertes sur le même dépôt ne la font qu'une fois. Les commits signés par un agent
  de code (`Co-Authored-By` de Claude, Copilot, Cursor ou Codex) ne déclenchent rien : l'agent
  relit ses propres changements.
- Dans IntelliJ, le commit est détecté par le plugin Git de l'IDE.
- La demande ne contient que le SHA des commits, le projet et, dans VS Code, le nom du dossier du
  dépôt : jamais le message du commit ni le contenu d'un fichier.

## Authentification

- **Connexion** (quand l'administrateur a activé la connexion OAuth des clients MCP, voir
  [connexion OAuth, éditeurs](../advanced/mcp-oauth.md#editeurs-portee-ide)) : lancez
  **Security Review: Sign in** dans VS Code, ou **Tools > Security Review > Sign In** dans
  IntelliJ. Le navigateur s'ouvre sur le serveur Controller ; **Sign out** oublie les jetons.
- **Jeton `ci` personnel** sinon : créez-le dans **Mon compte** > **Jetons personnels**, puis lancez
  **Security Review: Set token** dans VS Code, ou renseignez **CI token** dans les réglages
  IntelliJ. VS Code le garde dans `SecretStorage`, IntelliJ dans son coffre de mots de passe.
  **Security Review: Clear token** le supprime.

La connexion est liée à l'éditeur, pas au projet : VS Code la garde sur votre ordinateur et la
partage entre ses fenêtres, dev containers compris ; IntelliJ la partage entre ses projets ouverts.
Avec une extension, un plugin ou un `security-review-ci` qui ne partage pas encore les jetons
renouvelés (extension VS Code 1.0.1, plugin IntelliJ 0.9.0 et antérieurs), plusieurs fenêtres ou
projets ouverts en même temps se déconnectent entre eux : utilisez un jeton `ci`
personnel (**Clear token**, puis **Set token**).

L'éditeur garde une seule connexion, liée au serveur Controller qui l'a émise : ses jetons ne sont
jamais envoyés à un autre. Se connecter à un second serveur Controller remplace la première
connexion ; reconnectez-vous pour y revenir.

## Ce que vous voyez

- **Barre d'état** : `secreview: 12 ✓` (findings ouverts, gate passé) ou `secreview: 12 ✗` (gate
  bloqué). Son infobulle donne le projet, la branche et le gate. Quand la branche hérite des
  findings de sa branche de base, le texte nomme les deux (`secreview: 3 ✓ feat/x ← dev`) et
  l'infobulle donne le nombre de findings hérités, de ceux probablement corrigés sur la branche et
  de ceux des autres branches non affichés ;
  `review due` quand une revue complète du code est due. Un clic ouvre le menu des revues (ou la connexion) dans
  VS Code, rafraîchit dans IntelliJ. `secreview: !` indique
  que le dernier rafraîchissement a échoué, `secreview: not started` que le serveur de langage n'a
  pas pu démarrer. Avec `security-review-ci` 14.5.0 ou plus récent, le texte sépare les findings du
  code des dépendances vulnérables (`secreview: 8 · deps 4 ✓`), en comptant les findings
  ouverts de la branche à partir de **Minimum severity** (y compris dans des fichiers absents en
  local) ; l'infobulle les donne par sévérité. La vue Security Review liste aussi ceux en dessous.
  Quand le pipeline ou le hook pre-push a évalué le commit extrait avec la
  [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff), le texte
  ajoute son verdict après le gate (`secreview: 12 ✗ · NC ✓` : le gate du projet bloque, le New
  Code du commit passe) et l'infobulle donne ses findings nouveaux, existants et indéterminés. Il
  faut la connexion par le navigateur, ainsi qu'un `security-review-ci` et une extension assez
  récents pour l'envoyer et l'afficher.
- **Vue Security Review** (VS Code : dans l'Explorateur ; IntelliJ : fenêtre d'outil
  **Security Review**) : tous les findings ouverts de la branche, quelle que soit
  **Minimum severity**, en deux groupes, **Code** et **Dependencies**, puis par sévérité. Un finding ouvre son fichier à sa ligne, ou sa page dans
  l'interface web quand le fichier manque en local. Des boutons rafraîchissent, lancent une revue
  des dépendances et ouvrent le [rapport des findings](#rapport-des-findings). Elle demande
  `security-review-ci` 14.5.0 ou plus récent.
- **Panneau Problems** (VS Code) ou fenêtre **Problems** (IntelliJ), par source :

    | Source | Contenu |
    |---|---|
    | `secreview` | Findings ouverts enregistrés sur le serveur Controller ; le lien de la règle ouvre `/ui/findings/<id>` |
    | `secreview (dependency)` | Dépendances vulnérables ouvertes enregistrées sur le serveur Controller, sur le manifeste ou le lockfile |
    | `secreview (scan)` | Pistes du scan à l'enregistrement, non enregistrées |
    | `secreview (ai)` | Texte caché trouvé hors ligne (règles `AI-*`) |

- **Explication d'un finding** : survolez sa ligne pour une fiche avec sa sévérité, sa règle, sa
  CWE (lien vers MITRE) et sa catégorie OWASP, pourquoi c'est un problème, l'extrait de code,
  comment corriger et le lien vers sa page. Dans la vue Security Review, l'infobulle d'un finding
  donne la même fiche, et **Show details** (VS Code) ou le panneau de détails (IntelliJ) l'affiche
  pour un finding sans fichier local, comme une dépendance. Elle demande `security-review-ci`
  14.5.0 ou plus récent.
- **Corrections rapides** (ampoule) sur un finding : **Ignore <règle> with a justification**,
  **Open <règle> in Security Review** et **Fix <règle> with the agent** (aussi sur un finding de la
  vue). Chacune nomme la règle de son finding : sur une ligne qui en a plusieurs, l'ampoule les
  distingue.
- **Fix with the agent** : confie le finding à votre agent de code (`reviewAgent` ; IntelliJ : le
  presse-papiers). L'agent le lit avec `get_security_report`, l'explique et propose une correction
  minimale du code, que vous acceptez ou non. La demande ne contient que les identifiants du
  finding et de son rapport, sa règle, son fichier et sa ligne : jamais le texte du finding.
  L'agent ne change pas le statut du finding ; au plus, il propose `fixed` avec
  `propose_finding_status`.
- **Rapport des findings** : voir [Rapport des findings](#rapport-des-findings).
- **Journaux** : **View > Output > Security Review** dans VS Code ; dans IntelliJ, la fenêtre
  **Language Servers** de LSP4IJ. Ils ne contiennent jamais de jeton.

## Rapport des findings

**Report of the findings** rassemble les findings ouverts de la vue Security Review dans un seul
document Markdown :

| VS Code | IntelliJ |
|---|---|
| Bouton de la vue Security Review, menu de la barre d'état ou palette de commandes > **Security Review: Report of the findings** ; s'ouvre dans un aperçu Markdown | Bouton de la fenêtre d'outil **Security Review**, ou **Tools > Security Review > Report of the Findings** ; s'ouvre dans un onglet d'éditeur (rendu si le plugin Markdown est installé) |

Le rapport donne le projet, la branche affichée (avec sa branche de base : `feat/x ← dev`), la
date (UTC) et le nombre de findings ouverts, puis un tableau de synthèse par groupe (**Code**,
**Dependencies**) et par sévérité, puis l'explication de chaque finding, du plus grave au moins
grave : la même fiche qu'au survol (sévérité, règle, CWE, OWASP, pourquoi c'est un problème,
extrait, comment corriger, lien vers sa page).

- Il reprend les findings déjà chargés par la vue : rafraîchissez d'abord pour avoir l'état le
  plus récent. Il demande `security-review-ci` 14.5.0 ou plus récent, comme la vue.
- Le document n'existe qu'en mémoire : rien n'est écrit sur le disque. Dans VS Code, il est en
  lecture seule et se ferme sans demander à être enregistré ; dans IntelliJ, c'est un fichier en mémoire.
- Le texte des findings est échappé (ni lien, ni image, ni HTML venant d'un finding) ; les seuls
  liens sont ceux des CWE et les pages du serveur Controller configuré.

## Dépannage

| Symptôme | Cause | Solution |
|---|---|---|
| `secreview: not started`, « cannot start the server » | `security-review-ci` introuvable, ou une version sans la commande `lsp` | Installez `uv` ou `security-review-ci` 14.2.2 ou plus récent, ou réglez **Server path** ; dans VS Code, lancez ensuite **Security Review: Restart server** |
| « the server is not running » (VS Code) | Le serveur de langage a planté plusieurs fois de suite et n'est plus relancé | Lisez le canal de sortie **Security Review**, puis lancez **Security Review: Restart server** |
| « security-review-ci ... is older than ... » | Le serveur de langage est plus ancien que ce qu'attend l'extension | `uv tool upgrade security-review-ci`, ou mettez à jour l'environnement de **Server path** ; dans VS Code, lancez ensuite **Security Review: Restart server** |
| `secreview: !` | Serveur Controller injoignable, URL refusée (HTTP vers un hôte distant) ou jeton refusé (401) | Lisez les journaux ; vérifiez **Controller server URL** ; relancez **Set token** ou **Sign in** |
| `secreview: !`, « Project '...' not found on the Controller server » | Le nom du dépôt (remote git `origin`) n'est pas le projet des rapports | Réglez **Project** sur le nom affiché dans l'interface web |
| Aucun finding, `secreview: 0` | Mauvais projet, aucun rapport sur cette branche ni sur une branche de base trouvée dans l'historique git (clone superficiel : renseignez **Base branches**), ou **Minimum severity** trop haute | Vérifiez **Project** et l'infobulle (branche affichée) ; ouvrez le projet dans l'interface web |
| **Sign in** échoue | La connexion OAuth des clients MCP est désactivée, ou le serveur Controller est antérieur à la 14.2.2 | Utilisez un jeton `ci` personnel, ou demandez à l'administrateur ([connexion OAuth, éditeurs](../advanced/mcp-oauth.md#editeurs-portee-ide)) |
| Rien après un enregistrement | **Scan on save** est désactivé, le fichier est hors de l'espace de travail, ignoré par git, d'un type non pris en charge ou trop gros, ou le serveur Controller est occupé (scans suspendus le temps demandé) | Activez **Scan on save**, ou lancez **Security Review: Scan current file** |

Un problème de l'extension ou du plugin eux-mêmes se signale dans les
[issues de sec-review/security-review-ide](https://github.com/sec-review/security-review-ide/issues) ;
un problème de findings, de scan ou du serveur Controller dans celles de Security Review.

## Ce qui quitte le poste

- Le serveur Controller reçoit le nom du projet, la branche et, pour un scan à l'enregistrement, le
  contenu du fichier enregistré (un seul fichier, jamais un lien symbolique, sous la limite de
  taille, rien n'est stocké).
- La détection du texte caché s'exécute en local et n'envoie rien.
- Le rapport des findings est construit en local à partir des findings déjà chargés : il n'envoie
  rien et n'écrit rien sur le disque.
- Les revues sont faites par votre agent de code, avec son serveur MCP : l'extension ne
  fait qu'ouvrir l'agent, elle n'envoie rien elle-même.
- **Aucun triage dans l'éditeur** : le statut d'un finding est décidé par une personne dans
  l'[interface web](../usage/triage.md). L'éditeur ne fait qu'y renvoyer.

Détails pour d'autres éditeurs : [Éditeurs, serveur de langage](../advanced/ide.md).
