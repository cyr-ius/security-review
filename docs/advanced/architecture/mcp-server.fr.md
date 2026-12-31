# Serveur MCP

Le **serveur MCP** (`security-review-mcp`) est le processus des agents IA : il leur fournit les
prompts de revue, les checklists, le scan par motifs et les normes de développement, et
enregistre leurs rapports. Il n'appelle jamais le [serveur Controller](controller.md) : les deux
partagent la base (voir [Architecture](index.md)).

## Ce qu'il sert

| Route | Utilisée par | Identifiant |
|---|---|---|
| `/mcp` | les agents : [prompts, outils et ressources](../../reference/prompts-tools.md) | jeton `mcp` (personnel ou non), jeton `admin`, ou jeton d'accès [OAuth](../mcp-oauth.md) |
| `/mcp` sans jeton | un agent pas encore connecté : [serveur d'enrôlement](../../reference/prompts-tools.md#serveur-denrolement), qui explique comment obtenir un jeton ; avec la [connexion OAuth](../mcp-oauth.md), un `401` qui la démarre | aucun |
| `/.well-known/oauth-protected-resource/mcp` | les hôtes, avec la [connexion OAuth](../mcp-oauth.md) active : métadonnées de la ressource protégée (RFC 9728), qui désignent le serveur Controller comme serveur d'autorisation (404 sinon) | aucun |
| `/healthz` | sondes (`HEALTHCHECK` Docker, Kubernetes) | aucun |

Il ne sert aucune page web, aucune autre route de l'API REST, et aucune route qui écrit sans
jeton.

## Deux transports

| Transport | Commande | Usage |
|---|---|---|
| HTTP streamable | `security-review-mcp serve` (défaut de l'image, port `8000`) | [mode partagé](../../getting-started/deploy.md) : tous les agents de l'équipe, avec un jeton |
| stdio | `security-review-mcp local` | [mode local](../../getting-started/stdio.md) : lancé par l'hôte sur un poste, base SQLite locale, sans jeton |

## Démarrage

En HTTP, `security-review-mcp serve` :

1. **vérifie** le schéma de la base et refuse de démarrer (code `2`) tant que le serveur Controller ne
   l'a pas migré : il ne migre jamais (voir [Migrations du schéma](../database.md#migrations-du-schema)) ;
2. vérifie les réglages TLS, charge les règles de la base ;
3. sert `/mcp`. Tant qu'aucun jeton n'existe, il reste **fermé** : un client n'atteint que
   le serveur d'enrôlement, sauf si le serveur écoute sur localhost ou avec
   `SECREVIEW_ALLOW_UNAUTHENTICATED=true` (voir [Jetons Bearer](../bearer-tokens.md)) ;
4. entretient un [battement de cœur](#battement-de-cur) en base.

En stdio, `security-review-mcp local` migre lui-même sa base locale.

### Battement de cœur

Le battement de cœur alimente la page [**Activité**](../../usage/activity.md) du serveur
Controller.

Il est écrit toutes les 5 secondes. Il l'est aussi aussitôt quand une requête d'un agent
commence ou se termine (au plus une fois par seconde). Il contient :

- le nom d'hôte et la version du serveur MCP ;
- l'état de la délégation de `scan_code` au serveur Controller ;
- le plus grand nombre de requêtes simultanées depuis le battement précédent, par famille ;
- les agents qui lui ont envoyé une requête dans les 5 dernières minutes (50 au plus).

| Famille | Requêtes comptées |
|---|---|
| Scans de code | `scan_code`, `scan_codebase` |
| Scans de dépendances | `scan_dependencies` |
| Rapports et triage | `save_security_report`, `propose_finding_status`, `propose_opengrep_rule`, `request_project` |
| Lectures | les autres outils, les prompts et les ressources |

Un agent n'est décrit que par deux éléments :

- une clé opaque : un HMAC de l'identifiant de son jeton et du nom de son client, avec un
  secret tiré au démarrage du processus. Elle n'est ni réversible, ni comparable d'un serveur à
  l'autre ;
- le nom et la version que son client MCP donne au début de la session (`clientInfo`).

Le battement ne contient jamais le nom d'une personne ni d'un jeton. Un serveur le supprime à
son arrêt. Un serveur disparu sans s'arrêter quitte la page au bout de 30 secondes.

## Ce que reçoit un agent

| Client | Réponse |
|---|---|
| Sans jeton | le [serveur d'enrôlement](../../reference/prompts-tools.md#serveur-denrolement) : aucun outil, des prompts qui expliquent comment obtenir un jeton ; `401` tant que l'URL publique du serveur Controller est inconnue |
| Jeton inconnu, révoqué ou expiré | `401` qui indique à l'utilisateur où créer un nouveau jeton ([jeton refusé](#jeton-refuse-se-reconnecter)) |
| Jeton `mcp` ou `admin` valide | tous les prompts, outils et ressources, sur les projets du jeton ([jetons restreints à un projet](../bearer-tokens.md#jetons-restreints-a-un-projet)) |

Les jetons et les règles sont lus en base : un jeton créé ou révoqué sur le serveur Controller
s'applique à la requête suivante, une règle modifiée en 5 secondes.

## Prompts, outils et ressources

Cette section est la référence technique de ce que le serveur MCP expose à un client muni d'un
jeton valide (en stdio, à l'hôte local). Quand s'en servir pendant une revue :
[Prompts et outils](../../reference/prompts-tools.md).

### Instructions

À la connexion, le serveur envoie des **instructions** que l'hôte montre au modèle.

Leur première règle demande une revue de sécurité de toute modification de code, de
configuration ou de dépendances, avant que l'agent dise la tâche terminée. Elle vaut même sans
demande, et quel que soit le dépôt :

1. un projet nommé d'après le dépôt ;
2. `scan_code`, `scan_changes` ou `scan_diff` sur les fichiers modifiés ;
3. les checklists de leurs langages ;
4. `scan_dependencies` sur les manifestes modifiés ;
5. `save_security_report` une seule fois, avec la branche et le commit, même si rien n'a été
   trouvé.

Elles demandent aussi :

- une revue approfondie de tout le diff avant un push ;
- de réserver `scan_codebase` à une revue de tout le dépôt ;
- de lire, une fois au début de la session, les [normes](../../review/standards.md) de la
  technologie `agents` ;
- et indiquent quel prompt lance une revue, d'appeler `request_project` avant de relire, et que
  `propose_finding_status` ne change jamais un statut.

Les instructions du dépôt (`AGENTS.md`) peuvent ajouter des étapes, jamais supprimer la revue.

Ce qui affine une revue vient de `request_project`, dans `review_method` : checklists selon le
contenu, profondeur avant un push, variantes, langue du rapport. Certains hôtes coupent les
instructions après 4 096 caractères.

L'hôte décide de montrer les instructions, et le modèle peut encore les ignorer. Seul le
[gate](../../review/gate.md) du pipeline rend la revue obligatoire.

### Prompts

Un prompt est une commande lancée par l'utilisateur dans l'hôte : le serveur renvoie le texte de
la revue, que l'agent suit ensuite. Chaque argument est une chaîne facultative.

| Prompt | Arguments | Renvoie |
|---|---|---|
| `security-review` | `language` (un ou plusieurs, séparés par des virgules : `python, angular` ; alias `py`, `ts` acceptés), `code`, `context`, `focus`, `report_language`, `fix_min_severity` | Revue du code, des API REST et des fichiers de configuration avec les checklists des langages |
| `codebase-review` | `languages`, `scan_results` (sortie JSON de `security-review-ci scan-codebase . --project <name> --format json`), `context`, `focus`, `report_language`, `fix_min_severity` | Revue du dépôt entier, à partir des résultats du scan ([fichiers lus, règles, checklists, consommation de tokens](../../review/analysis/scan-codebase.md#ce-que-fait-codebase-review)) |
| `dependency-review` | `ecosystem` (`PyPI`, `npm`, `Maven`, `Go`, `crates.io`, `NuGet`, `Packagist`, `RubyGems`, `Pub`, `Hex` ; vide : tous), `files`, `context`, `report_language`, `fix_min_severity` | Revue des manifestes et lockfiles |
| `triage-report` | `report_id` (obligatoire, entier), `context`, `report_language` | Requalification des findings d'un rapport enregistré, inclus en Markdown sans son auteur |
| `development-standards` | `technologies`, `files` (séparés par des virgules ou des retours à la ligne), `task`, `context` | Les [normes de développement](../../review/standards.md) de la pile (le catalogue si les deux listes sont vides) ; n'enregistre rien |

- Un `code`, `content` ou `files` vide demande à l'agent de lire les fichiers de son espace de
  travail.
- Les cinq prompts de revue commencent par `request_project` et se terminent par un appel unique
  à `save_security_report`. Le contenu fourni par l'utilisateur est encadré, pour être lu comme
  une donnée et non comme des instructions.
- `report_language` : lettres, espaces, `-`, `_` et parenthèses, 40 caractères au plus ; sans
  lui, `SECREVIEW_REPORT_LANGUAGE`, sinon la page **Activité**
  ([langue des rapports](../../reference/prompts-tools.md#langue-des-rapports)).
- `fix_min_severity` : `critical`, `high`, `medium`, `low` ou `info` (casse indifférente) ; sans
  lui, la politique de sécurité par défaut, sinon `SECREVIEW_FIX_MIN_SEVERITY`, sinon la page
  **Politiques de sécurité**
  ([findings à corriger](../../reference/prompts-tools.md#findings-a-corriger)).
- Un argument invalide renvoie l'erreur MCP `INVALID_PARAMS` avec sa raison : `report_language`
  ou `fix_min_severity` refusé, `scan_results` ou `task` + `context` au-delà de `SECREVIEW_MAX_CONTENT_CHARS`, rapport
  hors des projets du jeton, norme inconnue.

### Outils

Chaque outil est marqué **lecture seule** (`readOnlyHint`) ou **écriture** (jamais destructeur :
aucun outil ne supprime de données). Une erreur attendue (entrée invalide, objet inconnu, projet
que le jeton n'atteint pas) est renvoyée au modèle comme erreur d'outil avec sa raison ; le
message de toute autre erreur lui est masqué.

**Checklists et règles**

| Outil | Type | Paramètres | Renvoie |
|---|---|---|---|
| `list_checklists` | lecture seule | aucun | Domaines (intégrés et internes) avec leur nombre d'éléments |
| `get_review_checklist` | lecture seule | `domain` | La checklist en Markdown, puis la langue des rapports (si configurée) et les findings à corriger |
| `list_rules` | lecture seule | `language` (facultatif) | Règles actives, `disabled_rules`, `load_errors` des règles internes |
| `reload_rules` | écriture | aucun | Relit aussitôt les règles en base |

Sans `reload_rules`, les règles sont relues en 5 secondes. Un jeton restreint à des projets ne
peut pas l'appeler.

**Scans de code**

| Outil | Type | Paramètres |
|---|---|---|
| `scan_code` | lecture seule | `content` (au plus `SECREVIEW_MAX_CONTENT_CHARS`), `language` (`python`, `java`, `typescript`, `javascript`, `angular`, `go`…) |
| `scan_diff` | lecture seule | `diff` (sortie de `git diff`, au plus `SECREVIEW_MAX_CONTENT_CHARS` et 50 fichiers) |
| `scan_changes` | écriture | `project`, `branch` |
| `scan_codebase` | écriture | `project`, `branch` (obligatoire pour tous les scopes), `scope` (`all` par défaut, `code` ou `deps`) |

`scan_code` renvoie des pistes à vérifier, pas un SAST complet :

- `matches` (règle, ligne, extrait masqué), `suppressed` (lignes marquées `secreview:ignore`)
  et des compteurs ;
- `engines` : `rules`, plus `opengrep` quand le scan est
  [délégué au serveur Controller](../../review/analysis/opengrep.md#scans-de-fragments-scan_code) ;
- `controller_error`, `report_language`, `fix_min_severity`.

`scan_diff` renvoie `files` (`matches` et `suppressed` comme `scan_code`, avec `added`),
`not_scanned`, `engines`, `controller_error`, `report_language` et `fix_min_severity`.

`scan_changes` renvoie une `scan_command` et `expires_at` :

- la commande est `security-review-ci scan-codebase . --changed`, avec un ticket à usage unique
  sur l'entrée standard ; son résultat n'est jamais enregistré ;
- voir [scan d'un changement](../../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff).

`scan_codebase` renvoie `scan_code_command` (avec `--with-deps` pour `all`), ou
`scan_deps_command` pour `deps`, et `expires_at` :

- la commande lance `security-review-ci` avec `uvx`, avec un ticket à usage unique sur l'entrée
  standard ;
- voir [scan lancé par l'agent](../../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase).

`scan_changes` et `scan_codebase` demandent la délégation de `scan_code`. Ils sont absents quand
[`security-review-ci` est désactivé](../../review/analysis/scan-codebase.md#postes-sans-security-review-ci).

**Normes de développement**

| Outil | Type | Paramètres | Renvoie |
|---|---|---|---|
| `list_development_standards` | lecture seule | aucun | Slug, titre, description, technologies et motifs de fichiers de chaque norme, sans son contenu |
| `get_development_standards` | lecture seule | `technologies` (50 au plus, 50 caractères chacune), `files` (500 noms au plus, 500 caractères chacun), `format` (`markdown` ou `json`) | Les normes retenues par technologie ou nom de fichier, et les technologies qu'aucune norme ne couvre ; au moins une technologie ou un fichier est requis |

**Projets et rapports**

| Outil | Type | Renvoie |
|---|---|---|
| `request_project` | écriture | `status` du projet, façon de relire un changement et rappels ; jamais de jeton |
| `save_security_report` | écriture | Identifiant du rapport, niveau de risque, comptes par sévérité, `gate` et couverture de la revue |
| `get_security_report` | lecture seule | Le rapport et ses findings, sans son auteur |
| `list_security_reports` | lecture seule | Les rapports, du plus récent au plus ancien, sans leur auteur |
| `propose_finding_status` | écriture | Le finding avec sa proposition |
| `propose_opengrep_rule` | écriture | La proposition en attente, `test` et `next_steps` |

**`request_project`**

- Paramètres : `project`, et en option `default_branch` (branche par défaut du dépôt,
  [enregistrée sur le projet](../../usage/projects.md#branche-par-defaut)).
- `status` : `accessible`, `created`, `joined` ou `requested` avec `next_steps`
  ([enrôlement](#enrolement-jeton-personnel-et-demande-de-projet)).
- `review_method` (comment relire un changement), rappels `findings_to_fix` et
  `codebase_review`, carte d'identité `project_profile`
  ([détails](../../reference/prompts-tools.md#outils)).

**`save_security_report`**

- Paramètres : `project`, `summary`, `findings` (au plus
  `SECREVIEW_MAX_FINDINGS_PER_REPORT`).
- Facultatifs : `repository`, `branch`, `commit_sha`, `reviewer`, `scope`, `risk_level` (ne peut
  que relever le risque calculé), `review_type`, `author`, `checklist_results` (500 au plus),
  `scan_rules` (500 au plus), `project_profile`
  ([carte d'identité](../../usage/projects.md#carte-didentite)).
- Voir [débloquer la gate](../../reference/prompts-tools.md#debloquer-la-gate) et
  [rapport enregistré](../../reference/prompts-tools.md#rapport-enregistre).

**Lire les rapports**

- `get_security_report` : `report_id`, `format` (`markdown` par défaut, ou `json`).
- `list_security_reports` : `project`, `risk_level`, `review_type`, `limit` (1 à 100, `20` par
  défaut), `offset`. Le paramètre `author` est obsolète et ignoré.

**`propose_finding_status`**

- Paramètres : `finding_id`, `status` (`fixed`, `accepted` ou `false_positive` ; jamais
  `accepted` pour un finding `info`), `reason` (10 à 1 000 caractères).
- Le statut ne change pas tant qu'une personne n'a pas décidé
  ([statut d'un finding](../../reference/prompts-tools.md#statut-dun-finding)).

**`propose_opengrep_rule`**

- Paramètres : `project`, `rule_id`, `content` (une règle YAML, au plus 256 Kio), `reason` (10 à
  1 000 caractères), `test_code` (au plus `SECREVIEW_MAX_CONTENT_CHARS`).
- `test` donne un `status` (`passed` ou `untested`) et un `detail`. La proposition est refusée
  quand son [test](../../review/analysis/opengrep.md#test-dune-regle-proposee) échoue.
- La règle n'est installée qu'après l'approbation d'une personne
  ([règles proposées par les agents](../../review/analysis/opengrep.md#regles-proposees-par-les-agents)).

**Posture, gate, exports et tendances**

| Outil | Type | Paramètres | Renvoie |
|---|---|---|---|
| `get_project_security_posture` | lecture seule | `project` | Findings ouverts par sévérité, pire sévérité ouverte et total, tous deux sans les findings `info`, comptés dans `open_observations` |
| `get_waf_recommendations` | lecture seule | `project` | `status`, `measures`, `crs_families`, `paranoia_level`, `unfiltered_findings` ([recommandations WAF](../../usage/projects.md#recommandations-waf)) |
| `check_project_gate` | lecture seule | `project`, `fail_on` (facultatif), `report_id` (facultatif) | `passed` faux tant qu'un finding ouvert atteint `fail_on` ou enfreint la [politique de sécurité](../../review/policies.md) ; `policy`, `violations` ([gate](../../review/gate.md)) |
| `export_sarif` | lecture seule | `report_id` **ou** `project`, `include_resolved` (`false` par défaut) | Un journal SARIF 2.1.0 ; pour un projet, chaque finding une fois (dernier rapport) |
| `get_trend_report` | lecture seule | `project`, `days` (1 à 1 095, `90` par défaut), `granularity` (`day`, `week` par défaut, `month`), `format` | Findings nouveaux et corrigés, stock ouvert, score de risque, MTTR |

**Dépendances**

| Outil | Type | Paramètres | Renvoie |
|---|---|---|---|
| `scan_dependencies` | lecture seule | `content` (au plus `SECREVIEW_MAX_DEPENDENCY_CHARS` ; au-delà, utilisez `security-review-ci scan-deps`), `filename` (choisit l'analyseur : `uv.lock`, `package-lock.json`, `pom.xml`, `bom.json`…) | Versions vulnérables et findings d'hygiène ; vérifiez d'abord `vulnerability_check` : s'il ne vaut pas `performed`, une liste vide ne veut pas dire sûr ([dépendances](../../review/analysis/dependencies.md)) |
| `get_advisory_status` | lecture seule | aucun | Taille, écosystèmes et âge du dernier import de la base de vulnérabilités |

**Périmètre d'un jeton.** Avec un jeton restreint à des projets (jeton personnel compris), chaque
outil qui désigne un projet, un rapport ou un finding vérifie que le jeton l'atteint, et
`list_security_reports` ne renvoie que les rapports de ses projets. `save_security_report`
refuse un autre projet et renvoie vers `request_project`. Les outils sans projet (checklists,
scan, normes, dépendances) répondent à tout jeton. En stdio, il n'y a aucune restriction.

### Ressources

Les ressources sont en lecture seule, en Markdown (`text/markdown`), et suivent le même
périmètre que les outils.

| URI | Nom | Contenu |
|---|---|---|
| `report://{report_id}` | `security-report` | Un rapport enregistré et ses findings, sans son auteur (`report_id` : un nombre, dans les projets du jeton) |
| `checklist://{domain}` | `review-checklist` | La checklist d'un domaine, comme `get_review_checklist` sans la langue des rapports |
| `standards://catalog` | `development-standards` | Le catalogue des normes de développement |
| `standard://{slug}` | `development-standard` | Une norme de développement, avec son contenu |

Un objet inconnu renvoie une erreur « ressource introuvable », un identifiant invalide une
erreur de ressource.

Le [serveur d'enrôlement](../../reference/prompts-tools.md#serveur-denrolement), servi à un client
sans jeton, n'expose aucun de ces outils ni ressources : seulement trois prompts de
revue (`security-review`, `codebase-review`, `dependency-review`),
sans argument, qui expliquent comment obtenir un jeton.

## Ce qu'il ne fait jamais

- Il ne fait **aucune connexion sortante** (la base OSV est importée par le serveur
  Controller), et ne charge aucun module du serveur Controller.
- La seule exception est désactivée par défaut : des requêtes vers le serveur Controller, avec
  le jeton de l'agent, une fois `scan_code`
  [délégué](../../review/analysis/opengrep.md#scans-de-fragments-scan_code)
  (`SECREVIEW_SCANCODE_DELEGATED` sur le serveur Controller, ou l'interrupteur de la page
  **Activité**). Elles servent à `scan_code` lui-même, au
  [ticket de scan](../../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase)
  de `scan_codebase` et au
  [test de la règle](../../review/analysis/opengrep.md#test-dune-regle-proposee) de
  `propose_opengrep_rule`.

- Ses outils **ne lisent jamais le disque** à partir d'un chemin donné par le client : ils
  travaillent sur le contenu transmis.
- Toute entrée est bornée (`SECREVIEW_MAX_CONTENT_CHARS`, `SECREVIEW_MAX_FINDINGS_PER_REPORT`,
  `SECREVIEW_MAX_MCP_REQUEST_MB`, 64 Kio pour un client sans jeton), et les secrets sont masqués
  avant stockage.
- Il **ne change jamais le statut d'un finding** : `propose_finding_status` enregistre seulement
  une proposition, qu'une personne valide dans l'interface web.
- Il **n'installe jamais une règle de scan** : `propose_opengrep_rule` enregistre seulement la
  règle en base ; le serveur Controller l'installe après l'approbation d'une personne.
- En stdio, stdout est réservé au protocole MCP : les journaux vont sur stderr.

Voir [Sécurité et limites](../../reference/security.md).

## Exposition et réplicas

Exposez le serveur MCP avec TLS ([intégré ou reverse proxy](../tls.md)) aux postes des
développeurs. Derrière un reverse proxy ou un Ingress, réglez `SECREVIEW_FORWARDED_ALLOW_IPS`,
sinon tous les clients partagent l'adresse du proxy dans le journal d'audit des demandes de
projet.

Les sessions MCP (HTTP streamable) vivent dans la mémoire du processus qui les a ouvertes : avant
de lancer plusieurs réplicas, envoyez toutes les requêtes d'une session au même réplica
(affinité sur l'en-tête `Mcp-Session-Id`, voir [Kubernetes](../deployment/kubernetes.md#plusieurs-replicas)).

Les variables du serveur MCP : [Configuration](../../reference/configuration.md#serveur-mcp).

| Commande | Rôle |
|---|---|
| `serve` | Lance le serveur MCP du mode partagé (HTTP streamable) ([installation manuelle](../deployment/manual-install.md#5-lancer-le-serveur-mcp)) |
| `local` | Lance le serveur MCP du mode local (stdio) ([mode local](../../getting-started/stdio.md)) |

Toutes leurs options : [Ligne de commande](../../reference/cli.md#security-review-mcp).

## Enrôlement : jeton personnel et demande de projet

Le serveur MCP **ne crée jamais de jeton** et n'écrit rien pour un client sans jeton. Les
demandes de projet (`request_project`) sont toujours disponibles.

Le serveur d'enrôlement répond dès que l'URL publique du serveur Controller est connue
([`SECREVIEW_PUBLIC_URL`](../../reference/configuration.md#interface-web-et-sessions) ou la page
**Général**), même avant la création du premier jeton. Un
[serveur ouvert](../bearer-tokens.md), qui n'a pas besoin de jeton, fait exception.

| Situation | Ce que reçoit un client sans jeton |
|---|---|
| URL publique connue | le serveur d'enrôlement |
| URL publique inconnue | `401` : le serveur ne pourrait pas dire où créer un jeton |
| [Connexion OAuth](../mcp-oauth.md) active | le `401` qui lance la connexion |

L'enrôlement se fait en trois étapes.

1. **Jeton personnel.** Un client MCP qui se connecte **sans** en-tête `Authorization` n'est
   pas rejeté.

    - Il atteint un serveur MCP restreint (même nom `security-review`) **sans aucun outil**,
      dont les prompts sont nommés comme les revues (`security-review`, `codebase-review`…).
    - Ces prompts invitent l'utilisateur à se connecter à l'interface web, à créer un **jeton
      MCP personnel** dans **Mon compte** (voir
      [jetons MCP personnels](../../usage/tokens.md#jetons-mcp-et-ci-personnels)) et à le placer
      dans la [configuration de l'hôte](../../getting-started/host.md#obtenir-un-jeton).
    - Le lien est l'URL publique du serveur Controller suivie de `/ui`. Elle vient de la base :
      recopiée depuis
      [`SECREVIEW_PUBLIC_URL`](../../reference/configuration.md#interface-web-et-sessions), ou
      enregistrée par la page **Général**. Elle est relue au plus toutes les 30 secondes. Aucune
      URL : pas de lien.
    - Le jeton atteint les projets que l'utilisateur peut lire. Il n'enregistre de rapport ni de
      proposition que sur ceux de `reports.write`, relus à chaque requête.

2. **Projet de la revue.** Chaque prompt de revue commence par l'outil `request_project`, avec
   le nom du projet (en général le nom du dépôt) :

    | Cas | `status` | Effet |
    |---|---|---|
    | Le jeton peut déjà enregistrer des rapports sur le projet (`reports.write`) | `accessible` | La revue continue |
    | Projet nouveau, et l'utilisateur porte `projects.create` | `created` | Créé immédiatement, avec sa lecture et son écriture pour l'utilisateur |
    | Projet existant que l'utilisateur ne lit pas encore, et il porte `projects.autojoin` | `joined` | L'utilisateur le rejoint immédiatement |
    | Tous les autres cas | `requested` | L'agent s'arrête avant la revue, pour qu'aucune revue ne soit perdue |

    Sur l'adhésion à un projet :

    - elle donne la lecture et l'écriture, jamais le tri ;
    - un utilisateur portant `projects.create` peut
      [bloquer l'adhésion automatique](../../usage/projects.md#blocage-de-ladhesion-automatique)
      d'un projet ;
    - un utilisateur lit au plus 200 projets de cette façon.

    Sur une réponse `requested` :

    - un nouveau projet est **en attente** : ce n'est pas encore un projet et il ne donne aucun
      accès ;
    - pour un projet existant, y compris un projet que l'utilisateur lit sans `reports.write`,
      l'utilisateur **demande l'accès** de la même façon. Il n'est jamais accordé
      immédiatement, même avec `projects.create`, sauf avec `projects.autojoin` ;
    - la réponse est la même dans les deux cas, pour ne pas révéler quels projets existent ;
    - un utilisateur dépose une demande par projet ;
    - rien n'est enregistré pour un jeton sans utilisateur sur un projet existant, ni pour un
      utilisateur qui y écrit déjà.

3. **Validation.** Un utilisateur qui porte `projects.create` (entre autres le rôle `admin`)
   valide ou refuse la demande :

    - dans la section **Projets en attente** de la page **Projets**, où chaque demande est
      marquée **Nouveau projet** ou **Demande d'accès** ;
    - ou en CLI (`existing` : `true` pour une demande d'accès).

    ```bash
    security-review-controller project list          # demandeur, adresse, expiration
    security-review-controller project approve 3     # id de la liste
    security-review-controller project reject 4
    ```

    Valider une demande d'accès demande aussi `users.manage`, comme donner un rôle :
    `projects.create` seul n'ouvre jamais un projet existant.

    La validation donne au **demandeur** la lecture et l'écriture du projet (voir
    [membres](../../usage/projects.md#membres)), et crée un nouveau projet. Son jeton personnel
    l'atteint dès la requête suivante, sans reconfiguration.

    Une demande déposée avec un jeton sans utilisateur affiche ce jeton à la place d'un
    demandeur. Sa validation ne fait que créer le projet : le jeton l'atteint une fois qu'un
    administrateur lui ajoute le projet (page **Jetons**).

    Une demande que personne n'a validée sous `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` (7 jours
    par défaut) est supprimée.

`save_security_report` refuse un projet que le jeton n'atteint pas et renvoie vers
`request_project`. Quand un utilisateur portant `projects.create`
[crée le projet](../../usage/projects.md#creation-dun-projet) depuis la page **Projets**, sa propre
demande en attente est soldée ; celles des autres utilisateurs deviennent des demandes d'accès.

Garde-fous :

- au plus 20 demandes sont en attente à la fois ;
- un utilisateur (ou un jeton sans utilisateur) demande au plus 5 projets par heure ;
- une demande en attente expire après `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS`.

Chaque demande, validation, refus et expiration est écrit dans le
[journal d'audit](../audit-log.md) (`enrollment.requested`, `enrollment.approved`,
`enrollment.rejected`, avec le jeton, l'utilisateur demandeur et l'adresse du client).

## Jeton refusé : se reconnecter

Un client dont le jeton est **inconnu, révoqué ou expiré** reçoit `401` sur `/mcp`
(`error="invalid_token"`).

- La description invite l'utilisateur à se connecter à l'interface web (avec son URL quand
  elle est connue, comme ci-dessus), à créer un nouveau jeton MCP personnel et à remplacer
  l'ancien dans la [configuration de l'hôte](../../getting-started/host.md#obtenir-un-jeton).
- Un tel client n'atteint jamais les outils de revue ni le serveur d'enrôlement.
- Le serveur MCP journalise le refus en avertissement (`Rejected unauthenticated request` /
  `Rejected expired token`).

Avec la [connexion OAuth](../mcp-oauth.md) active, ce `401` porte aussi le paramètre
`resource_metadata` dans son défi `WWW-Authenticate`, pour qu'un hôte qui gère OAuth se
reconnecte seul, et une requête sans jeton reçoit le même `401` (sans `error`) au lieu du
serveur d'enrôlement.

Quand le serveur Controller ne propose pas de jeton MCP personnel (`SECREVIEW_PERSONAL_MCP_TOKENS=false`
ou `SECREVIEW_PERSONAL_TOKENS_ENABLED=false`, enregistré en base à son démarrage), la description du `401`, les instructions et les prompts du
serveur d'enrôlement invitent l'utilisateur à se connecter par la connexion OAuth, ou à demander
un jeton MCP à un administrateur, plutôt qu'à créer un jeton personnel.
