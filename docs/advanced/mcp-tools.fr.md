# Outils MCP en détail

Cette page détaille le comportement des prompts et des outils du serveur MCP. Pour l'usage
quotidien, voir [Prompts et outils](../reference/prompts-tools.md). Les paramètres de chaque outil
sont listés dans [Serveur MCP](architecture/mcp-server.md#prompts-outils-et-ressources).

## Prompts de revue

### Quel scan lance `security-review`

| Ce que vous donnez dans `code` | Scan |
|---|---|
| Du code | `scan_code` |
| Un diff | `scan_diff` |
| Rien | Le changement du dépôt de travail, voir ci-dessous |

Avec un `code` vide, l'agent relit le changement de son dépôt de travail :

- avec `scan_code` pour un seul fichier, de `SECREVIEW_SCAN_CODE_MAX_LINES` lignes au plus ;
- sinon avec `scan_changes`, sinon avec `scan_diff`.

Voir [scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff).

### Branche de la revue

La `branch` fournie est utilisée pour le rapport et, pour un scan de dépendances, pour
`scan_codebase`. L'agent ne la devine pas et ne réutilise pas les métadonnées d'un autre
checkout.

### Variantes d'un problème confirmé

Pour chaque problème confirmé de sévérité moyenne ou plus, `security-review` et `codebase-review`
demandent à l'agent :

- de chercher ses **variantes** dans tout le dépôt (même appel dangereux, même contrôle absent) ;
- de lire chaque occurrence avant de la signaler, une vingtaine au plus par problème.

Dans `security-review`, une variante hors du changement est un finding séparé :

- sa description commence par « Outside the reviewed change », dans la langue du rapport, pour
  qu'on ne la croie pas introduite par le changement ;
- l'agent propose sa correction au lieu de la faire.

### Endpoints HTTP et configuration

Pour chaque endpoint HTTP exposé par le code, `security-review` demande (OWASP API Security
Top 10) :

- qui peut l'appeler ;
- comment la propriété de l'objet est vérifiée ;
- quels champs sont acceptés et renvoyés ;
- quelles limites s'appliquent.

Avec un `language` de configuration, il ajoute la checklist `config`, et `cicd` quand les
fichiers ressemblent à un pipeline.

### Checklists et fichiers de dépendances

Chaque prompt de revue intègre :

- les checklists de son domaine (selon les langages pour `security-review` et `codebase-review`,
  alias comme `py` ou `ts` acceptés) ;
- les checklists `*` (tous les langages) et `company`.

Il nomme ensuite les autres checklists disponibles, domaines internes compris. L'agent récupère
celles qui s'appliquent avec `get_review_checklist`
([détails](../review/checklists.md#checklists-des-prompts-de-revue)).

Quand le code, le diff ou l'espace de travail contient des fichiers de dépendances (manifestes,
lockfiles, SBOM), l'agent doit :

- appeler `scan_dependencies` sur chaque fichier complet ;
- parcourir la checklist `dependencies`, intégrée quand le code cite un tel fichier.

## Langue des rapports et findings à corriger

### Sans prompt

Un agent fait souvent la revue avec les seuls outils : un prompt MCP est une commande lancée par
l'utilisateur, l'agent ne peut pas l'appeler lui-même. Il reçoit quand même les valeurs
configurées :

| Réglage | Dans `get_review_checklist` | Dans `scan_code` |
|---|---|---|
| Langue des rapports (variable, sinon page **Activité**) | Section « Report language » | Champ `report_language`, `null` si l'agent choisit |
| Findings à corriger | Section « Findings to fix » | Champ `fix_min_severity`, `null` sans sévérité |

Ces outils donnent toujours la sévérité configurée. Pendant une revue lancée avec un prompt, la
section « Findings to fix » du prompt prévaut, y compris une sévérité donnée par l'argument
`fix_min_severity`.

### Valeurs acceptées

- `report_language` : lettres, espaces, `-`, `_` et parenthèses seulement, 40 caractères au plus,
  pour qu'elle ne puisse pas transporter d'instructions. Sinon le prompt est refusé.
- `fix_min_severity` : `critical`, `high`, `medium`, `low` ou `info`. Toute autre valeur est
  refusée.

### D'où vient la sévérité

Sans l'argument `fix_min_severity`, dans cet ordre :

1. La [politique de sécurité](../review/policies.md#findings-a-corriger) : celle du projet pour
   `request_project`, celle de la politique par défaut pour les prompts, `get_review_checklist` et
   `scan_code`, qui ne connaissent pas le projet.
2. Sans politique, [`SECREVIEW_FIX_MIN_SEVERITY`](../reference/configuration.md#serveur-mcp) quand
   elle est définie.
3. Sinon la sévérité choisie dans la page [**Politiques de sécurité**](../usage/index.md#pages)
   pour les projets sans politique.

### Champs de la gate

- `save_security_report` renvoie `gate` : `passed`, `policy`, `violations` (les règles
  enfreintes) et les findings bloquants encore à corriger (`total`, `by_severity`,
  `finding_ids` : les 50 plus graves). Quand elle est bloquée, ses `next_steps` demandent à
  l'agent de corriger les findings apportés par sa modification, et de proposer au développeur de
  corriger les autres.
- `request_project` renvoie les mêmes champs dans `findings_to_fix` quand la gate est déjà
  bloquée. L'agent prévient le développeur et propose de les corriger une fois la tâche en cours
  terminée, jamais sans son accord.
- Pour débloquer la gate, l'agent a pour consigne de ne jamais baisser une sévérité ni proposer
  `accepted` ou `false_positive`. Les corrections proposées sont comptées dans `proposed`, et la
  gate reste bloquée tant qu'une personne n'a pas validé.

## Outils de scan

### `scan_code`

- Scan rapide par motifs, ligne par ligne : des pistes à vérifier, **pas** un SAST complet.
- Les flux de données sont suivis par OpenGrep lors d'un scan du dépôt, ou par `scan_code` quand
  il est [délégué au serveur Controller](../review/analysis/opengrep.md#scans-de-fragments-scan_code).
- Les extraits sont masqués, les caractères invisibles affichés en `<U+XXXX>`.
- N'enregistre rien : la revue se termine par `save_security_report`, une seule fois pour tous
  les fichiers, même sans piste.

### `scan_changes` et `scan_diff`

| Outil | Ce qu'il fait |
|---|---|
| `scan_changes` | Donne la commande qui scanne les fichiers modifiés et les plus proches autour d'eux, pour suivre les données entre fichiers ; jamais enregistré |
| `scan_diff` | Scanne la sortie de `git diff` en un appel, quand `security-review-ci` ne peut pas s'exécuter |

- `scan_diff` renvoie des pistes avec les numéros de ligne des fichiers, et `added` sur les
  lignes ajoutées par le changement.
- `scan_changes` n'existe que sur le serveur MCP HTTP avec la délégation de `scan_code`. Il est
  absent quand [`security-review-ci` est désactivé](../review/analysis/scan-codebase.md#postes-sans-security-review-ci).
- Voir [scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff).

### `scan_codebase`

Réservé à une revue de tout le dépôt ou de toutes ses dépendances, jamais pour un changement. Il
donne à l'agent la commande qui fait scanner tout le dépôt par le serveur Controller :
`security-review-ci`, lancé avec `uvx` et un ticket à usage unique. L'agent ne lit pas les
fichiers et le développeur ne crée pas de jeton `ci`.

- `branch` est obligatoire pour tous les scopes, et ajouté à la commande renvoyée.
- Par défaut, la commande scanne le code et les dépendances (`--with-deps`).
- `scope` `code` ne donne que le scan du code, `deps` que le scan des dépendances (prompt
  `dependency-review`).
- Son `review_group` lie les rapports des scans et de la revue.
- L'agent n'ajoute `--commit` que sur un arbre de travail propre : le scan d'un arbre modifié est
  enregistré comme [non exact](architecture/ci.md#snapshots-exacts).
- Il n'existe que sur le serveur MCP HTTP avec la délégation de `scan_code`, et est absent quand
  [`security-review-ci` est désactivé](../review/analysis/scan-codebase.md#postes-sans-security-review-ci).

Voir [scan lancé par l'agent](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase).

## Outils de rapport, de projet et de gate

### `save_security_report`

Il enregistre le rapport et ses findings, et renvoie :

- `gate`, la gate de sécurité du projet après ce rapport
  ([la débloquer](../reference/prompts-tools.md#debloquer-la-gate)) ;
- `codebase_review`, comme `request_project`, tant qu'une
  [revue complète du code](../usage/projects.md#revue-complete-du-code) reste due.

Son argument facultatif `project_profile` remplit la
[carte d'identité](../usage/projects.md#carte-didentite) : `description`, `kinds`, `exposure`,
`urls`, `authentication`, `sensitive_data`, `protections`, et `evidence` (un chemin de fichier,
avec une ligne facultative, par champ). `profile_ignored` nomme les champs non enregistrés, car
seule une personne réduit une exposition.

### `request_project`

Appelé avant une revue avec `project` et, facultativement, `default_branch`. Il ne renvoie jamais
de jeton.

| Statut | Quand |
|---|---|
| `accessible` | Le jeton peut enregistrer des rapports sur le projet |
| `created` | Nouveau projet et l'utilisateur porte `projects.create` ; il en devient membre |
| `joined` | Projet existant que l'utilisateur ne lit pas encore, avec `projects.autojoin` ; il le lit et y écrit |
| `requested` | Sinon, avec `next_steps` |

Un projet `requested` doit être validé par un administrateur, ce qui en donne l'accès à
l'utilisateur
([enrôlement](architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)).

Avec un projet que le jeton atteint, il renvoie aussi :

| Champ | Contenu |
|---|---|
| `review_method` | Ce qui complète les instructions du serveur pour relire un changement |
| `review_started_at` | Début de la revue, à passer à `save_security_report` |
| `scan_code_max_lines` | [Taille du seul fichier](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff) à scanner avec `scan_code` |
| `findings_to_fix` | Quand des findings ouverts [bloquent la gate](#champs-de-la-gate) : `policy`, `violations`, `total`, `by_severity`, `finding_ids`, `proposed`, `next_steps` |
| `codebase_review` | Quand une revue complète est attendue : `reasons`, `last_review_at`, `default_branch`, `next_steps` |
| `project_profile` | Carte d'identité (`values`, `confirmed`, `next_steps`) |

- `review_method` couvre : checklists selon le contenu, profondeur avant un push, variantes,
  rapport, corrections. La méthode d'un prompt de revue l'emporte.
- Les `next_steps` de `codebase_review` demandent à l'agent de lancer la
  [revue complète](../usage/projects.md#revue-complete-du-code) sur la
  [branche par défaut](../usage/projects.md#branche-par-defaut), extraite et à jour avec son
  remote.
- `project_profile` omet la référence interne et la description du projet. Ses `next_steps`
  disent ce que l'agent doit compléter.

#### `default_branch`

C'est la branche par défaut du dépôt telle que git la donne, et non la branche en cours de revue :

```bash
git symbolic-ref --short refs/remotes/origin/HEAD   # a leading "origin/" is removed
```

- Elle est enregistrée sur un projet que le jeton atteint, sauf si une personne en a fixé une
  autre.
- Accepté : lettres, chiffres, `.`, `_`, `-`, `/`, commençant par une lettre ou un chiffre, sans
  `..`, 200 caractères au plus. Un nom invalide fait échouer l'outil.

### Outils de gate et d'export

| Outil | À savoir |
|---|---|
| `check_project_gate` | Gate du **projet entier**, findings existants compris ; renvoie `policy` et `violations` |
| `get_new_code_evaluation` | Dernière évaluation New Code pour une `branch` et son `head_commit` (SHA complet) |
| `export_findings_report` | `detail` : `compact` (par défaut, une ligne par finding) ou `full` |
| `get_waf_recommendations` | Voir les champs ci-dessous |

- `check_project_gate` : `passed` est faux tant qu'un finding **ouvert** atteint le seuil
  facultatif `fail_on` ou enfreint la [politique de sécurité](../review/policies.md). Pour le
  verdict d'un changement, utilisez `get_new_code_evaluation`.
- `get_new_code_evaluation` donne le verdict appliqué par le pipeline
  ([gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff)) et classe chaque
  finding ouvert en `new`, `existing` ou `indeterminate`, avec sa raison. Une erreur signifie
  qu'il n'y a pas d'évaluation.
- Quand cette gate a bloqué, l'agent corrige d'abord les findings `new` et `indeterminate` (les
  `existing` ne viennent pas du changement). Un finding de dépendance (`kind` `dependency`) nomme
  aussi son paquet, sa version, son avis et les versions de la base.
- `export_findings_report` est affiché au développeur, ou écrit par l'agent dans
  `SECURITY_REPORT.md` ([rapport des findings](../getting-started/stdio.md#rapport-des-findings-security_reportmd)).
- [`get_waf_recommendations`](../usage/projects.md#recommandations-waf) renvoie `status`
  (`recommended`, `not_exposed`, `no_http`, `unknown`), `measures`, `crs_families` (familles de
  l'OWASP Core Rule Set qui filtrent les attaques sur les findings ouverts), `paranoia_level` et
  `unfiltered_findings`.

## Rapport enregistré

### Limites des champs

| Champ | Limite |
|---|---|
| `repository` | 500 caractères |
| `branch`, `reviewer` | 200 caractères |
| `commit_sha` | 64 caractères |
| `summary`, `scope`, et `description`, `evidence`, `recommendation` d'un finding | `SECREVIEW_MAX_CONTENT_CHARS` chacun |

Une valeur plus longue fait refuser le rapport.

### Findings qui confirment une piste

Un finding qui confirme une piste d'un scan (`scan_code`, `scan_changes`, `scan_diff`...) garde le
`rule_id` et le `title` de la piste : les prompts de revue et les instructions du serveur le
demandent.

Un finding de code est identifié par sa règle, son fichier et son titre. Ainsi :

- le rapport et les scans du pipeline nomment le même problème de la même façon ;
- une décision de triage s'y reporte ;
- la [gate d'une pull request](../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement)
  ne le compte pas comme nouveau quand la branche cible l'a déjà.

### Findings signalés de nouveau

Un finding déjà signalé par un rapport précédent du projet le remplace et garde sa décision.

- Signalé avec une sévérité plus faible, il garde la sévérité du rapport précédent.
- Encore accepté ou marqué comme faux positif, il ne compte ni dans le niveau de risque ni dans
  `findings_by_severity`.
- Le résultat donne `recurring_findings`, `carried_decisions`, `kept_severities` et
  `dismissed_findings` ([finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)).

### Normalisation du nom de projet

Le serveur normalise chaque nom de projet qu'il reçoit (outils MCP, API REST, client de
pipeline, CLI) :

1. Normalisation Unicode NFKC, puis mise en minuscules.
2. Une URL de remote git ou un chemin ne garde que son dernier segment, sans `.git`.
3. Toute suite de caractères autres que lettres et chiffres (espaces, points, soulignés, tirets,
   ponctuation) devient un seul `-`, retiré aux deux extrémités.

Un nom sans lettre ni chiffre, ou de plus de 200 caractères une fois normalisé, est refusé.

### Durée

La durée est `duration_ms` dans le JSON.

| Rapport | Mesure |
|---|---|
| Scan de code ou de dépendances (`security-review-ci`) | Par le serveur Controller, du début de l'analyse au rapport ; l'envoi des fichiers n'est pas compris |
| Revue par un agent | De `request_project` à `save_security_report`, attentes du développeur comprises |

- L'agent renvoie l'heure de début qu'il a reçue : la valeur est une indication, pas une preuve.
- Elle est absente quand elle est inconnue : rapports enregistrés avant cette fonction ou avec
  `security-review-ci report`, ou agent qui n'a pas passé `review_started_at`.
- Un début dans le futur ou vieux de plus de 24 heures est ignoré, avec un avertissement ; le
  rapport est tout de même enregistré.

### Auteur

| Champ | Rempli par | Valeur |
|---|---|---|
| `author` | le serveur | Propriétaire du jeton personnel qui a enregistré le rapport |
| `submitted_by` | le serveur | Libellé du jeton Bearer qui a enregistré le rapport |

- `author` est le nom de l'utilisateur web propriétaire du jeton personnel (`mcp` ou `ci`),
  quelle que soit la valeur passée par le client.
- Seulement pour un jeton sans utilisateur (créé par un administrateur), c'est la valeur déclarée
  par le client (`author` de `save_security_report`, `--author` des scans CLI), s'il y en a une.
  Les prompts de revue demandent à l'agent de ne pas la passer.
- `submitted_by` est vide en stdio et avec la CLI. Le client ne peut pas le modifier.
- `author` fait au plus 200 caractères : lettres, chiffres, espaces et `. @ _ + - ' ,`
  uniquement (ni Markdown ni HTML, car il est recopié dans l'export Markdown). Une valeur vide
  n'est pas enregistrée.
- Avec un jeton personnel, il est **authentifié**. Déclaré par le client d'un jeton sans
  utilisateur, il ne l'est pas et indique seulement à qui s'adresser.
- Seul qui détient `users.manage` ou `tokens.manage` voit l'`author`, dans l'interface web et
  l'API REST ; les autres voient le libellé du jeton.
- Une fois enregistré, les outils, ressources et prompts MCP ne le renvoient jamais : `author`
  vaut `null` dans `list_security_reports` et `get_security_report`, et n'apparaît pas dans le
  Markdown.
- L'argument `author` de `list_security_reports` est ignoré.

### Contrôles de la couverture

Le serveur contrôle la couverture déclarée avec les règles et checklists actives :

- un point de checklist ou une règle inconnus ne sont **pas enregistrés** et sont cités dans les
  `warnings` de la réponse ; le rapport n'est jamais refusé pour cela ;
- dans `scan_rules`, une règle interne (`PY-004`) ne tient pas compte de la casse ; une règle
  OpenGrep s'écrit comme `scan_code` la renvoie (`OPENGREP:<id>`, l'identifiant garde sa casse) ;
- l'intitulé et le domaine de chaque point viennent du serveur, pas de l'agent ;
- chaque point d'un domaine de checklist utilisé par la revue mais non déclaré est enregistré en
  `not_covered`, et listé dans `coverage.not_covered` de la réponse ;
- un `rule_id` de finding qui ressemble à un identifiant de règle ou de checklist (`PY-004`,
  `ACME-CL-01`) sans correspondre à aucun reçoit un avertissement ; les identifiants d'avis
  (`GHSA-...`, `CVE-...`) ne sont pas contrôlés ;
- un rapport sans aucun résultat de checklist reçoit un avertissement : sa couverture est
  inconnue.

**Pistes non lues.** Avec un `review_group` dont le scan du code est enregistré, un fichier avec
des pistes de ce scan que l'agent n'a ni déclaré dans `files_reviewed` ni cité dans un finding est
enregistré comme non lu.

La réponse donne leur nombre et les premiers (`unreviewed_leads`), avec
un avertissement. Les chemins sont comparés sans `./` en tête et avec `/` comme séparateur.

Au plus 500 résultats de checklist, 500 règles et 5 000 fichiers lus par rapport.

**Où la voir.** Pour une revue du code complet, la page du rapport affiche aussi les compteurs
des scans liés (fichiers scannés, avec des pistes, non scannés), les fichiers lus et les pistes
non lues, dans des listes dépliables. `get_security_report` laisse ces listes hors de son JSON ;
le Markdown donne leurs nombres.

La couverture est **déclarée par l'agent** : elle montre ce que l'agent dit avoir fait, pas une
preuve. Une règle de `scan_rules` citée par aucun finding est une piste que l'agent a écartée.
Les scans CLI ne déclarent pas de couverture.

## Statut d'un finding

### Propositions

`propose_finding_status` enregistre une proposition (`fixed`, `accepted` ou `false_positive`)
avec :

- le motif de l'agent (10 à 1000 caractères, secrets masqués) ;
- le libellé de son jeton.

Le statut, la posture et la gate ne changent pas. Une nouvelle proposition remplace la
précédente. Elle est écrite dans le [journal d'audit](../usage/audit-metrics.md), comme la
décision qui suit.

Un finding `info` est une observation, pas un risque : `accepted` est refusé pour lui (une
erreur, comme avec `decide_finding_status`). Seule une personne le marque `acknowledged` (lu) :
un agent ne peut pas le proposer.

### Décision en mode local

`decide_finding_status` reçoit les findings (50 au plus à la fois), le statut (`fixed`,
`accepted`, `false_positive`, ou `acknowledged` pour un finding `info`), le motif et, pour
accepter un risque, la date d'expiration donnée par le développeur.

Le statut ne change pas encore. Le serveur demande au développeur de confirmer par l'hôte
(**elicitation** MCP), avec un message qui liste les findings, le statut, le motif et la date
d'expiration.

- La réponse vient du développeur par l'hôte, pas du modèle : une injection de prompt peut amener
  l'agent à appeler l'outil, pas à confirmer la décision.
- Refus ou annulation : rien ne change (`applied: false`).
- Un hôte sans elicitation reçoit une erreur et rien ne change : utilisez
  `propose_finding_status`.
- Confirmation : mêmes règles que dans l'interface web (motif et date d'expiration d'une
  acceptation). L'approbateur est `local:<utilisateur du poste>` et la décision est écrite dans
  le journal d'audit.

L'outil n'est enregistré que par `security-review-mcp local` (et `serve --transport stdio`). En
HTTP, il n'existe pas.

## Agent Skills

Le serveur MCP sert les normes de développement actives et les checklists comme
[Agent Skills](https://agentskills.io/), avec l'extension Skills de MCP (SEP-2640,
`io.modelcontextprotocol/skills`).

- Un hôte qui prend en charge l'extension les liste (`skills/list`) et n'en charge une que
  lorsque la tâche en a besoin.
- Chaque skill est un seul `SKILL.md`, construit depuis la base à chaque requête.
- Son empreinte SHA-256 change quand un administrateur modifie la norme ou la checklist ; l'hôte
  peut demander à l'utilisateur d'approuver le nouveau contenu.
- Un slug ou un domaine qui ne donne pas de nom de skill valide (64 caractères au plus), ou le
  même nom qu'un autre, est ignoré.
- Le serveur d'enrôlement ne sert aucun skill.
- L'extension est en Bêta et son API dans le SDK est provisoire : les hôtes qui ne la prennent
  pas en charge gardent les prompts, outils et ressources.

## Instructions du serveur d'enrôlement

Les instructions que le [serveur d'enrôlement](../reference/prompts-tools.md#serveur-denrolement)
envoie à la connexion, affichées par l'hôte, donnent les étapes pour obtenir un jeton et l'adresse
de l'interface web. L'adresse vient de l'URL enregistrée par le serveur Controller (sa
`SECREVIEW_PUBLIC_URL`, ou la page [Général](../usage/index.md#pages)). Sans elle, aucun lien
n'est donné.
