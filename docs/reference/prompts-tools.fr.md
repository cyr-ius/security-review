# Prompts et outils

Pour comprendre quand s'appliquent les règles, les checklists et les normes, et comment écrire
le fichier `AGENTS.md` d'un projet, voir [Fonctionnement d'une revue](../review/index.md).

## Prompts

| Prompt | Usage | Arguments |
|---|---|---|
| `security-review` | Revue générale de code Python, Java, Go, C#, Rust, PHP, Ruby, Kotlin, TypeScript/Node.js ou Angular, d'API REST et de fichiers de configuration (`language` : un ou plusieurs langages, par exemple `python, angular`, un framework comme `django`, ou `docker`, `yaml`, `gitlab-ci`, `jenkins`, `config`) | `language`, `code`, `context`, `focus`, `branch`, `report_language`, `fix_min_severity` |
| `codebase-review` | Revue du **dépôt complet** (pas seulement un diff) ; [fonctionnement et coût](../review/analysis/scan-codebase.md#ce-que-fait-codebase-review) | `languages`, `scan_results`, `context`, `focus`, `branch`, `report_language`, `fix_min_severity` |
| `dependency-review` | Manifestes et lockfiles (supply chain) | `ecosystem`, `files`, `context`, `branch`, `report_language`, `fix_min_severity` |
| `triage-report` | Re-qualifier les findings d'un rapport stocké | `report_id`, `context`, `report_language` |
| `development-standards` | Donne à l'assistant les [normes de développement](../review/standards.md) de sa pile **avant d'écrire du code** | `technologies`, `files`, `task`, `context` |

Si `code` est vide, le prompt demande à l'agent de relire les fichiers de son espace de travail.
Chaque prompt de revue commence par appeler `request_project` (l'agent s'arrête quand le projet
est seulement demandé) et se termine par l'instruction d'appeler `save_security_report` une
seule fois. Le dépôt du rapport est **obligatoire** : la revue n'est pas terminée tant que
l'outil n'a pas renvoyé l'identifiant du rapport, même sans finding. Pour chaque prompt de
`dependency-review` et `codebase-review`), passez `branch` ; si cet argument est omis, le prompt
demande la branche à l'utilisateur et ne doit pas enregistrer le rapport avant qu'elle soit
disponible. La branche fournie est utilisée pour le rapport et, pour un scan de dépendances,
pour `scan_codebase`. L'agent ne devine aucune métadonnée et ne réutilise pas celles d'un
autre checkout. Votre `AGENTS.md` n'a donc pas à le rappeler.
`development-standards` n'enregistre rien.

`security-review` choisit le scan d'après ce que vous donnez dans `code` : `scan_code` pour du
code, `scan_diff` pour un diff ; quand il est vide, l'agent relit le changement de son dépôt de
travail avec `scan_code` (un seul fichier, de `SECREVIEW_SCAN_CODE_MAX_LINES` lignes au plus) ou
`scan_changes`, sinon `scan_diff`
([scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)).

Pour chaque problème confirmé de sévérité moyenne ou plus, `security-review` et `codebase-review`
demandent à l'agent de chercher ses **variantes** dans tout le dépôt (le même appel dangereux, le
même contrôle absent) et de lire chaque occurrence avant de la signaler, une vingtaine au plus par
problème. Dans `security-review`, une variante hors du changement est un finding séparé dont la
description commence par « Outside the reviewed change » (dans la langue du rapport), pour ne pas
la croire introduite par le changement ; l'agent propose sa correction au lieu de la faire.

`security-review` demande aussi, pour chaque endpoint HTTP exposé par le code, qui peut
l'appeler, comment la propriété de l'objet est vérifiée, quels champs sont acceptés et renvoyés
et quelles limites s'appliquent (OWASP API Security Top 10). Avec un `language` de
configuration, il ajoute la checklist `config`, et `cicd` quand les fichiers ressemblent à un
pipeline.

Chaque prompt de revue intègre les checklists de son domaine (selon les langages pour
`security-review` et `codebase-review`, alias comme `py` ou `ts` acceptés) et les checklists
`*` (tous les langages) et `company`, puis nomme les autres checklists disponibles, domaines internes compris, que l'agent
récupère avec `get_review_checklist` quand elles s'appliquent
([détails](../review/checklists.md#checklists-des-prompts-de-revue)).

Quand le code, le diff ou l'espace de travail contient des fichiers de dépendances (manifestes,
appeler `scan_dependencies` par l'agent sur chaque fichier complet et parcourir la checklist
`dependencies`, intégrée quand le code cite un tel fichier. Pour une revue des seules
dépendances, utilisez `dependency-review`.

### Langue des rapports

`report_language` fixe la langue de la réponse de l'agent et des champs rédigés du rapport
enregistré (résumé, périmètre, titres, descriptions, recommandations), par exemple `French`,
`fr` ou `pt-BR`. Sans cet argument, le prompt reprend
[`SECREVIEW_REPORT_LANGUAGE`](configuration.md#serveur-mcp) quand elle est définie, sinon la
langue choisie par un administrateur dans la page [**Activité**](../usage/activity.md#reglages-des-agents)
de l'interface web ; si aucune n'est définie, l'agent choisit (en général la langue de la
conversation).

Un agent qui fait la revue **sans prompt**, avec les seuls outils (cas courant : un prompt MCP
est une commande lancée par l'utilisateur, l'agent ne peut pas l'appeler lui-même), reçoit la
même langue configurée (variable, sinon page **Activité**) dans les résultats de
`get_review_checklist` (section « Report language ») et de `scan_code` (champ
`report_language`, `null` si l'agent choisit).

Le code, les extraits, les chemins, les identifiants de règles, les références CWE / OWASP et
les valeurs fixes attendues par les outils (sévérité, catégorie, statut) restent inchangés :
le gate, l'export SARIF et les tendances fonctionnent quelle que soit la langue.

La valeur n'accepte que des lettres, espaces, `-`, `_` et parenthèses (40 caractères au plus),
pour qu'elle ne puisse pas transporter d'instructions ; sinon le prompt est refusé.

### Findings à corriger

`fix_min_severity` indique à l'agent les findings à corriger dans le code une fois le rapport
enregistré : chaque finding confirmé de cette sévérité ou plus (`critical`, `high`, `medium`,
`low` ou `info` ; `high` signifie critiques et hauts), du plus grave au moins grave, avec un test
quand le projet en a, puis un `propose_finding_status` au statut `fixed` pour chacun (une
personne le valide toujours). Les findings moins graves restent dans le rapport sans changement
du code, sauf demande de l'utilisateur. Sans cet argument, la sévérité vient de la [politique de sécurité](../review/policies.md#findings-a-corriger) :
celle du projet pour `request_project`, celle de la politique par défaut pour les prompts,
`get_review_checklist` et `scan_code`, qui ne connaissent pas le projet. Sans politique, c'est
[`SECREVIEW_FIX_MIN_SEVERITY`](configuration.md#serveur-mcp) quand elle est définie, sinon la
sévérité choisie dans la page [**Politiques de sécurité**](../usage/index.md#pages) pour les
projets sans politique. Cela remplace une règle comme « corrige les findings critiques et hauts »
écrite dans le `AGENTS.md` de chaque dépôt.

Comme pour la langue, un agent qui fait la revue sans prompt reçoit la sévérité configurée dans
les résultats de `get_review_checklist` (section « Findings to fix ») et de `scan_code` (champ
`fix_min_severity`, `null` sans sévérité). Toute autre valeur est refusée. Ces outils donnent
toujours la sévérité configurée : pendant une revue lancée avec un prompt, la section « Findings
to fix » du prompt prévaut, y compris une sévérité donnée par l'argument `fix_min_severity`.

Quelle que soit la sévérité, et même si aucune n'est définie, l'agent corrige les **findings
critiques et hauts apportés par sa propre modification** : les limites d'une politique tolèrent
l'existant, pas de nouvelles failles. Le développeur peut toujours demander une revue seule.

#### Débloquer la gate

La [gate de sécurité](../review/gate.md) du projet décide de ce qu'il faut corriger en plus :
toutes les règles de la [politique de sécurité](../review/policies.md) comptent (limites, délais,
catégories, CWE et règles bloquées, findings à corriger), pas seulement la sévérité. Sans sévérité
à corriger, un finding qui respecte les limites de la politique reste dans le rapport.

- `save_security_report` renvoie `gate` : `passed`, `policy`, `violations` (les règles enfreintes)
  et les findings bloquants encore à corriger (`total`, `by_severity`, `finding_ids` : les 50 plus
  graves). Quand elle est bloquée, ses `next_steps` demandent à l'agent de corriger les findings
  apportés par sa modification, et de proposer au développeur de corriger les autres.
- `request_project`, appelé avant chaque revue, renvoie les mêmes champs dans `findings_to_fix`
  quand la gate est déjà bloquée : l'agent prévient le développeur et propose de les corriger une
  fois la tâche en cours terminée, jamais sans son accord.

L'agent débloque la gate **uniquement en corrigeant le code** : il a pour consigne de ne jamais
baisser une sévérité ni proposer `accepted` ou `false_positive` dans ce but. Il propose ensuite
`fixed`, et une personne valide. D'ici là, la gate reste bloquée : ces findings sont comptés dans
`proposed`, et l'agent s'arrête là. C'est la gate du projet entier ; pour le verdict d'une
modification dans le pipeline, voir `get_new_code_evaluation`.

## Outils

| Outil | Rôle |
|---|---|
| `list_checklists` / `get_review_checklist` | Checklists par domaine : `python`, `java`, `angular`, `node`, `go`, `csharp`, `rust`, `php`, `ruby`, `kotlin`, `terraform`, `api`, `auth`, `internet-exposed`, `llm`, `privacy`, `config`, `cicd`, `dependencies`, les [frameworks](../review/checklists.md#frameworks) (`django`, `spring`, `nextjs`...) et domaines internes ; la réponse pour un langage nomme les checklists de ses frameworks ; un langage du scan qui n'est pas un domaine donne les checklists de ses domaines (`typescript` ou `ts` : `angular` et `node`) |
| `scan_code` | Scan rapide par motifs ligne par ligne (pistes à vérifier, **pas** un SAST complet ; les flux de données sont suivis par OpenGrep lors d'un scan du dépôt, ou par `scan_code` quand il est [délégué au serveur Controller](../review/analysis/opengrep.md#scans-de-fragments-scan_code)). Extraits masqués, caractères invisibles affichés en `<U+XXXX>`. N'enregistre rien : la revue se termine par `save_security_report`, une seule fois pour tous les fichiers, même sans piste |
| `scan_changes` | Donne à l'agent la commande qui scanne le changement en cours de revue : les fichiers modifiés et les plus proches autour d'eux, pour suivre les données entre fichiers ; jamais enregistré ; serveur MCP HTTP avec la délégation de `scan_code` uniquement ([scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)) ; absent quand [`security-review-ci` est désactivé](../review/analysis/scan-codebase.md#postes-sans-security-review-ci) |
| `scan_diff` | Scanne la sortie de `git diff` en un seul appel, quand `security-review-ci` ne peut pas s'exécuter : pistes avec les numéros de ligne des fichiers, `added` sur les lignes ajoutées ([scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)) |
| `scan_codebase` | Réservé à une revue de tout le dépôt ou de toutes ses dépendances, jamais pour un changement. Donne à l'agent la commande qui fait scanner **tout le dépôt** par le serveur Controller (`security-review-ci` lancé avec `uvx`, ticket à usage unique), sans que l'agent lise les fichiers ni que le développeur crée de jeton `ci` ; `branch` est obligatoire pour tous les scopes et est ajouté à la commande renvoyée, qui scanne le code et les dépendances (`--with-deps`) ; `scope` `code` ne donne que le scan du code, `deps` ne donne que le scan des dépendances (prompt `dependency-review`) ; son `review_group` lie les rapports des scans et de la revue ; l'agent n'ajoute `--commit` que sur un arbre de travail propre, car le scan d'un arbre modifié est enregistré comme [non exact](../advanced/architecture/ci.md#snapshots-exacts) ; serveur MCP HTTP avec la délégation de `scan_code` uniquement ([scan lancé par l'agent](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase)) ; absent quand [`security-review-ci` est désactivé](../review/analysis/scan-codebase.md#postes-sans-security-review-ci) |
| `save_security_report` | **Enregistre le rapport et ses findings en base** ; renvoie aussi `gate`, la gate de sécurité du projet après ce rapport et la manière de la [débloquer](#debloquer-la-gate), et `codebase_review`, comme `request_project`, tant qu'une [revue complète du code](../usage/projects.md#revue-complete-du-code) reste due. Son argument facultatif `project_profile` remplit la [carte d'identité](../usage/projects.md#carte-didentite) du projet : `description`, `kinds`, `exposure`, `urls`, `authentication`, `sensitive_data`, `protections`, et `evidence` (un chemin de fichier, avec une ligne facultative, par champ) ; `profile_ignored` nomme les champs non enregistrés, car seule une personne réduit une exposition |
| `get_security_report` | Relit un rapport (Markdown par défaut, ou JSON) |
| `list_security_reports` | Liste filtrable par projet / niveau de risque / type de revue, avec pagination |
| `propose_finding_status` | **Propose** `fixed`, `accepted` ou `false_positive` avec un motif ; ne change jamais le statut ([statut d'un finding](#statut-dun-finding)) |
| `decide_finding_status` | **Mode local (stdio) uniquement** : applique une décision de triage énoncée par le développeur dans la conversation, une fois qu'il l'a confirmée dans l'hôte ([décision du développeur en mode local](#decision-du-developpeur-en-mode-local)) |
| `propose_opengrep_rule` | **Propose** une [règle OpenGrep](../review/analysis/opengrep.md#regles-proposees-par-les-agents) pour un motif vulnérable que le scan n'a pas relevé ; d'abord [testée sur son code de test](../review/analysis/opengrep.md#test-dune-regle-proposee), installée seulement après l'approbation d'une personne |
| `get_project_security_posture` | Findings ouverts par sévérité, observations `info` comptées à part (utile comme garde-fou CI) |
| `get_waf_recommendations` | [Recommandations WAF](../usage/projects.md#recommandations-waf) d'un projet exposé sur Internet : `status` (`recommended`, `not_exposed`, `no_http`, `unknown`), `measures`, `crs_families` de l'OWASP Core Rule Set qui filtrent les attaques sur les findings ouverts, `paranoia_level` et `unfiltered_findings` |
| `check_project_gate` | Gate du **projet entier**, findings existants compris : `passed` est faux tant qu'un finding **ouvert** atteint le seuil facultatif `fail_on` ou enfreint la [politique de sécurité](../review/policies.md) du projet ; renvoie `policy` et `violations`. Pour le verdict d'un changement, utilisez `get_new_code_evaluation` |
| `get_new_code_evaluation` | Dernière évaluation New Code de la [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff) pour une `branch` et son `head_commit` (SHA complet) : le verdict appliqué par le pipeline et la classification de chaque finding ouvert (`new`, `existing`, `indeterminate`) avec sa raison ; si elle a bloqué, l'agent corrige d'abord les findings `new` et `indeterminate` (les `existing` ne viennent pas du changement) ; un finding de dépendance (`kind` `dependency`) nomme aussi son paquet, sa version, son avis et les versions de la base ; erreur s'il n'y a pas d'évaluation |
| `export_sarif` | Export SARIF 2.1.0 d'un rapport ou d'un projet |
| `export_findings_report` | Findings actuels d'un projet en un document Markdown (`detail` : `compact` par défaut, une ligne par finding, ou `full`), affiché au développeur ou écrit par l'agent dans `SECURITY_REPORT.md` ([rapport des findings](../getting-started/stdio.md#rapport-des-findings-security_reportmd)) |
| `get_trend_report` | Tendance d'un projet : nouveaux / corrigés, backlog, score de risque, MTTR |
| `scan_dependencies` | Analyse d'un manifeste, d'un lockfile ou d'un SBOM CycloneDX : versions vulnérables + hygiène |
| `get_advisory_status` | Taille et âge de la base de vulnérabilités |
| `request_project` | Appelé avant une revue avec `project` et, facultativement, `default_branch` : `accessible` quand le jeton peut y enregistrer des rapports, `created` pour un nouveau projet quand l'utilisateur porte `projects.create` (il en devient membre), `joined` pour un projet existant que l'utilisateur ne lit pas encore quand il porte `projects.autojoin` (il le lit et y écrit), sinon `requested` avec `next_steps` (un administrateur valide le projet, ce qui en donne l'accès à l'utilisateur) ; jamais de jeton ([enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)) ; avec un projet que le jeton atteint, `review_method` (ce qui complète les instructions du serveur pour relire un changement : checklists selon le contenu, profondeur avant un push, variantes, rapport, corrections ; la méthode d'un prompt de revue l'emporte), `review_started_at` (début de la revue, à passer à `save_security_report`), `scan_code_max_lines` ([taille du seul fichier](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff) à scanner avec `scan_code`), `findings_to_fix` (`policy`, `violations`, `total`, `by_severity`, `finding_ids`, `proposed`, `next_steps`) quand des findings ouverts [bloquent la gate de sécurité](#debloquer-la-gate), et `codebase_review` (`reasons`, `last_review_at`, `default_branch`, `next_steps`) quand une [revue complète du code](../usage/projects.md#revue-complete-du-code) est attendue : `next_steps` demande à l'agent de la lancer sur la [branche par défaut](../usage/projects.md#branche-par-defaut), extraite et à jour avec son remote ; aussi `project_profile` (`values`, `confirmed`, `next_steps`), la [carte d'identité](../usage/projects.md#carte-didentite) du projet, sans sa référence interne ni sa description, et ce que l'agent doit compléter. `default_branch` est la branche par défaut du dépôt telle que git la donne (`git symbolic-ref --short refs/remotes/origin/HEAD`, un `origin/` initial est retiré), et non la branche en cours de revue ; elle est enregistrée sur un projet que le jeton atteint, sauf si une personne en a fixé une autre. Un nom invalide fait échouer l'outil (lettres, chiffres, `.`, `_`, `-`, `/`, commençant par une lettre ou un chiffre, sans `..`, 200 caractères au plus) |
| `list_development_standards` / `get_development_standards` | [Normes de développement](../review/standards.md) : catalogue, puis normes à appliquer pour des technologies ou des noms de fichiers |
| `list_rules` / `reload_rules` | Règles actives ([par défaut et personnalisées](../review/rules.md), stockées en base), erreurs de chargement, rechargement immédiat |

Sur le transport HTTP, un jeton restreint ne peut utiliser les outils de rapports que sur ses
projets autorisés ; `reload_rules` lui est refusé (voir
[jetons restreints à un projet](../advanced/bearer-tokens.md#jetons-restreints-a-un-projet)).
Un jeton associé à plusieurs projets peut utiliser les outils de rapports sur chacun d'eux. Un
[jeton MCP personnel](../usage/tokens.md#jetons-mcp-et-ci-personnels) atteint les projets de son
utilisateur, et `save_security_report`, `propose_finding_status` et `propose_opengrep_rule` seulement ceux où
l'utilisateur porte `reports.write` : pour un autre projet, `request_project` le crée ou le
demande.

### Serveur d'enrôlement

Sur le transport HTTP, un client qui se connecte **sans jeton** atteint un serveur restreint, du
même nom, **sans aucun outil**, qui n'expose que (un jeton inconnu, révoqué ou expiré reçoit
plutôt un `401`, voir [jeton refusé](../advanced/architecture/mcp-server.md#jeton-refuse-se-reconnecter)) :

| Élément | Rôle |
|---|---|

Les instructions qu'il envoie à la connexion, affichées par l'hôte, donnent les mêmes étapes et
l'adresse de l'interface web, tirée de l'URL enregistrée par le serveur Controller (sa
`SECREVIEW_PUBLIC_URL`, ou la page
[Général](../usage/index.md#pages)) ; sans elle, aucun lien n'est donné.

Voir [l'enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet).

## Ressources

- `report://{report_id}` : un rapport enregistré ;
- `checklist://{domain}` : la checklist d'un domaine ;
- `standards://catalog` : le catalogue des [normes de développement](../review/standards.md) ;
- `standard://{slug}` : une norme de développement.

## Agent Skills

Le serveur MCP sert aussi les normes de développement actives et les checklists comme
[Agent Skills](https://agentskills.io/), avec l'extension Skills de MCP (SEP-2640,
`io.modelcontextprotocol/skills`). Un hôte qui la prend en charge les liste (`skills/list`) et
n'en charge une que lorsque la tâche en a besoin :

- `skill://secreview/<slug>-standard/SKILL.md` : une norme de développement ;
- `skill://secreview/<domain>-checklist/SKILL.md` : la checklist d'un domaine
  (`all-languages-checklist` pour `*`).

Chaque skill est un seul `SKILL.md`, construit depuis la base à chaque requête : son empreinte
SHA-256 change quand un administrateur modifie la norme ou la checklist, et l'hôte peut demander
à l'utilisateur d'approuver le nouveau contenu. Un slug ou un domaine qui ne donne pas de nom de
skill valide (64 caractères au plus), ou le même nom qu'un autre, est ignoré. Le serveur
d'enrôlement ne sert aucun skill. L'extension est en Bêta et son API dans le SDK est provisoire :
les hôtes qui ne la prennent pas en charge gardent les prompts, outils et ressources ci-dessus.

## Rapport enregistré

`save_security_report` reçoit :

- `project` (normalisé, voir [nom du projet](#nom-du-projet)), `summary` ;
- une liste de `findings` : `title`, `severity`, `description`, et optionnellement `cwe`,
  `owasp`, `file_path`, `line_start`, `line_end`, `evidence`, `recommendation`, `category`
  (`code` par défaut ; `dependency` pour une dépendance vulnérable ou mal déclarée, que le
  serveur enregistre aussi pour `dependencies`, `deps` ou `sca`, et qui range le finding sous
  [**Dépendances (SCA)**](../usage/triage.md#code-et-dependances)) ;
- `repository`, `branch`, `commit_sha`, `reviewer`, `scope` ;
- `review_type` : le type de revue, indiqué par chaque prompt de revue (voir ci-dessous) ;
- `author` : inutile, le serveur prend l'utilisateur d'un jeton personnel (voir
  [auteur d'un rapport](#auteur-dun-rapport)) ;
- `checklist_results` et `scan_rules` : la couverture de la revue (voir
  [couverture de la revue](#couverture-de-la-revue)) ;
- `review_group` : celui renvoyé par `scan_codebase`, qui lie le rapport aux rapports de
  ses scans (voir
  [scan lancé par l'agent](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase)) ;
- `files_reviewed` : les fichiers lus par l'agent (voir
  [couverture de la revue](#couverture-de-la-revue)) ;
- `review_started_at` : celui renvoyé par `request_project`, à partir duquel le serveur calcule la
  [durée de la revue](#duree-dun-rapport).

Un finding qui confirme une piste d'un scan (`scan_code`, `scan_changes`, `scan_diff`...) garde le `rule_id` et le `title` de la piste
(les prompts de revue et les instructions du serveur le demandent) : un finding de code est
identifié par sa règle, son fichier et son titre, si bien que le rapport et les scans du pipeline
nomment alors le même problème de la même façon. Une décision de triage s'y reporte, et la
[gate d'une pull request](../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement)
ne le compte pas comme nouveau quand la branche cible l'a déjà.

Chaque champ est borné : `repository` (500 caractères), `branch` (200), `commit_sha` (64),
`reviewer` (200), et chaque texte (`summary`, `scope`, et `description`, `evidence` et
`recommendation` d'un finding) à `SECREVIEW_MAX_CONTENT_CHARS` ; une valeur plus longue fait
refuser le rapport.

Le **niveau de risque** du rapport est calculé (sévérité maximale des findings). Le paramètre
`risk_level` peut seulement le relever, jamais le baisser.

Un finding déjà signalé par un rapport précédent du projet le remplace et garde la décision
prise sur lui ; signalé avec une sévérité plus faible, il garde la sévérité du rapport
précédent ; encore accepté ou marqué comme faux positif, il ne compte ni dans le niveau de
risque ni dans `findings_by_severity`. Le résultat donne `recurring_findings`,
`carried_decisions`, `kept_severities` et `dismissed_findings` (voir
[finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)).

### Nom du projet

Rapports, jetons, rôles et gates sont regroupés par nom de projet. Le serveur **normalise**
chaque nom de projet qu'il reçoit (outils MCP, API REST, client de pipeline, CLI), pour que les
membres d'une équipe qui nomment différemment le même dépôt atteignent le même projet :

- le nom est mis en minuscules (après normalisation Unicode NFKC) ;
- une URL de remote git ou un chemin ne garde que son dernier segment, sans `.git` ;
- toute suite de caractères autres que lettres et chiffres (espaces, points, soulignés, tirets,
  ponctuation) devient un seul `-`, retiré aux deux extrémités.

| Nom donné | Projet enregistré |
|---|---|
| `security-review-mcp`, `Security Review MCP`, `security_review_mcp` | `security-review-mcp` |
| `cyr-ius/security-review-mcp`, `https://github.com/cyr-ius/security-review-mcp.git` | `security-review-mcp` |
| `git@github.com:cyr-ius/Security_Review_MCP.git` | `security-review-mcp` |

Un nom sans lettre ni chiffre, ou de plus de 200 caractères une fois normalisé, est refusé.
Comme seul le nom du dépôt est gardé, deux dépôts de même nom dans des organisations ou groupes
différents partagent un projet : donnez un nom distinct à l'un d'eux.

### Type de revue

Chaque prompt de revue indique au modèle le `review_type` à transmettre : les rapports et leurs
findings se distinguent et se filtrent ainsi dans l'[interface web](../usage/index.md) et dans
`list_security_reports` :

| `review_type` | Fixé par |
|---|---|
| `security-review` | prompt `security-review` |
| `dependency-review` | prompt `dependency-review` |
| `codebase-review` | prompt `codebase-review` |
| `scan-codebase` | `security-review-ci scan-codebase --save` |
| `dependency-scan` | `security-review-ci scan-deps --save`, `security-review-mcp scan-deps --save` |
| `other` | toute autre revue (manuelle, sans prompt) |

Le champ est facultatif : un rapport enregistré sans lui n'a pas de type. Toute autre valeur est
refusée. Le type est déclaré par le client : il étiquette et filtre les rapports, il n'accorde
jamais de droit et ne change pas une gate.

### Durée d'un rapport

La page du rapport et l'export Markdown indiquent la durée de la revue ou du scan
(`duration_ms` dans le JSON) :

- **scan de code ou de dépendances** (`security-review-ci`) : mesurée par le serveur Controller, du
  début de l'analyse au rapport ; l'envoi des fichiers n'est pas compris ;
- **revue par un agent** : de l'appel à `request_project` à l'appel à `save_security_report`,
  attentes du développeur comprises. L'agent renvoie l'heure de début qu'il a reçue : la valeur est
  une indication, pas une preuve.

La durée est absente quand elle est inconnue : rapports enregistrés avant cette fonction ou avec
`security-review-ci report`, agent qui n'a pas passé `review_started_at`. Un début dans le futur ou
vieux de plus de 24 heures est ignoré, avec un avertissement ; le rapport est tout de même
enregistré.

### Auteur d'un rapport

L'auteur d'un rapport est l'utilisateur du jeton qui l'a enregistré : l'agent et la CLI n'ont
pas à le préciser. Chaque rapport porte deux champs :

| Champ | Rempli par | Valeur |
|---|---|---|
| `author` | le serveur | Nom de l'utilisateur web propriétaire du jeton personnel (`mcp` ou `ci`) qui a enregistré le rapport, quelle que soit la valeur passée par le client. Seulement pour un jeton sans utilisateur (jeton créé par un administrateur), c'est la valeur déclarée par le client (`author` de `save_security_report`, `--author` des scans CLI), s'il y en a une ; les prompts de revue demandent à l'agent de ne pas la passer. |
| `submitted_by` | le serveur | Libellé du jeton Bearer qui a enregistré le rapport (vide en stdio et avec la CLI). Le client ne peut pas le modifier. |

`author` fait au plus 200 caractères : lettres, chiffres, espaces et `. @ _ + - ' ,` uniquement
(ni Markdown ni HTML, car il est recopié dans l'export Markdown) ; une valeur vide n'est pas
enregistrée. Avec un jeton personnel, il est **authentifié** ; déclaré par le client d'un jeton sans
utilisateur, il ne l'est pas et indique seulement à qui s'adresser. Il sert à filtrer les
rapports dans l'[interface web](../usage/index.md) ; `submitted_by` indique quel jeton a
réellement envoyé le rapport. Seul qui détient `users.manage` ou `tokens.manage` voit
l'`author`, dans l'interface web et l'API REST ; les autres voient le libellé du jeton. Une fois
enregistré, les outils, ressources et prompts MCP ne le renvoient jamais (`author` vaut `null`
dans `list_security_reports` et `get_security_report`, et n'apparaît pas dans le Markdown), et
l'argument `author` de `list_security_reports` est ignoré.

### Couverture de la revue

Les prompts de revue demandent à l'agent de déclarer ce qu'il a réellement vérifié, pour
qu'une personne distingue une revue sans problème d'une revue qui a sauté la checklist :

| Champ | Contenu |
|---|---|
| `checklist_results` | Chaque point de checklist parcouru, avec son résultat : `ok` (vérifié, rien trouvé), `issue` (signalé par un finding), `not_applicable`, `not_verifiable` (le code relu ne suffisait pas pour en juger) |
| `scan_rules` | L'identifiant de règle de chaque piste renvoyée par un scan (`scan_code`, `scan_changes`, `scan_diff`...), confirmée ou écartée : une règle interne (`PY-004`, sans tenir compte de la casse) ou une règle OpenGrep telle que `scan_code` la renvoie (`OPENGREP:<id>`, l'identifiant garde sa casse) |
| `files_reviewed` | Le chemin de chaque fichier que l'agent a réellement lu, relatif à la racine du dépôt (prompt `codebase-review`) |

Le serveur les contrôle avec les règles et checklists actives quand il enregistre le rapport :

- un point de checklist ou une règle inconnus ne sont **pas enregistrés** et sont cités dans les
  `warnings` de la réponse ; le rapport n'est jamais refusé pour cela ;
- l'intitulé et le domaine de chaque point viennent du serveur, pas de l'agent ;
- chaque point d'un domaine de checklist utilisé par la revue mais non déclaré est enregistré en
  `not_covered`, et listé dans `coverage.not_covered` de la réponse ;
- un `rule_id` de finding qui ressemble à un identifiant de règle ou de checklist (`PY-004`,
  `ACME-CL-01`) sans correspondre à aucun reçoit un avertissement ; les identifiants d'avis
  (`GHSA-...`, `CVE-...`) ne sont pas contrôlés ;
- un rapport sans aucun résultat de checklist reçoit un avertissement : sa couverture est
  inconnue ;
- avec un `review_group` dont le scan du code est enregistré, les fichiers avec des pistes de ce
  scan que l'agent n'a ni déclarés dans `files_reviewed` ni cités dans un finding sont
  enregistrés comme **pistes non lues** : la réponse donne leur nombre et les premiers
  (`unreviewed_leads`), avec un avertissement. Les chemins sont comparés sans `./` en tête et
  avec `/` comme séparateur.

Au plus 500 résultats de checklist, 500 règles et 5 000 fichiers lus par rapport. Pour une revue
du code complet, la page du rapport affiche aussi les compteurs des scans liés (fichiers scannés,
avec des pistes, non scannés), les fichiers lus et les pistes non lues, dans des listes
dépliables ; `get_security_report` laisse ces listes hors de son JSON et le Markdown donne leurs
nombres. La couverture est **déclarée par
l'agent** : elle montre ce que l'agent dit avoir fait, pas une preuve ; une règle de `scan_rules`
citée par aucun finding est une piste que l'agent a écartée. Les scans CLI ne déclarent pas de
couverture. La page du rapport dans l'[interface web](../usage/index.md) et l'export Markdown
l'affichent.

### Statut d'un finding

Un finding est `open` à son enregistrement. **Un agent ne le ferme jamais** : le code relu est
une entrée non fiable, et une injection de prompt dans un commentaire pourrait sinon amener
l'agent à neutraliser ses propres findings et à débloquer la [gate](../review/gate.md). Le serveur rend
aussi visible le texte caché dans ce qu'il renvoie à l'agent et signale les instructions
injectées ([injection de prompt](security.md#securite-du-serveur-lui-meme)).

- `propose_finding_status` enregistre une **proposition** (`fixed`, `accepted` ou
  `false_positive`) avec le motif de l'agent (10 à 1000 caractères, secrets masqués) et le label
  de son jeton. Le statut, la posture et la gate ne changent pas. Une nouvelle proposition
  remplace la précédente. Elle est écrite dans le [journal d'audit](../usage/audit-metrics.md),
  comme la décision qui suit.
  Un finding `info` est une observation, pas un risque : `accepted` est refusé pour lui (une
  erreur, comme avec `decide_finding_status`). Seule une personne le marque `acknowledged`
  (lu) : un agent ne peut pas le proposer.
- Une personne qui a la permission `findings.triage` sur le projet l'applique ou la rejette dans
  l'[interface web](../usage/triage.md). `accepted` et `false_positive`
  exigent un motif, un approbateur (l'utilisateur connecté) et une date d'expiration ; à partir
  de cette date, le finding est de nouveau compté comme ouvert.

C'est vrai pour tous les rôles de jeton, `admin` compris : en HTTP, le serveur MCP n'a aucun
outil qui change un statut.

#### Décision du développeur en mode local

En [mode local (stdio)](../getting-started/stdio.md), il n'y a pas d'interface web, mais le
développeur est devant l'hôte. Quand il énonce une décision dans la conversation (*« la
ligne 12 de app/db.py est un faux positif, la requête est paramétrée »*), l'agent appelle
`decide_finding_status` avec les findings, le statut (`fixed`, `accepted`, `false_positive`, ou
`acknowledged` pour un finding `info`),
le motif et, pour accepter un risque, la date d'expiration donnée par le développeur (50
findings au plus à la fois). Le statut ne change pas encore : le serveur demande au développeur
de confirmer par l'hôte (**elicitation** MCP), avec un message qui liste les findings, le
statut, le motif et la date d'expiration.

- La réponse vient du développeur par l'hôte, pas du modèle : une injection de prompt peut
  amener l'agent à appeler l'outil, pas à confirmer la décision.
- Refus ou annulation : rien ne change (`applied: false`). Un hôte sans elicitation reçoit une
  erreur et rien ne change : utilisez `propose_finding_status`.
- Confirmation : la décision suit les mêmes règles que dans l'interface web (motif et date
  d'expiration d'une acceptation), l'approbateur est `local:<utilisateur du poste>` et la
  décision est écrite dans le journal d'audit.

L'outil n'est enregistré que par `security-review-mcp local` (et `serve --transport stdio`) :
en HTTP, il n'existe pas et les décisions restent dans l'interface web.

!!! info "Masquage des secrets"
    Les secrets présents dans `summary`, `description`, `evidence` et `recommendation`
    (mots de passe, tokens, `SECRET_KEY`, clés AWS, jetons GitHub, GitLab, Slack, Google, Stripe
    et npm, JWT, clés privées, identifiants dans les URL) sont masqués
    avant stockage. Les niveaux de permission (`read`, `write`, `none`, comme dans
    `id-token: write` de GitHub Actions) ne sont pas des secrets et sont conservés. C'est un
    filet de sécurité : l'agent doit aussi éviter de les recopier.
