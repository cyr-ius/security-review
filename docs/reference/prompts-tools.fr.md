# Prompts et outils

Cette page liste ce que vous et votre agent pouvez demander au serveur MCP : les prompts, les
outils et le contenu d'un rapport enregistré. Pour savoir quand s'appliquent les règles, les
checklists et les normes, voir
[Fonctionnement d'une revue](../review/index.md). Comportement complet :
[Outils MCP en détail](../advanced/mcp-tools.md).

## Prompts

| Prompt | Usage | Arguments |
|---|---|---|
| `security-review` | Revue de code, d'une API REST ou de fichiers de configuration | `language`, `code`, `context`, `focus`, `branch`, `report_language`, `fix_min_severity` |
| `codebase-review` | Revue du **dépôt complet** ([fonctionnement et coût](../review/analysis/scan-codebase.md#ce-que-fait-codebase-review)) | `languages`, `scan_results`, `context`, `focus`, `branch`, `report_language`, `fix_min_severity` |
| `dependency-review` | Manifestes et lockfiles (supply chain) | `ecosystem`, `files`, `context`, `branch`, `report_language`, `fix_min_severity` |
| `triage-report` | Re-qualifier les findings d'un rapport stocké | `report_id`, `context`, `report_language` |
| `development-standards` | Donne les [normes de développement](../review/standards.md) de votre pile **avant d'écrire du code** | `technologies`, `files`, `task`, `context` |

`language` accepte une ou plusieurs valeurs (`python, angular`), un framework (`django`), ou
`docker`, `yaml`, `gitlab-ci`, `jenkins`, `config`. Langages couverts : Python, Java, Go, C#,
Rust, PHP, Ruby, Kotlin, TypeScript/Node.js et Angular.

**Ce que fait un prompt de revue :**

1. Il appelle `request_project`. L'agent s'arrête quand le projet est seulement demandé.
2. Il relit votre `code` ou votre diff ; quand `code` est vide, les fichiers de votre espace de
   travail.
3. Il se termine par **un** appel à `save_security_report`, même sans finding. La revue n'est pas
   terminée tant que vous n'avez pas l'identifiant du rapport.

Donnez `branch` aux trois prompts de revue : sans elle, l'agent vous la demande et n'enregistre
rien tant qu'il ne l'a pas. `development-standards` n'enregistre rien.

### Langue des rapports

`report_language` fixe la langue de la réponse et des champs rédigés du rapport (`French`, `fr`,
`pt-BR`...). Sans lui, l'agent prend, dans cet ordre :

1. [`SECREVIEW_REPORT_LANGUAGE`](configuration.md#serveur-mcp), quand elle est définie ;
2. la langue choisie dans la page [**Activité**](../usage/activity.md#reglages-des-agents) ;
3. son propre choix, en général la langue de la conversation.

Le code, les chemins, les identifiants de règles, les références CWE / OWASP et les valeurs
fixes (sévérité, catégorie, statut) ne sont pas traduits : la gate, SARIF et les tendances
fonctionnent dans toutes les langues.

### Findings à corriger

`fix_min_severity` dit à l'agent quoi corriger une fois le rapport enregistré : chaque finding
confirmé de cette sévérité ou plus (`high` signifie critiques et hauts), du plus grave au moins
grave.

- Il ajoute un test quand le projet en a.
- Il propose `fixed` pour chacun ; une personne valide toujours.
- Les findings moins graves restent dans le rapport, sauf demande de votre part.

Sans l'argument, la sévérité vient de la
[politique de sécurité](../review/policies.md#findings-a-corriger), sinon de
[vos réglages](../advanced/mcp-tools.md#dou-vient-la-severite). Vous n'avez plus besoin d'écrire
« corrige les findings critiques et hauts » dans chaque `AGENTS.md`.

Quel que soit le réglage, l'agent corrige les **findings critiques et hauts apportés par sa
propre modification**. Vous pouvez toujours demander une revue seule.

#### Débloquer la gate

La [gate de sécurité](../review/gate.md) du projet décide aussi de ce qu'il faut corriger :
toutes les règles de la [politique de sécurité](../review/policies.md) comptent, pas seulement la
sévérité.

- `save_security_report` et `request_project` préviennent l'agent quand la gate est bloquée.
- L'agent corrige ce que sa modification apporte, et propose de corriger le reste. Il ne le fait
  jamais sans votre accord.
- Il débloque la gate **uniquement en corrigeant le code**, puis propose `fixed`.
- La gate reste bloquée tant qu'une personne n'a pas validé.

C'est la gate du projet entier. Pour le verdict d'un changement dans le pipeline, voir
`get_new_code_evaluation`. [Champs renvoyés](../advanced/mcp-tools.md#champs-de-la-gate).

## Outils

Paramètres, champs renvoyés et limites :
[Outils MCP en détail](../advanced/mcp-tools.md).

**Scan**

| Outil | Rôle |
|---|---|
| `scan_code` | Scan rapide par motifs : des pistes à vérifier, pas un SAST complet ; n'enregistre rien |
| `scan_changes` | Commande qui scanne vos fichiers modifiés et leurs voisins ([scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)) |
| `scan_diff` | Scanne la sortie de `git diff`, quand `security-review-ci` ne peut pas s'exécuter |
| `scan_codebase` | Commande qui scanne **tout le dépôt** ; jamais pour un changement ([détails](../advanced/mcp-tools.md#scan_codebase)) |
| `scan_dependencies` | Versions vulnérables et hygiène d'un manifeste, lockfile ou SBOM CycloneDX |
| `get_advisory_status` | Taille et âge de la base de vulnérabilités |

`scan_changes` et `scan_codebase` demandent le serveur HTTP avec la
[délégation de `scan_code`](../review/analysis/opengrep.md#scans-de-fragments-scan_code). Ils sont
absents quand
[`security-review-ci` est désactivé](../review/analysis/scan-codebase.md#postes-sans-security-review-ci).

**Revue et rapport**

| Outil | Rôle |
|---|---|
| `request_project` | Appelé avant une revue : donne l'accès au projet, ou le demande |
| `list_checklists` / `get_review_checklist` | Checklists par domaine ([liste](../review/checklists.md#domaines), [frameworks](../review/checklists.md#frameworks)) |
| `list_development_standards` / `get_development_standards` | [Normes de développement](../review/standards.md), par technologie ou nom de fichier |
| `save_security_report` | **Enregistre le rapport et ses findings** ; renvoie la gate |
| `get_security_report` | Relit un rapport (Markdown ou JSON) |
| `list_security_reports` | Liste les rapports, par projet, niveau de risque ou type de revue |

**Findings et gate**

| Outil | Rôle |
|---|---|
| `propose_finding_status` | **Propose** `fixed`, `accepted` ou `false_positive` ; [ne change jamais le statut](#statut-dun-finding) |
| `decide_finding_status` | **Mode local uniquement** : applique [votre décision](#decision-du-developpeur-en-mode-local) une fois confirmée |
| `propose_opengrep_rule` | **Propose** une [règle](../review/analysis/opengrep.md#regles-proposees-par-les-agents) pour un motif manqué ; une personne l'approuve |
| `get_project_security_posture` | Findings ouverts par sévérité ; les `info` comptés à part |
| `check_project_gate` | Gate du projet entier : réussie ou bloquée, et pourquoi |
| `get_new_code_evaluation` | Verdict du pipeline pour un commit ([gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff)) |
| `get_waf_recommendations` | [Recommandations WAF](../usage/projects.md#recommandations-waf) d'un projet exposé sur Internet |
| `get_trend_report` | Findings nouveaux et corrigés, backlog, score de risque, MTTR |

**Exports et règles**

| Outil | Rôle |
|---|---|
| `export_sarif` | SARIF 2.1.0 d'un rapport ou d'un projet |
| `export_findings_report` | Tous les findings actuels d'un projet en un document Markdown |
| `list_rules` / `reload_rules` | [Règles actives](../review/rules.md), erreurs de chargement, rechargement immédiat |

### Ce qu'atteint votre jeton

Sur le transport HTTP :

- Un [jeton restreint à des projets](../advanced/bearer-tokens.md#jetons-restreints-a-un-projet)
  n'utilise les outils de rapports que sur ceux-ci, et ne peut pas appeler `reload_rules`.
- Un [jeton MCP personnel](../usage/tokens.md#jetons-mcp-et-ci-personnels) atteint les projets de
  son utilisateur. Enregistrer ou proposer demande `reports.write`.
- Pour un autre projet, `request_project` le crée ou le demande.

### Serveur d'enrôlement

Sans jeton, vous atteignez un serveur restreint, du même nom, **sans aucun outil**. Il ne propose
que ces prompts, qui expliquent comment obtenir un jeton :

| Prompt | Ce que vous obtenez |
|---|---|
| `security-review`, `codebase-review`, `dependency-review` | La façon de créer un jeton, à la place d'une revue |

Un jeton inconnu, révoqué ou expiré reçoit plutôt un `401`
([jeton refusé](../advanced/architecture/mcp-server.md#jeton-refuse-se-reconnecter)). Voir
[l'enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet).

## Ressources

- `report://{report_id}` : un rapport enregistré ;
- `checklist://{domain}` : la checklist d'un domaine ;
- `standards://catalog` : le catalogue des [normes de développement](../review/standards.md) ;
- `standard://{slug}` : une norme de développement.

## Agent Skills

Le serveur sert aussi les normes et les checklists comme
[Agent Skills](https://agentskills.io/), pour les hôtes qui les prennent en charge. Ils n'en
chargent une que lorsque la tâche en a besoin :

- `skill://secreview/<slug>-standard/SKILL.md` : une norme de développement ;
- `skill://secreview/<domain>-checklist/SKILL.md` : la checklist d'un domaine
  (`all-languages-checklist` pour `*`).

Cette extension de MCP est en Bêta ; les autres hôtes gardent les prompts, outils et ressources
([détails](../advanced/mcp-tools.md#agent-skills)).

## Rapport enregistré

Un rapport contient ce que votre agent envoie à `save_security_report` :

| Champ | Contenu |
|---|---|
| `project`, `summary` | [Nom du projet](#nom-du-projet) et résumé |
| `findings` | `title`, `severity`, `description` ; en option `cwe`, `owasp`, `file_path`, `line_start`, `line_end`, `evidence`, `recommendation`, `category` |
| `repository`, `branch`, `commit_sha`, `reviewer`, `scope` | Ce qui a été relu |
| `review_type` | [Type de revue](#type-de-revue) |
| `checklist_results`, `scan_rules`, `files_reviewed` | [Couverture de la revue](#couverture-de-la-revue) |
| `review_group` | Venu de `scan_codebase` : lie le rapport à ses scans |
| `review_started_at` | Venu de `request_project` : donne la [durée](#duree-dun-rapport) |

- `category` vaut `code` par défaut. `dependency` (aussi `dependencies`, `deps`, `sca`) range le
  finding sous [**Dépendances (SCA)**](../usage/triage.md#code-et-dependances).
- `author` est inutile : voir [auteur d'un rapport](#auteur-dun-rapport).
- Le **niveau de risque** est la sévérité la plus haute trouvée. `risk_level` peut seulement le
  relever.
- Un finding revu garde sa décision
  ([finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)).
- Chaque champ est borné : [limites](../advanced/mcp-tools.md#limites-des-champs).

### Nom du projet

Rapports, jetons, rôles et gates sont regroupés par nom de projet. Le serveur le **normalise**,
pour que des collègues qui nomment différemment un dépôt atteignent le même projet.

| Nom donné | Projet enregistré |
|---|---|
| `security-review-mcp`, `Security Review MCP`, `security_review_mcp` | `security-review-mcp` |
| `cyr-ius/security-review-mcp`, `https://github.com/cyr-ius/security-review-mcp.git` | `security-review-mcp` |
| `git@github.com:cyr-ius/Security_Review_MCP.git` | `security-review-mcp` |

Seul le nom du dépôt est gardé : deux dépôts de même nom dans des organisations différentes
partagent un projet. Donnez un nom distinct à l'un d'eux.
[Règles exactes](../advanced/mcp-tools.md#normalisation-du-nom-de-projet).

### Type de revue

Il sert à filtrer les rapports dans l'[interface web](../usage/index.md) et dans
`list_security_reports`.

| `review_type` | Fixé par |
|---|---|
| `security-review` | prompt `security-review` |
| `dependency-review` | prompt `dependency-review` |
| `codebase-review` | prompt `codebase-review` |
| `scan-codebase` | `security-review-ci scan-codebase --save` |
| `dependency-scan` | `security-review-ci scan-deps --save` |
| `other` | toute autre revue (manuelle, sans prompt) |

Il est facultatif et ne fait qu'étiqueter le rapport : il n'accorde aucun droit et ne change
aucune gate. Toute autre valeur est refusée.

### Durée d'un rapport

La page du rapport et l'export Markdown indiquent la durée de la revue ou du scan. Pour une revue
par un agent, elle comprend le temps passé à vous attendre : c'est une indication, pas une preuve
([détails](../advanced/mcp-tools.md#duree)).

### Auteur d'un rapport

Vous n'avez pas à le donner : l'auteur est l'utilisateur du jeton personnel qui a enregistré le
rapport. Le rapport garde aussi le libellé du jeton (`submitted_by`).

Seuls les détenteurs de `users.manage` ou `tokens.manage` voient l'auteur. Les outils MCP ne le
renvoient jamais ([détails](../advanced/mcp-tools.md#auteur)).

### Couverture de la revue

L'agent déclare ce qu'il a réellement vérifié, pour que vous distinguiez une revue sans problème
d'une revue qui a sauté la checklist.

| Champ | Contenu |
|---|---|
| `checklist_results` | Chaque point parcouru : `ok`, `issue`, `not_applicable` ou `not_verifiable` |
| `scan_rules` | Identifiant de règle de chaque piste d'un scan, confirmée ou écartée |
| `files_reviewed` | Chaque fichier lu par l'agent (prompt `codebase-review`) |

- Les points sautés sont enregistrés en `not_covered`.
- C'est **ce que l'agent dit avoir fait**, pas une preuve.
- La page du rapport et l'export Markdown l'affichent. Les scans CLI n'en déclarent pas.

[Contrôles du serveur et limites](../advanced/mcp-tools.md#controles-de-la-couverture).

### Statut d'un finding

Un finding est `open` à son enregistrement. **Un agent ne le ferme jamais** : un commentaire dans
le code relu pourrait sinon l'amener à écarter ses propres findings et à débloquer la
[gate](../review/gate.md)
([injection de prompt](security.md#securite-du-serveur-lui-meme)).

1. L'agent appelle `propose_finding_status` avec un motif. Rien ne change encore.
2. Une personne qui a `findings.triage` l'applique ou la rejette dans
   l'[interface web](../usage/triage.md).

`accepted` et `false_positive` exigent un motif, un approbateur (l'utilisateur connecté) et une
date d'expiration ; après cette date, le finding est de nouveau ouvert. En HTTP, aucun outil MCP
ne change un statut, quel que soit le rôle du jeton, `admin` compris.

#### Décision du développeur en mode local

En [mode local (stdio)](../getting-started/stdio.md), il n'y a pas d'interface web.

1. Dites votre décision à l'agent, par exemple *« la ligne 12 de app/db.py est un faux positif,
   la requête est paramétrée »*.
2. L'agent appelle `decide_finding_status`.
3. L'hôte vous demande de confirmer. Rien ne change sans votre confirmation.

Un hôte qui ne peut pas demander reçoit une erreur : l'agent ne peut que proposer.
[Détails](../advanced/mcp-tools.md#decision-en-mode-local).

!!! info "Masquage des secrets"
    Les mots de passe, jetons, clés et identifiants dans les URL présents dans `summary`,
    `description`, `evidence` et `recommendation` sont masqués avant stockage. Les niveaux de
    permission (`read`, `write`, `none`, comme dans `id-token: write`) sont conservés. C'est un
    filet de sécurité : l'agent ne doit pas recopier de secrets.

    Sont masqués : `SECRET_KEY`, clés AWS, jetons GitHub, GitLab, Slack, Google, Stripe et npm,
    JWT, clés privées.
