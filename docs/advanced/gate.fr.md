# Gate en détail

Cette page donne le comportement exact de la [gate CI/CD](../review/gate.md) : sa réponse, le
classement des findings et les cas limites.

## Format de la réponse

La même réponse vient de `GET /api/v1/ci/gate`, `GET /api/v1/ide/gate` et de l'outil MCP
`check_project_gate`. `security-review-ci gate` l'affiche en JSON sur sa sortie standard.

| Champ | Contenu |
|---|---|
| `passed` | Verdict |
| `branch` | Branche jugée, null si elle n'est pas donnée |
| `new_since` | Cible de la pull request, null si elle n'est pas donnée |
| `fail_on` | Seuil donné par l'appelant, null s'il n'est pas donné |
| `policy` | `{id, name}`, ou null sans politique |
| `review_required` | Une [revue de l'agent](#regles-de-la-revue-de-lagent) était exigée |
| `review_report_id` | Revue trouvée, null sinon |
| `violations` | Une entrée par règle enfreinte |

Chaque violation contient :

- `rule` : `fail_on`, `max_open`, `max_age`, `blocked_category`, `blocked_cwe`, `blocked_rule` ou
  [`incomplete_scan`](../review/policies.md#scans-de-code-incomplets) ;
- `dimension` : `code`, `dependencies` ou null ;
- `severity`, `limit`, `value`, `count` ;
- `message`, lisible.

### Sortie de la commande

Quand la gate échoue, les motifs vont sur la sortie d'erreur, pour que le journal de la CI les
affiche. `scan-codebase` et `scan-deps`, jugés par la même politique, affichent le même verdict
sur leur sortie standard, ou `RESULT: OK`.

Une gate New Code bloquée par un scan du dépôt manquant ou incomplet, sans aucune violation, nomme
le commit à scanner (`the head commit <sha> has no complete codebase scan`).

### Décisions qui expirent

`expiring_soon` compte les findings acceptés ou faux positifs, au seuil ou au-dessus, qui expirent
dans les `expiry_warning_days` (14) jours. La commande affiche un avertissement sur la sortie
d'erreur, sans changer son code de sortie.

Une décision est reprise sur le même problème signalé par un rapport ultérieur
([finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)). La gate de ce
rapport ne bloque pas dessus, pas plus que le code de sortie de `scan-codebase` et `scan-deps`,
avec ou sans `--save`, jusqu'à l'expiration de la décision.

## Nouveaux findings seulement

`--new-only` sans `--diff-aware` compare les empreintes.

**Branches**

- La branche est `--branch`, sinon la branche source de la pull request lue dans les variables de
  la CI/CD (comme pour `scan-codebase`), sinon la branche extraite par git.
- La cible est `--base-branch`, sinon lue dans les variables de la pull request :
  `GITHUB_BASE_REF`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `CHANGE_TARGET` (Jenkins),
  `SYSTEM_PULLREQUEST_TARGETBRANCH` (Azure Pipelines), `BITBUCKET_PR_DESTINATION_BRANCH`.
- La commande indique sur la sortie d'erreur où elle a lu chacune.

**Ce qui est nouveau**

- Un finding est nouveau quand un rapport de la branche contient son problème, et qu'aucun rapport
  de la branche cible ni rapport sans branche ne le contient.
- Les problèmes sont comparés par leur empreinte
  ([finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)).
- La politique et `--fail-on` ne s'appliquent qu'à ces findings.

**Cas limites**

- Sans cible, ou sur la cible elle-même, la gate juge toute la branche, comme `--branch`.
- Sans rapport sur la branche cible, tous les findings de la pull request comptent comme nouveaux.
- `--base-branch` exige `--new-only`. `--report-id` ne se combine ni avec `--branch` ni avec
  `--new-only` (code `2`).

## Gate New Code tenant compte du diff

`gate --new-only --diff-aware` compare les scans enregistrés du merge-base et de la tête extraite.
Sans scan du merge-base, elle utilise
l'[ancêtre scanné le plus proche](architecture/ci.md#gate-new-code-tenant-compte-du-diff).

### Snapshots exigés

Le serveur Controller doit détenir un rapport `scan-codebase --save` complet pour les deux commits
exacts, avec les métadonnées de branche et de commit correspondantes. Cela ne suffit **pas** :

- un rapport absent ;
- un rapport qui a ignoré un fichier du diff, cité dans `skipped_changed_files` (un fichier ignoré
  hors du diff ne compte pas) ;
- un rapport que le client a marqué non exact
  ([snapshots exacts](architecture/ci.md#snapshots-exacts)).

Les snapshots absents ou incomplets bloquent à eux seuls.

Les deux snapshots doivent utiliser les mêmes motifs `--exclude`. Sinon, un finding d'un
répertoire exclu d'un seul côté paraîtrait nouveau ou corrigé : tous les findings sont alors
indéterminés (`exclusions_mismatch`) et la gate bloque.

### Classement des findings de code

La gate utilise les lignes modifiées et, pour un chemin source→sink, toutes les localisations
enregistrées par OpenGrep (`source`, `intermediate`, `sink`), même dans plusieurs fichiers.

| Cas | Classement |
|---|---|
| Un nœud du chemin de taint a changé, même dans un autre fichier que celui du finding | nouveau |
| Chemin de taint comparable, inchangé | existant |
| Sans chemin de taint, empreinte dans la base, ligne détectée intacte des deux côtés du diff | existant |
| Sans chemin de taint, empreinte dans la base, ligne détectée modifiée | indéterminé |

Un finding indéterminé n'est jamais assimilé à un existant : il est jugé comme un nouveau et
bloque au seuil de la politique (`--fail-on`).

Le client résout la branche cible localement, depuis `origin`, et peut la récupérer si le checkout
ne l'a pas. L'agent CI doit donc avoir accès au remote `origin`.

Chaque évaluation est enregistrée : la page du rapport l'affiche, et un agent la lit avec l'outil
MCP `get_new_code_evaluation`.

### Classement des dépendances

Quand le checkout contient un manifeste, un lockfile ou un SBOM, la gate compare aussi les
rapports `scan-deps --save` des deux commits.

Un rapport de scan de dépendances garde les versions résolues de tous les composants de ses
fichiers (au plus `SECREVIEW_MAX_DEPENDENCY_INVENTORY`). Le serveur Controller sait donc ce que la
base contenait, même sans avis.

Un avis de la tête est identifié par son écosystème, son paquet, son fichier et son identifiant,
sans la version.

| Dans la base, le paquet du même fichier | Classement |
|---|---|
| est absent | **nouveau** (`dependency_added`) |
| a la même version | existant (`dependency_unchanged`) |
| a une autre version, touchée elle aussi selon la base d'avis actuelle | existant (`version_changed_still_affected`) |
| a une autre version qui n'est pas touchée | **nouveau** (`version_changed_introduces_advisory`) |
| la base d'avis ne liste plus l'avis, la base le signalait | existant |
| la base d'avis ne liste plus l'avis, la base ne le signalait pas | indéterminé (`advisory_unknown`) |

- Un avis publié depuis contre une dépendance inchangée ne bloque pas la modification.
- Une montée ou une baisse de version qui apporte un avis est nouvelle.
- Les findings nouveaux et indéterminés sont jugés par la dimension `dependencies` de la
  [politique de sécurité](../review/policies.md). Les existants seulement avec `--overall`.
- Un changement de version qui n'apporte aucun avis n'est jamais jugé. L'évaluation compte
  seulement les composants ajoutés, retirés ou modifiés (`dependency_changes`) et les avis résolus
  (`resolved_advisories`).
- Les problèmes d'hygiène (`DEP-*`) sont classés par leur ligne de manifeste, comme les findings
  de code.

### Scans de dépendances manquants

La gate bloque (fail closed) quand :

- le scan de dépendances de l'un des deux commits manque ;
- il a été enregistré par un serveur Controller plus ancien (sans inventaire), ou contient trop de
  composants ;
- un fichier de dépendances du diff y manque, ou n'a pas été vérifié (`vulnerability_check`
  différent de `performed`).

Un fichier non vérifié hors du diff ne compte pas : ses dépendances n'ont pas changé.

Le repli de base cherche un ancêtre avec les deux scans enregistrés, code et dépendances.
`scan-deps --save --skip-if-saved` avec un SHA `--commit` complet sort avec `0` sans scanner quand
le serveur Controller a déjà le scan de dépendances de ce commit sur la branche.

`--no-dependencies` les laisse de côté (le résultat indique `dependencies_evaluated: false`). Un
serveur Controller antérieur à cette comparaison refuse le champ : le client ne juge alors que le
code et avertit sur stderr, sans échouer
(`warning: the controller does not compare dependencies (older version)`).

!!! note "Mise à niveau"
    Un pipeline diff-aware doit enregistrer le scan de dépendances des deux commits
    (`scan-deps --save`), ou passer `--no-dependencies`. Sinon la gate bloque.

## Références du New Code

Sans cible de pull request (aucune variable de cible, ou une cible égale à la branche), la gate
juge la branche seule. Elle le dit sur stderr :
`note: no pull request target: the New Code of branch <b> is judged against an earlier commit of the branch (--branch-mode)`.

`--branch-mode` impose ce mode. Il est refusé quand une cible de pull request est détectée.

La référence par défaut est, dans l'ordre :

1. le commit qu'avait la branche avant le push : `CI_COMMIT_BEFORE_SHA` de GitLab, sinon le champ
   `before` de l'événement de push GitHub ;
2. `HEAD^`, sans ces valeurs ou quand le checkout n'a pas ce commit.

Seul un SHA de commit complet compte : les zéros d'une nouvelle branche sont ignorés. La commande
indique lequel elle a lu (`note: --base-commit not given, commit <sha> read from <source>`).

Choisissez une autre référence avec une seule de ces options :

| Option | Référence |
|---|---|
| `--base-branch main` | Une branche de référence explicite |
| `--base-commit <sha>` | Un commit de la même branche (SHA complet) |
| `--new-code-period previous-version` | Le dernier tag de version avant `HEAD`, un tag sur `HEAD` exclu |
| `--new-code-period days:N` | La branche telle qu'elle était il y a `N` jours |

- `--base-commit` convient à un hook pre-push : donnez le commit que le remote a déjà, pour que
  tous les commits poussés soient du New Code.
- La référence exige les mêmes scans enregistrés, code et dépendances. La tête doit aussi avoir
  des scans complets.
- Avec `--new-code-period`, l'ancêtre scanné le plus proche est utilisé quand le commit n'a pas de
  scan enregistré. Le checkout doit avoir les tags et l'historique de la période.
- L'absence du snapshot de référence bloque la gate (fail closed).
- Gardez tout l'historique (GitHub Actions : `fetch-depth: 0` ; GitLab CI : `GIT_DEPTH: 0`).

`--overall` (avec `--diff-aware`, en mode branche ou non) évalue aussi tous les findings ouverts du
snapshot de tête. La gate ne passe alors que si les deux périmètres passent.

## Règles de la revue de l'agent

Avec `--require-review` :

- La revue doit être un rapport du projet sur `--review-branch`, enregistré pour l'un des
  `--review-commits`.
- `--review-commits` prend 100 identifiants au plus, complets ou abrégés, séparés par des espaces,
  des virgules ou des retours à la ligne.
- Donnez les commits de la pull request **et sa base** : un agent fait souvent la revue avant de
  commiter.
- La branche est la branche source de la pull request (`$GITHUB_HEAD_REF`,
  `$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`...), celle que l'agent donne à `save_security_report`.

Seuls les rapports d'un agent comptent, écrits par les prompts de revue ou par
`security-review-ci report` : `security-review`, `api-security-review`, `configuration-review`,
`dependency-review` et `codebase-review`. Les rapports `scan-codebase` et `dependency-scan` du
pipeline jamais.

La réponse donne `review_required: true` et la revue trouvée dans `review_report_id` (null :
aucune, et la commande le signale sur la sortie d'erreur).

Un commit poussé après la revue, sans nouvelle revue, passe encore quand un commit antérieur de la
pull request a été relu. Avec une règle de protection de branche, aucune modification n'est
fusionnée sans revue.

## Cas limites des politiques

Les règles elles-mêmes sont dans [Politiques de sécurité](../review/policies.md).

### Scan jugé pour les scans incomplets

Avec `block_incomplete_scans` :

| Verdict | Scan jugé |
|---|---|
| `scan-codebase`, `--changed` compris | Le scan lui-même |
| `gate` | Le dernier scan de code enregistré du projet (de la branche avec `--branch` ou `--new-only`) |
| `gate --report-id` | Ce rapport |
| `gate --new-only --diff-aware` | Le scan du commit de tête |

- Seul un scan complet le débloque : aucune décision de triage ne le fait.
- Pour en obtenir un, excluez le code généré et tiers, scannez avec moins de jobs ou augmentez
  `SECREVIEW_OPENGREP_MAX_MEMORY_MB`.
- Puis scannez de nouveau le commit sans `--skip-if-saved`, qui garde le scan enregistré.
- Un scan enregistré avant l'existence de cette règle, ou exécuté par un moteur de scan plus
  ancien, ne dit pas s'il était complet : il ne bloque pas.

### Anciennes versions

- Un ancien `security-review-ci` envoie toujours `--fail-on high`. Avec une politique, cela ajoute
  le seuil `high`. Mettez le client à jour, sinon le pipeline continue de bloquer sur `high`.
- Une version qui ne connaît pas `codebase_review_interval_days` ne sait pas lire une politique
  enregistrée par une version plus récente : sa gate bloque alors. Mettez à niveau le serveur MCP
  et le serveur Controller ensemble, avant d'enregistrer une politique.

### Sévérité donnée sans projet

Les prompts, `get_review_checklist` et `scan_code` ne connaissent pas le projet : ils donnent la
sévérité à corriger de la politique par défaut.

### Intervalle réglé sur un projet

La page d'un projet ne règle plus d'intervalle de revue. Un intervalle réglé auparavant, ou avec
l'[API](access-control-api.md#revue-complete-du-code-dun-projet), ne peut que rendre la politique
plus stricte : le plus court s'applique, jusqu'à son retrait depuis la page du projet.

| Politique | Projet | Intervalle appliqué |
|---|---|---|
| 90 jours | non réglé | 90 jours |
| 90 jours | 30 jours | 30 jours |
| 90 jours | 180 jours | 90 jours |
| aucune | 30 jours | 30 jours |
