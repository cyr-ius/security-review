# Gate CI/CD

Sans agent ni client MCP, un job Jenkins, GitLab ou GitHub peut bloquer un déploiement tant que
des findings critiques restent ouverts. La commande `security-review-ci gate` le fait par l'API
REST du serveur Controller, avec un [jeton `ci`](../advanced/architecture/ci.md#jeton-ci-et-projets-visibles) : elle ne nécessite que
Python 3.14 sur l'agent de build (ni pilote de base, ni SQLModel, ni URL de base). La CLI du
serveur Controller (`security-review-controller`) n'a aucune commande de pipeline.

```bash
security-review-ci gate --project portal
# code de sortie : 0 = passe, 1 = bloqué, 2 = erreur (projet/rapport introuvable, hors du jeton,
# serveur Controller injoignable, jeton refusé)
# options : --report-id N pour ne juger qu'un rapport, --fail-on SEV pour ajouter un seuil,
# --require-review pour exiger aussi une revue de l'agent sur la modification (voir plus bas),
# --new-only pour ne juger que ce qu'apporte une pull request (voir plus bas)
```

Par défaut, la gate juge **tout le projet** : les findings ouverts de tous ses rapports, quelle
que soit leur branche. `--branch B` ne juge que les rapports de la branche `B` et ceux sans
branche.

La gate applique la [politique de sécurité](policies.md) du projet (la sienne, sinon la politique
par défaut). `--fail-on` est facultatif : s'il est donné, il s'applique **en plus** de la politique
et ne peut que rendre la gate plus stricte, jamais plus souple. Sans politique et sans
`--fail-on`, le seuil est la sévérité des
[findings à corriger des projets sans politique](policies.md#findings-a-corriger), sinon `high` ;
une politique remplace ce seuil par défaut par ses propres
[findings à corriger](policies.md#findings-a-corriger) (aucun s'ils sont vides), et `--fail-on` ne
s'applique alors que s'il est plus strict.

## Réponse de la gate

La réponse (`GET /api/v1/ci/gate`, `GET /api/v1/ide/gate`, outil `check_project_gate`) contient
`passed`, `branch` et `new_since` (la branche jugée et la cible de la
[pull request](#juger-une-pull-request-nouveaux-findings-seulement), null s'ils ne sont pas donnés), `fail_on` (null s'il n'est pas donné), `policy` (`{id, name}`, ou null sans politique),
`review_required` et `review_report_id` ([revue de l'agent](#exiger-une-revue-de-lagent))
et `violations` : une entrée par règle enfreinte, avec `rule` (`fail_on`, `max_open`, `max_age`,
`blocked_category`, `blocked_cwe`, `blocked_rule` ou
[`incomplete_scan`](policies.md#scans-de-code-incomplets)), `dimension` (`code`, `dependencies` ou
null), `severity`, `limit`, `value`, `count` et un `message` lisible. `security-review-ci gate`
affiche cette réponse JSON sur sa sortie standard et, quand la gate échoue, explique pourquoi sur
sa sortie d'erreur, que le journal de la CI affiche :

```text
RESULT: BLOCKED (3 finding(s), policy Production)
  - code: 2 open critical finding(s), limit 0
  - …
```

Une [gate New Code](#juger-une-pull-request-nouveaux-findings-seulement) bloquée par un scan du
dépôt manquant ou incomplet, sans aucune violation, nomme le commit à scanner
(`the head commit <sha> has no complete codebase scan`). `scan-codebase` et `scan-deps`, jugés par la même politique,
affichent le même verdict sur leur sortie standard, ou `RESULT: OK`.

Le client, son installation, le jeton `ci` et des exemples de pipeline pour GitHub Actions,
GitLab CI, Jenkins, Azure Pipelines, Bitbucket Pipelines et CircleCI : voir
[Client de pipeline (CI/CD)](../advanced/architecture/ci.md).

Un finding sort du blocage quand une personne le passe à `fixed`, `accepted`, `false_positive`
ou `acknowledged` (une observation `info` lue) dans l'[interface web](../usage/triage.md) : la
décision reste tracée en base avec son motif et son approbateur. Un agent peut seulement
proposer un statut (`propose_finding_status`), ce qui ne débloque pas la gate. Une acceptation
ou un faux positif expire : à partir de sa date d'expiration, le finding bloque de nouveau. Quatorze jours avant, la
gate prévient : `expiring_soon` compte les décisions au-dessus du seuil qui expirent dans les
`expiry_warning_days` (14) jours, et `security-review-ci gate` affiche un avertissement sur la
sortie d'erreur, sans changer son code de sortie. Une
décision est reprise sur le même problème signalé par un rapport ultérieur
([finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)) : la gate du rapport
suivant ne bloque pas sur un risque accepté, pas plus que le code de sortie de `scan-codebase` et
`scan-deps`, avec ou sans `--save`, jusqu'à l'expiration de la décision (voir le
[pipeline type](../advanced/architecture/ci.md#pipeline-type)).

## Juger une pull request (nouveaux findings seulement)

Comme le *nouveau code* d'autres analyseurs, `--new-only` ne fait échouer la gate d'une pull
request que sur les findings **qu'apporte la pull request** : un problème déjà signalé sur la
branche cible ne la bloque pas, quel que soit son statut sur celle-ci. Avec de nombreux
développeurs, le [pipeline type](../advanced/architecture/ci.md#pipeline-type) utilise sa forme
diff-aware, la gate New Code, sur les pull requests et sur les pushs de la branche principale.

```bash
security-review-ci scan-codebase . --project portal --save
security-review-ci gate --project portal --new-only
```

- La branche est `--branch`, sinon la branche source de la pull request lue dans les variables
  de la CI/CD (comme pour `scan-codebase`), sinon la branche extraite par git.
- La cible est `--base-branch`, sinon lue dans les variables de la pull request :
  `GITHUB_BASE_REF`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `CHANGE_TARGET` (Jenkins),
  `SYSTEM_PULLREQUEST_TARGETBRANCH` (Azure Pipelines), `BITBUCKET_PR_DESTINATION_BRANCH`.
  La commande indique sur la sortie d'erreur où elle a lu chacune.
- Un finding est nouveau quand un rapport de la branche contient son problème et qu'aucun
  rapport de la branche cible ni rapport sans branche ne le contient (les problèmes sont
  comparés par leur empreinte, voir
  [finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)). La politique et
  `--fail-on` ne s'appliquent alors qu'à ces findings.
- Sans cible (un pipeline qui construit une branche, pas une pull request) ou sur la cible
  elle-même, la gate juge toute la branche, comme `--branch` : la même commande convient à tous
  les pipelines.
- La branche cible doit avoir ses propres rapports (un `scan-codebase --save` dans son pipeline) :
  sinon, tous les findings de la pull request comptent comme nouveaux.
- `--base-branch` exige `--new-only`, et `--report-id` ne se combine ni avec `--branch` ni avec
  `--new-only` (code `2`).

### Gate New Code tenant compte du diff

`gate --new-only --diff-aware` ne juge que ce qu'apporte une modification ; c'est la forme
qu'utilise le pipeline type. Elle compare les scans enregistrés de deux commits, le merge-base et la
tête extraite, et classe chaque finding comme nouveau, existant ou indéterminé d'après les lignes
modifiées et, pour un chemin source→sink, toutes les localisations enregistrées par OpenGrep
(`source`, `intermediate`, `sink`), même dans plusieurs fichiers. Sans scan du merge-base, elle
utilise l'ancêtre scanné le plus proche. Pour la mettre en place, voir
[Initialiser un projet](../advanced/architecture/ci.md#initialiser-un-projet) et la
[configuration du pipeline](../advanced/architecture/ci.md#gate-new-code-tenant-compte-du-diff) :

```bash
# Chaque pipeline de branche doit d'abord enregistrer son scan complet
security-review-ci scan-codebase . --project portal --save
security-review-ci scan-deps . --project portal --save
# Dans le pipeline de pull request
security-review-ci gate --project portal --new-only --diff-aware
```

- Le serveur doit disposer d'un rapport `scan-codebase --save` complet pour le commit exact du
  merge-base et celui de la tête extraite, avec les métadonnées de branche et de commit
  correspondantes. Un rapport absent n'est pas une preuve suffisante, ni un rapport qui a
  ignoré un fichier du diff (cité dans `skipped_changed_files`) ; un fichier ignoré hors du diff
  ne compte pas. Un rapport que le client a marqué **non exact** (un arbre de travail modifié
  enregistré sous le SHA de `HEAD`) n'est jamais un snapshot : voir les
  [snapshots exacts](../advanced/architecture/ci.md#snapshots-exacts).
- Les deux snapshots doivent être scannés avec les mêmes motifs `--exclude` : sinon un finding
  d'un répertoire exclu d'un seul côté paraîtrait nouveau ou corrigé ; tous les findings sont
  alors indéterminés (`exclusions_mismatch`) et la gate bloque.
- Une modification d'un nœud du chemin de taint, y compris dans un fichier intermédiaire
  différent du fichier du finding, classe le finding comme nouveau.
- Un chemin inchangé et comparable est existant. Sans chemin de taint, un finding dont l'empreinte
  figure dans le snapshot de base est existant si sa ligne détectée n'est modifiée d'aucun côté
  du diff, quoi qu'il change ailleurs ; si cette ligne a changé, il est indéterminé.
- Un finding indéterminé n'est jamais assimilé à un finding existant : il est jugé comme un
  nouveau et bloque au seuil de la politique (`--fail-on`). Les snapshots absents ou incomplets
  bloquent à eux seuls.
- Le client résout la branche cible localement, depuis `origin`, puis peut la récupérer si le
  checkout ne l'a pas ; l'agent CI doit donc avoir accès au remote `origin`.
- Quand le checkout contient un manifeste, un lockfile ou un SBOM, la gate compare aussi les
  rapports `scan-deps --save` des deux commits : un avis n'est nouveau que si la modification
  ajoute la dépendance ou une version qu'il touche, et il est alors jugé par la dimension
  `dependencies` de la politique ; un avis publié depuis contre une dépendance inchangée est
  existant (jugé avec `--overall`). Un scan de dépendances absent ou incomplet bloque ;
  `--no-dependencies` laisse les dépendances de côté ([dépendances dans la gate New Code](../advanced/architecture/ci.md#dependances-dans-la-gate-new-code)).
- Chaque évaluation est enregistrée : la page du rapport l'affiche, et un agent la lit avec
  l'outil MCP `get_new_code_evaluation`.
- Sans `--diff-aware`, `--new-only` compare seulement les empreintes des findings, comme décrit
  plus haut.

Voir aussi [Analyse du code complet](analysis/scan-codebase.md) et
[la documentation du client CI/CD](../advanced/architecture/ci.md).

### Quality Gate d'une branche autonome : New Code et Overall Code

Pour une branche autonome (hors pull request), utilisez `gate --new-only --diff-aware` : sans
cible de pull request, la gate juge la branche seule, comme `--branch-mode` (qui l'impose). Le
commit qu'avait la branche avant le push (`CI_COMMIT_BEFORE_SHA` de GitLab, l'événement de push
GitHub), sinon le commit précédent (`HEAD^`), sert de référence New Code et doit disposer d'un
snapshot `scan-codebase` complet enregistré sur la même branche.
La tête actuelle doit également disposer d'un snapshot complet. La gate évalue **New Code** : les
findings introduits depuis le commit précédent, avec la même classification prudente que pour les
pull requests.

Ajoutez `--overall` (avec `--diff-aware`, en mode branche ou non) pour évaluer aussi **Overall
Code** : tous les findings ouverts du snapshot de tête, y compris les findings existants. La gate
ne passe alors que si les deux périmètres passent. L'option est désactivée par défaut, pour que
l'existant ne bloque pas chaque push. Une branche de référence peut être fournie
explicitement avec `--base-branch main`, ou un commit de la même branche avec
`--base-commit SHA` (un hook pre-push donne le commit que le remote a déjà : tous les commits
poussés sont alors du New Code).

`--new-code-period` fixe plutôt la référence d'après une période : `previous-version` (le dernier
tag avant `HEAD`, un tag sur `HEAD` lui-même exclu) ou `days:N` (la branche telle qu'elle était il
y a `N` jours). Si ce commit n'a pas de scan enregistré, son ancêtre scanné le plus proche est
utilisé. L'absence du snapshot de référence bloque la gate.

```bash
security-review-ci gate --project portal --new-only --diff-aware \
  --new-code-period previous-version
```

## Exiger une revue de l'agent

Les [instructions du serveur MCP](../advanced/architecture/mcp-server.md#prompts-outils-et-ressources)
demandent à l'agent une revue de sécurité de toute modification, mais le développeur maîtrise
l'agent. Pour rendre la revue obligatoire, le pipeline de la pull request ajoute
`--require-review` : la gate échoue alors aussi (code `1`) quand aucune revue écrite par un agent
n'est enregistrée pour la modification, quels que soient les findings.

```bash
BASE=$(git merge-base origin/main HEAD)
security-review-ci gate --project portal --require-review \
  --review-branch "$BRANCH" --review-commits "$(git rev-list "$BASE..HEAD") $BASE"
```

- La revue doit être un rapport du projet sur `--review-branch`, enregistré pour l'un des
  `--review-commits` (100 au plus, identifiants complets ou abrégés, séparés par des espaces,
  des virgules ou des retours à la ligne) : les commits de la pull request **et sa base**, car
  un agent fait souvent la revue avant de commiter. La branche est la branche source de la pull
  request (`$GITHUB_HEAD_REF`, `$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`...) : celle que l'agent
  donne à `save_security_report`.
- Le job a besoin de l'historique de la branche pour `git merge-base` (GitHub Actions :
  `fetch-depth: 0` ; GitLab CI : `GIT_DEPTH: 0`).
- Seuls les rapports d'un agent comptent : les prompts de revue et `security-review-ci report`
  `codebase-review`). Les rapports `scan-codebase` et `dependency-scan` du pipeline jamais.
- La réponse donne `review_required: true` et l'identifiant de la revue trouvée dans
  `review_report_id` (null : aucune, et la commande le signale sur la sortie d'erreur).
- Un commit poussé après la revue, sans nouvelle revue, passe encore quand un commit antérieur
  de la pull request a été relu. Avec une règle de protection de branche, aucune modification
  n'est fusionnée sans revue.
