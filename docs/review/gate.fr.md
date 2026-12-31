# Gate CI/CD

La gate bloque un pipeline (et donc un déploiement) tant que des findings enfreignent vos règles
de sécurité. Elle ne demande ni agent ni client MCP : tout job Jenkins, GitLab ou GitHub peut la
lancer.

La commande est `security-review-ci gate`. Elle interroge le serveur Controller : l'agent de build
a seulement besoin de :

- Python 3.14 (ni pilote de base, ni URL de base) ;
- un [jeton `ci`](../advanced/architecture/ci.md#jeton-ci-et-projets-visibles).

La CLI du serveur Controller (`security-review-controller`) n'a aucune commande de pipeline.

## Choisir la commande

| Vous voulez | Commande |
|---|---|
| Juger seulement ce qu'apporte une modification (recommandé) | `gate --new-only --diff-aware` |
| Juger tout le projet, findings existants compris | `gate` |
| Exiger aussi une revue de l'agent | `gate --require-review` ([comment](#exiger-une-revue-de-lagent)) |

```bash
security-review-ci gate --project portal
```

Sans `--project`, le projet porte le nom du dépôt. Toutes les options :
[Ligne de commande](../reference/cli.md#security-review-ci).

Le pipeline recommandé enregistre un scan du code et des dépendances, puis lance la gate :

```bash
COMMIT="$(git rev-parse HEAD)"
security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
    --with-base --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci gate --new-only --diff-aware
```

Des fichiers prêts à l'emploi pour GitHub Actions, GitLab CI, Jenkins, Azure Pipelines,
Bitbucket Pipelines et CircleCI : [Client de pipeline](../advanced/architecture/ci.md#exemples-par-plateforme).

## Ce qui fait échouer la gate

La gate applique la [politique de sécurité](policies.md) du projet, sinon la politique par défaut.

Sans aucune politique, le seuil est la sévérité des
[findings à corriger](policies.md#findings-a-corriger) des projets sans politique, sinon `high`.

`--fail-on SEV` est facultatif. Il ajoute un seuil par-dessus la politique : il peut rendre la
gate plus stricte, jamais plus souple.

Par défaut, `gate` juge **tout le projet** : les findings ouverts de tous ses rapports, sur toutes
les branches. `--branch B` ne garde que les rapports de la branche `B` et ceux sans branche.

## Réponse de la gate

| Code de sortie | Sens | Que faire |
|---|---|---|
| `0` | Passe | Rien |
| `1` | Bloqué | Lisez les motifs dans le journal de la CI (voir ci-dessous) |
| `2` | Erreur | Vérifiez l'URL, le jeton et le nom du projet |

Le code `2` couvre aussi un rapport introuvable, un projet hors du jeton et un jeton refusé.

Quand la gate échoue, le journal dit pourquoi :

```text
RESULT: BLOCKED (3 finding(s), policy Production)
  - code: 2 open critical finding(s), limit 0
  - …
```

| Vous lisez | Que faire |
|---|---|
| `open critical finding(s), limit 0` (ou une autre sévérité) | Corrigez-les puis scannez de nouveau. Ou faites-les [trier](../usage/triage.md) par une personne |
| Un finding ouvert depuis trop longtemps | Le délai de la politique est dépassé : corrigez-le ou faites-le trier |
| `the head commit <sha> has no complete codebase scan` | Lancez `scan-codebase --save` sur ce commit, puis de nouveau la gate |
| `no agent security review is stored for this change` | Demandez à l'agent de relire la modification et d'enregistrer son rapport sur cette branche |
| Un [scan de code incomplet](policies.md#scans-de-code-incomplets) | Excluez le code généré et tiers, puis scannez de nouveau |

La commande affiche aussi la réponse complète en JSON sur sa sortie standard. Ses champs sont
décrits dans [Gate en détail](../advanced/gate.md#format-de-la-reponse).

### Débloquer un finding

Un finding ne bloque plus quand une personne, dans l'[interface web](../usage/triage.md), le passe
à `fixed`, `accepted`, `false_positive` ou `acknowledged` (une observation `info` lue). La décision
est conservée avec son motif et son approbateur.

Un agent peut seulement proposer un statut (`propose_finding_status`). Cela ne débloque pas la gate.

!!! warning "Les décisions expirent"
    À partir de sa date d'expiration, un risque accepté ou un faux positif bloque de nouveau. La
    gate prévient 14 jours avant, sans changer son code de sortie.

Une décision suit le même problème dans les rapports suivants
([finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau)). Jusqu'à son
expiration, ni la gate ni les scans ne bloquent dessus.

## Juger une pull request (nouveaux findings seulement)

Avec `--new-only`, une pull request n'échoue que sur les findings **qu'elle apporte**. Un problème
déjà signalé sur la branche cible ne la bloque pas, quel que soit son statut sur celle-ci.

```bash
security-review-ci scan-codebase . --project portal --save
security-review-ci gate --project portal --new-only
```

- Les branches sont lues dans les variables de la CI/CD. Vous pouvez les donner avec `--branch` et
  `--base-branch`.
- La branche cible doit avoir ses propres rapports enregistrés. Sinon, tous les findings comptent
  comme nouveaux.
- Sur la construction d'une branche, sans pull request, la même commande juge toute la branche.

Les règles exactes sont dans [Gate en détail](../advanced/gate.md#nouveaux-findings-seulement).

### Gate New Code tenant compte du diff

`gate --new-only --diff-aware` est la forme recommandée. Elle compare les scans enregistrés de
deux commits, avant et après la modification, et regarde les lignes modifiées.

```bash
# Chaque pipeline de branche doit d'abord enregistrer son scan complet
security-review-ci scan-codebase . --project portal --with-deps --save
# Dans le pipeline de pull request
security-review-ci gate --project portal --new-only --diff-aware
```

Trois choses à savoir :

- Les deux commits doivent avoir un scan enregistré complet, avec les mêmes options `--exclude`.
  S'il en manque un, la gate bloque. L'option `--with-base` des scans le crée pour vous.
- Quand la gate ne peut pas dire si un finding est nouveau, elle le traite comme nouveau.
- Les dépendances vulnérables apportées par la modification sont jugées aussi
  (`--no-dependencies` les laisse de côté).

Première mise en place : [Initialiser un projet](../advanced/architecture/ci.md#initialiser-un-projet).
Classement des findings : [Gate en détail](../advanced/gate.md#gate-new-code-tenant-compte-du-diff).

### Quality Gate d'une branche autonome : New Code et Overall Code

La même commande fonctionne sur un push de branche, sans pull request. Le **New Code** est alors
ce qu'apporte le push.

Ajoutez `--overall` pour juger aussi l'**Overall Code** : tous les findings ouverts, existants
compris. L'option est désactivée par défaut, pour que l'existant ne bloque pas chaque push.

```bash
security-review-ci gate --project portal --new-only --diff-aware \
  --new-code-period previous-version
```

Pour comparer avec une autre référence (branche, commit, dernière version, derniers jours), voir
[Références du New Code](../advanced/gate.md#references-du-new-code).

## Exiger une revue de l'agent

Le serveur MCP demande à l'agent de relire toute modification, mais le développeur maîtrise
l'agent. Pour rendre cette revue obligatoire, ajoutez `--require-review` dans le pipeline de la
pull request.

La gate échoue alors aussi (code `1`) quand aucune revue d'agent n'est enregistrée pour la
modification, quels que soient les findings.

```bash
BASE=$(git merge-base origin/main HEAD)
security-review-ci gate --project portal --require-review \
  --review-branch "$BRANCH" --review-commits "$(git rev-list "$BASE..HEAD") $BASE"
```

- `$BRANCH` est la branche source de la pull request : celle sur laquelle l'agent a enregistré son
  rapport.
- Le job a besoin de l'historique Git (GitHub Actions : `fetch-depth: 0` ; GitLab CI :
  `GIT_DEPTH: 0`).
- Les scans du pipeline ne comptent jamais comme une revue.
- `--require-review` ne se combine pas encore avec `--diff-aware`.

Quels rapports comptent : [Gate en détail](../advanced/gate.md#regles-de-la-revue-de-lagent).

## Pour aller plus loin

- [Politiques de sécurité](policies.md) : décider ce qui bloque.
- [Gate en détail](../advanced/gate.md) : format de la réponse, règles de classement, cas limites.
- [Client de pipeline](../advanced/architecture/ci.md) : installation, jeton, plateformes.
- [Analyse du code complet](analysis/scan-codebase.md).
