# Politiques de sécurité

Une **politique de sécurité** dit quand la [gate](gate.md) d'un projet échoue : combien de
findings ouverts elle tolère, pendant combien de temps, et quels findings ne passent jamais. Une
même politique s'applique à plusieurs projets, pour que chaque équipe soit jugée selon les mêmes
règles.

Pour en mettre une en place :

1. Ouvrez la page **Politiques de sécurité** de l'interface web. Il faut la permission
   [`policies.manage`](../usage/access-control.md#permissions).
2. Créez la politique.
3. Affectez-la sur la [page de chaque projet](../usage/projects.md#politique-de-securite), ou
   marquez-la comme politique **par défaut** (une au plus) pour tout projet qui n'en a pas.

## Règles d'une politique

Les limites sont fixées séparément pour le **code** (toutes les catégories sauf `dependency`) et
pour les **dépendances** (catégorie `dependency`) :

| Règle | Signification |
|---|---|
| `max_open` | Nombre maximal de findings ouverts toléré par sévérité (`critical`, `high`, `medium`, `low`, `info`) |
| `max_age_days` | Nombre maximal de jours pendant lesquels un finding d'une sévérité peut rester ouvert (1 à 3650) |

- `max_open` vide : pas de limite ; `0` : aucun toléré. Au-delà de la limite, la gate bloque et
  liste tous les findings de cette sévérité.
- `max_age_days` est un délai de correction (SLA). Il compte depuis la première occurrence du
  finding, d'un rapport à l'autre.

Trois listes bloquent sur tout finding ouvert qui y correspond, quelle que soit sa sévérité :

| Règle | Exemple |
|---|---|
| `blocked_categories` | `secret` |
| `blocked_cwes` | `CWE-89` (`89` et `cwe-89` sont acceptés) |
| `blocked_rule_ids` | `PY-004` |

Chaque liste contient au plus 100 entrées de 60 caractères. Les findings qu'une personne a
[acceptés ou marqués faux positifs](../usage/triage.md) ne comptent pas, jusqu'à l'expiration de
la décision.

**Exemple.** Une politique pour des services exposés sur internet peut fixer :

- aucun finding critique ou élevé dans le code, au plus dix moyens, aucun de plus de 90 jours ;
- aucune dépendance vulnérable critique, aucune de sévérité élevée de plus de 30 jours ;
- tout secret et toute injection SQL (`CWE-89`) bloqués ;
- les findings critiques et hauts à corriger, une revue complète du code tous les 90 jours, et les
  [scans incomplets](#scans-de-code-incomplets) bloqués.

Sa forme JSON est dans la [page de l'API REST](../advanced/policies-api.md#politiques).

## Findings à corriger

Une politique fixe aussi les [findings à corriger](../reference/prompts-tools.md#findings-a-corriger)
(`fix_min_severity`). Ce réglage agit deux fois, pour les projets de la politique :

- après une revue, l'agent corrige dans le code les findings confirmés de cette sévérité ou plus ;
- un finding ouvert de cette sévérité ou plus fait échouer la [gate](gate.md), même dans les
  limites de la politique.

Une politique qui ne limite ni `critical` ni `high` les bloque donc quand même si ses findings à
corriger sont `high`.

Les projets **sans politique** utilisent un autre réglage : la carte **Findings à corriger sans
politique** de la page **Politiques de sécurité** (ou `SECREVIEW_FIX_MIN_SEVERITY`). C'est aussi le
seuil de leur gate (`high` s'il est vide). Avec une politique par défaut, tous les projets ont une
politique : la carte est grisée et inutilisée.

**Laissez-le vide pour que les limites décident.** L'agent corrige alors ce qui
[bloque la gate](../reference/prompts-tools.md#debloquer-la-gate), et toujours les findings
critiques et hauts apportés par sa propre modification. Un finding qui respecte les limites reste
ouvert sans bloquer.

**Choisissez une sévérité pour une tolérance zéro.** Avec `high`, un seul finding haut ouvert
bloque, même si `max_open` en tolère trois.

## Revue complète périodique

Une politique peut demander une [revue complète du code](../usage/projects.md#revue-complete-du-code)
de ses projets tous les tant de jours (`codebase_review_interval_days`, de 1 à 3650 ; vide : non
périodique). Pour changer ou retirer cet intervalle sur un projet,
[surchargez sa politique](../usage/projects.md#politique-de-securite). Une surcharge copie toutes
les règles : le projet ne suit plus les changements ultérieurs de sa politique.

Ce n'est qu'un rappel à l'agent MCP : la [gate](gate.md) n'en dépend pas.

!!! warning "Avant d'enregistrer"
    Un projet jamais relu en entier est attendu dès l'enregistrement de la politique : avec une
    politique par défaut, cela peut faire beaucoup de projets d'un coup. Mettez d'abord à niveau le
    serveur MCP et le serveur Controller ensemble
    ([pourquoi](../advanced/gate.md#anciennes-versions)).

Un intervalle réglé auparavant sur un projet peut encore s'appliquer : voir
[Intervalle réglé sur un projet](../advanced/gate.md#intervalle-regle-sur-un-projet).

## Scans de code incomplets

Sur un très gros projet, OpenGrep peut
[abandonner des règles](../advanced/architecture/scan-engine.md#duree-et-memoire-dun-scan) faute de
mémoire ou de temps. Le scan réussit, mais des findings peuvent manquer.

Par défaut, ce n'est qu'un avertissement (`security-review-ci`, journal SARIF, page du rapport).
Avec `block_incomplete_scans` (**Faire échouer la gate quand le scan de code est incomplet** dans
l'éditeur), la gate échoue aussi, avec une violation `incomplete_scan`.

Pour la débloquer, il faut un scan complet ; aucune décision de triage ne le fait :

1. Excluez le code généré et tiers, ou scannez avec moins de jobs, ou augmentez
   `SECREVIEW_OPENGREP_MAX_MEMORY_MB`.
2. Scannez de nouveau le commit, sans `--skip-if-saved`.

Le scan jugé et les anciens scans :
[Gate en détail](../advanced/gate.md#scan-juge-pour-les-scans-incomplets).

## Politique d'un projet

Un projet utilise sa propre politique, sinon la politique **par défaut**. Sans aucune politique, la
gate garde son seuil `high`. Une politique **remplace** ce seuil par défaut.

!!! warning "Vérifiez ce qu'une politique laisse passer"
    La page **Politiques de sécurité** et son éditeur signalent une politique qui laisse ouverts
    des findings critical ou high : limités ni par `max_open` ni par `max_age_days`, ni couverts
    par ses findings à corriger.

Supprimer une politique renvoie ses projets à la politique par défaut. Un projet peut aussi avoir
sa politique [surchargée pour lui seul](../usage/projects.md#politique-de-securite) : ces règles
jugent alors sa gate, fixent ses findings à corriger et l'intervalle de ses revues complètes.

La politique s'applique à `security-review-ci gate`, `scan-codebase`, `scan-deps`, l'outil MCP
`check_project_gate` et les éditeurs ([détail](gate.md#reponse-de-la-gate)). Le code de sortie
reste `0` (passe), `1` (bloqué) ou `2` (erreur).

## Avec `--fail-on`

`--fail-on` est facultatif. Il s'applique **en plus** de la politique : il ne peut que rendre la
gate plus stricte.

| Politique | `--fail-on` | Seuil appliqué |
|---|---|---|
| aucune | non donné | `high` |
| aucune | `medium` | `medium` |
| oui | non donné | la politique seule, y compris ses [findings à corriger](#findings-a-corriger) |
| oui | `critical` | la politique, et aucun finding critique ouvert |

!!! note "Anciens clients"
    Un ancien `security-review-ci` envoie toujours `--fail-on high`, ce qui ajoute ce seuil à la
    politique. Mettez-le à jour.

L'API REST est dans [Politiques de sécurité par l'API REST](../advanced/policies-api.md). Les
changements sont tracés dans le [journal d'audit](../advanced/audit-log.md).
