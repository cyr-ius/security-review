# Politiques de sécurité

Une **politique de sécurité** définit le risque qu'un projet peut porter avant que sa
[gate](gate.md) échoue : combien de findings ouverts elle tolère, pendant combien de temps, et
quels findings ne passent jamais. Une même politique s'applique à plusieurs projets, pour que
chaque équipe soit jugée selon les mêmes règles.

Une personne qui a la permission [`policies.manage`](../usage/access-control.md#permissions)
crée les politiques dans la page **Politiques de sécurité** de l'interface web et en affecte
une à chaque projet (sur la [page du projet](../usage/projects.md#politique-de-securite)). Une
politique peut être marquée comme politique **par défaut** (une au plus) : elle s'applique à tout
projet qui n'en a pas.

## Règles d'une politique

Les règles sont fixées séparément pour le **code** (tout finding dont la catégorie n'est pas
`dependency`) et pour les **dépendances** (catégorie `dependency`) :

| Règle | Signification |
|---|---|
| `max_open` | Nombre maximal de findings ouverts toléré pour chaque sévérité (`critical`, `high`, `medium`, `low`, `info`). Vide : pas de limite ; `0` : aucun toléré. Au-delà, la gate bloque et liste tous les findings de cette sévérité |
| `max_age_days` | Nombre maximal de jours pendant lesquels un finding d'une sévérité peut rester ouvert (1 à 3650), compté depuis sa première occurrence, conservée d'un rapport à l'autre. Un finding plus ancien bloque : c'est un délai de correction (SLA) |

Quelle que soit la sévérité, trois listes de plus bloquent sur tout finding ouvert qui y
correspond :

| Règle | Exemple |
|---|---|
| `blocked_categories` | `secret` |
| `blocked_cwes` | `CWE-89` (`89` et `cwe-89` sont acceptés) |
| `blocked_rule_ids` | `PY-004` |

Une politique contient au plus 100 entrées de 60 caractères par liste. Les findings qu'une
personne a [acceptés ou marqués faux positifs](../usage/triage.md) ne comptent pas, jusqu'à
l'expiration de la décision, comme pour la gate elle-même.

```json
{
  "name": "Production",
  "description": "Internet-facing services",
  "is_default": false,
  "rules": {
    "code": {"max_open": {"critical": 0, "high": 0, "medium": 10}, "max_age_days": {"medium": 90}},
    "dependencies": {"max_open": {"critical": 0}, "max_age_days": {"high": 30}},
    "blocked_categories": ["secret"],
    "blocked_cwes": ["CWE-89"],
    "blocked_rule_ids": [],
    "fix_min_severity": "high",
    "codebase_review_interval_days": 90,
    "block_incomplete_scans": true
  }
}
```

Cette politique ne tolère aucun finding critique ou élevé dans le code, au plus dix findings
moyens, aucun de plus de 90 jours, aucune dépendance vulnérable critique, aucune de sévérité
élevée de plus de 30 jours, et bloque tout secret et toute injection SQL (CWE-89) ; après une
revue, l'agent corrige les findings critiques et hauts. Elle demande aussi une revue complète du code
tous les 90 jours, et bloque sur un [scan de code incomplet](#scans-de-code-incomplets).

## Findings à corriger

Une politique fixe aussi les [findings à corriger](../reference/prompts-tools.md#findings-a-corriger) :
après la revue d'un de ses projets, l'agent corrige dans le code les findings confirmés de cette
sévérité ou plus (`fix_min_severity` dans les règles). Un finding ouvert
de cette sévérité ou plus fait aussi échouer la [gate](gate.md) de ses projets, quelles que soient
les limites de la politique (`max_open`, `max_age_days`) : une politique qui ne limite ni `critical` ni `high` les bloque
quand même si ses findings à corriger sont `high`. Elle remplace,
pour ses projets, le réglage des projets sans politique, choisi dans la carte **Findings à
corriger sans politique** de la page **Politiques de sécurité** (ou
`SECREVIEW_FIX_MIN_SEVERITY`). Ce réglage est aussi le seuil de la [gate](gate.md) des projets
sans politique : un finding ouvert de cette sévérité ou plus la fait échouer (`high` si le
réglage est vide). Avec une politique par défaut, tous les projets ont une
politique : cette carte est grisée et inutilisée. Les prompts, `get_review_checklist` et
`scan_code`, qui ne connaissent pas le projet, donnent la sévérité de la politique par défaut.

**Laissez-le vide pour que les limites décident.** L'agent corrige alors ce qui
[bloque la gate](../reference/prompts-tools.md#debloquer-la-gate), et toujours les findings
critiques et hauts apportés par sa propre modification ; un finding qui respecte les limites reste
ouvert sans bloquer. Choisissez une sévérité pour une tolérance zéro : avec `high`, un seul finding
haut ouvert bloque, même si `max_open` en tolère trois.

## Revue complète périodique

Une politique peut demander une [revue complète du code](../usage/projects.md#revue-complete-du-code)
de ses projets tous les tant de jours (`codebase_review_interval_days` dans les règles, de 1 à 3650 ;
vide : non périodique). Pour changer ou retirer cet intervalle sur un projet,
[surchargez sa politique](../usage/projects.md#politique-de-securite).

La page d'un projet ne règle plus d'intervalle. Un intervalle réglé auparavant, ou avec
l'[API](../advanced/access-control-api.md#revue-complete-du-code-dun-projet), ne peut que rendre la politique plus stricte :
le plus court s'applique, jusqu'à son retrait depuis la page du projet.

| Politique | Projet | Intervalle appliqué |
|---|---|---|
| 90 jours | non réglé | 90 jours |
| 90 jours | 30 jours | 30 jours |
| 90 jours | 180 jours | 90 jours |
| aucune | 30 jours | 30 jours |

Une surcharge copie toutes les règles : le projet ne suit plus les changements ultérieurs de sa politique.

C'est un rappel à l'agent MCP : la [gate](gate.md) n'en dépend pas. Un projet jamais relu en entier
est attendu dès l'enregistrement de la politique : avec une politique par défaut, cela peut faire
beaucoup de projets d'un coup.

!!! warning "Mettez à niveau les deux serveurs ensemble"
    Une version qui ne connaît pas cette règle ne sait pas lire une politique enregistrée par une
    version plus récente : sa gate bloque alors. Mettez à niveau le serveur MCP et le serveur
    Controller ensemble, avant d'enregistrer une politique.

## Scans de code incomplets

Sur un très gros projet, OpenGrep peut [abandonner des règles](../advanced/architecture/scan-engine.md#duree-et-memoire-dun-scan)
faute de mémoire ou de temps : le scan réussit, mais des findings peuvent manquer. Par défaut, ce n'est
qu'un avertissement (`security-review-ci`, journal SARIF, page du rapport). Avec
`block_incomplete_scans` (**Faire échouer la gate quand le scan de code est incomplet** dans
l'éditeur), il bloque aussi, avec une violation `incomplete_scan` :

| Verdict | Scan jugé |
|---|---|
| `scan-codebase`, `--changed` compris | Le scan lui-même |
| `gate` | Le dernier scan de code enregistré du projet, ou de la branche avec `--branch` ou `--new-only` ; avec `--report-id`, ce rapport |
| `gate --new-only --diff-aware` | Le scan du commit de tête |

Seul un scan complet le débloque : aucune décision de triage ne le fait. Excluez le code généré et
tiers, scannez avec moins de jobs ou augmentez `SECREVIEW_OPENGREP_MAX_MEMORY_MB`, puis scannez de
nouveau le commit, sans `--skip-if-saved`, qui garde le scan enregistré. Un scan enregistré avant cette
version, ou exécuté par un moteur de scan plus ancien, ne dit pas s'il était complet : il ne bloque pas.

## Politique d'un projet

La gate d'un projet applique sa propre politique, sinon la politique **par défaut**. Sans aucune
politique, la gate garde son seuil `high` : une politique **remplace** ce seuil par défaut.
La page **Politiques de sécurité** et son éditeur signalent donc une politique qui laisse ouverts
des findings critical ou high : limités ni par `max_open` ni par `max_age_days`, ni couverts par
ses findings à corriger.
Supprimer une politique renvoie ses projets à la politique par défaut. Un projet peut aussi avoir
sa politique [surchargée pour lui seul](../usage/projects.md#politique-de-securite) : ces règles
jugent alors sa gate, fixent ses findings à corriger et l'intervalle de ses revues complètes.

La gate et le verdict des scans de pipeline appliquent la politique : `security-review-ci gate`,
`scan-codebase` et `scan-deps`, l'outil MCP `check_project_gate` et les éditeurs
([détail](gate.md#reponse-de-la-gate)). Le code de sortie reste `0` (passe), `1` (bloqué) ou `2`
(erreur).

## Avec `--fail-on`

`--fail-on` est facultatif. S'il est donné, il s'applique **en plus** de la politique : il ne peut
que rendre la gate plus stricte, jamais plus souple.

| Politique | `--fail-on` | Seuil appliqué |
|---|---|---|
| aucune | non donné | `high` |
| aucune | `medium` | `medium` |
| oui | non donné | la politique seule, y compris ses [findings à corriger](#findings-a-corriger) |
| oui | `critical` | la politique, et aucun finding critique ouvert |

Un ancien `security-review-ci` envoie toujours `--fail-on high` : avec une politique, cela y ajoute
le seuil `high`. Mettez le client à jour, sinon le pipeline continue de bloquer sur `high`.

L'API REST des politiques est dans
[Politiques de sécurité par l'API REST](../advanced/policies-api.md) ; les changements sont
tracés dans le [journal d'audit](../advanced/audit-log.md).
