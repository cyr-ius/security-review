# Politiques de sécurité par l'API REST

Les [politiques de sécurité](../review/policies.md) se gèrent par l'API REST du serveur
Controller (`/api/v1`). Lire et écrire une politique demande la permission `policies.manage`, et
une écriture n'est possible que pour un utilisateur connecté à l'interface web, jamais avec un
jeton Bearer.

## Limites

| Élément | Limite |
|---|---|
| Politiques | 100 |
| Nom | 100 caractères, unique (sans tenir compte de la casse : `409` s'il est pris) |
| Description | 500 caractères |
| `blocked_categories`, `blocked_cwes`, `blocked_rule_ids` | 100 entrées de 60 caractères |
| `max_age_days` | 1 à 3650 |

Une CWE s'écrit `CWE-89` ; `89` et `cwe-89` sont acceptés. Une politique au plus est la politique
par défaut (`is_default`) : en marquer une autre remplace la précédente.

## Politiques

| Appel | Action |
|---|---|
| `GET /api/v1/policies` | Liste les politiques |
| `POST /api/v1/policies` | Crée une politique |
| `GET /api/v1/policies/{id}` | Lit une politique |
| `PUT /api/v1/policies/{id}` | Remplace une politique |
| `DELETE /api/v1/policies/{id}` | Supprime une politique : ses projets reviennent à la politique par défaut |
| `GET /api/v1/policies/fix-severity` | [Findings à corriger](../review/policies.md#findings-a-corriger) des projets sans politique : `value`, `env`, `env_set`, `effective` et `default_policy` (nom de la politique par défaut, qui le rend inutilisé) |
| `PUT /api/v1/policies/fix-severity` | Le règle : corps `{"value": "high"}`, `""` pour aucune sévérité, `null` pour supprimer la valeur enregistrée (422 quand `SECREVIEW_FIX_MIN_SEVERITY` est définie) ; même réglage que `PUT /api/v1/settings/fix-severity` |

```bash
curl -X POST https://secreview.example.com/api/v1/policies \
  -H 'Content-Type: application/json' -b cookies.txt -d '{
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
}'
```

Une politique renvoyée par l'API contient aussi :

- `projects` : les projets qu'elle juge (ceux à qui elle est attribuée et, pour la politique par
  défaut, ceux qui n'en ont aucune) ;
- `unblocked` : les findings critical ou high qu'elle laisse ouverts sans faire échouer sa gate
  (voir [Politique d'un projet](../review/policies.md#politique-dun-projet)), par exemple
  `[{"dimension": "dependencies", "severity": "high"}]`.

`unblocked` vaut `[]` quand la politique n'en laisse passer aucun, comme la politique ci-dessus,
dont les findings à corriger sont `high`.

La base garde au plus une politique par défaut. Une modification concurrente qui en créerait une
seconde est refusée (`422`) et peut être renvoyée.

## Politique d'un projet

| Appel | Action |
|---|---|
| `GET /api/v1/projects/{project}/policy` | Lit la politique d'un projet (tout lecteur du projet) ([champs](#champs-de-la-politique-dun-projet)) |
| `PUT /api/v1/projects/{project}/policy` | Affecte une politique : corps `{"policy_id": 3}`, ou `{"policy_id": null}` pour la politique par défaut ; un changement supprime la surcharge du projet |
| `PUT /api/v1/projects/{project}/policy/override` | Surcharge les règles de la politique pour ce projet seul : corps `{"rules": {...}}` (mêmes règles qu'une politique) ; `422` quand aucune politique ne s'applique au projet |
| `DELETE /api/v1/projects/{project}/policy/override` | Revient aux règles de la politique |
| `GET /api/v1/projects/{project}/gate` | Gate d'un projet, pour tout lecteur du projet : la réponse de la [gate du pipeline](../review/gate.md#reponse-de-la-gate) sans `fail_on` (`passed`, `policy`, `violations`...) |
| `GET /api/v1/projects/{project}/gate/findings` | Findings qui bloquent cette gate, les plus graves d'abord (`limit`, plafonné par `SECREVIEW_MAX_LIST_LIMIT` ; `total` les compte tous) |

### Champs de la politique d'un projet

`GET …/policy` répond `{"project", "assigned", "policy", "override"}` :

- `assigned` est faux quand le projet suit la politique par défaut ;
- `override` contient les règles surchargées pour le projet (`null` : celles de la politique).

### Règles de la surcharge

- La surcharge et sa suppression demandent `policies.manage` et une session web, comme
  l'affectation.
- La gate répond alors `"policy": {"id", "name", "overridden": true}`.
- Une surcharge est ignorée tant qu'aucune politique ne s'applique au projet (ni politique par
  défaut, ni politique affectée).

Une surcharge est aussi supprimée quand la politique pour laquelle elle a été écrite cesse de juger
le projet :

- cette politique est supprimée ;
- ou, pour un projet qui suit la politique par défaut, une autre politique devient la politique par
  défaut.

L'événement d'audit de la politique liste ces projets dans `overrides_dropped`.

### État de la gate dans la liste des projets

`GET /api/v1/projects` donne à chaque projet ces champs, sans les violations :

| Champ | Contenu |
|---|---|
| `gate_passed` | Verdict de la gate |
| `gate_blocking_findings` | Findings qui la bloquent |
| `gate_policy` | Nom de la politique, `null` sans politique |
| `gate_fail_on` | Seuil de sévérité de la gate |

`gate_fail_on` vaut les findings à corriger de la politique, `null` quand ils sont vides. Sans
politique, c'est le réglage des projets sans politique, sinon `high`.

## Audit et base de données

Ces événements sont tracés dans le [journal d'audit](audit-log.md) :

- `policy.created`, `policy.updated` (avec les règles avant et après), `policy.deleted` ;
- `project.policy_changed`, `project.policy_overridden` (avec les règles avant et après).

Dans la [base de données](database.md) :

| Objet | Contenu | Révision Alembic |
|---|---|---|
| Table `securitypolicy`, colonne `project.policy_id` | Politiques | `0060` |
| Colonne `project.policy_rules` | Surcharges | `0061` |
| Index unique `ix_securitypolicy_default` | Une seule politique par défaut | `0062` |
