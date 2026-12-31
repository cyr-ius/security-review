# Vulnérabilités

La page **Vulnérabilités** (`reports.read`) répond à deux questions :

- une nouvelle vulnérabilité vient d'être publiée : **lesquels de nos projets sont impactés ?**
- ce paquet, ou cette version du paquet, **est-il connu comme vulnérable ?**

Elle compare la [base OSV](../review/analysis/dependencies.md#base-de-vulnerabilites-hors-ligne-format-osv)
du serveur Controller aux composants du dernier scan de dépendances de chaque projet. Une
vulnérabilité publiée après ce scan est trouvée **sans rescanner**, dès que la base est mise à
jour.

## Projets impactés

Sans recherche, la page liste les avis qui touchent au moins un de vos projets, les derniers
publiés d'abord. Le bouton de la colonne **Projets** affiche, pour chaque projet, la version
vulnérable, le fichier, la version vers laquelle monter et le scan dont elle provient.

Vous ne voyez que les projets que vous pouvez lire. Le statut des findings n'est pas pris en
compte : un projet dont le risque a été accepté reste listé.

## Rechercher un paquet ou une CVE

Saisissez dans le champ de la barre du haut : sur la page elle-même, ou depuis toute autre page
après Ctrl+Maj+K, où une CVE, une GHSA ou `paquet@version` propose d'abord la base de
vulnérabilités.

| Saisie | Pour |
|---|---|
| `lodash` | Lister les avis des paquets dont le nom contient ce texte, le nom exact d'abord |
| `lodash@4.17.20`, `log4j-core@2.14.1` | Lister uniquement les avis qui touchent cette version (le groupe d'un artefact Maven et le scope d'un paquet npm peuvent être omis) |
| `CVE-2021-44228`, `GHSA-jfh8-c2jp-5v3q` | Trouver un avis par son identifiant ou l'un de ses alias |
| `vuln:lodash` | Depuis toute page, proposer uniquement la base de vulnérabilités |

La recherche porte sur toute la base, y compris les avis qui ne touchent aucun de vos projets. La
page trie par sévérité ou date de publication et filtre sur la sévérité.

## Projets non vérifiés

Un projet dont les dépendances sont inconnues **peut être impacté** : la page compte et nomme ces
projets au lieu de les présenter comme sains. Pour qu'un projet soit vérifié, enregistrez son scan
de dépendances depuis son pipeline, à chaque changement de la branche par défaut :

```bash
security-review-ci scan-deps uv.lock web/package-lock.json --project my-project --save
```

- Seuls les scans enregistrés par [`security-review-ci`](../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps)
  conservent les composants (jusqu'à `SECREVIEW_MAX_DEPENDENCY_INVENTORY`), pas une revue
  enregistrée par un agent.
- La page lit le dernier scan de la branche par défaut du projet, ou de toute branche quand la
  branche par défaut est inconnue ou n'a jamais été scannée. Plusieurs scans d'un même commit
  s'additionnent.
- Seules les versions exactes sont comparées : scannez le lockfile ou un SBOM, car une plage
  (`requests>=2`) n'a pas de version.
- La [purge](../advanced/database.md#conservation-des-rapports-sans-findings) conserve ces scans,
  même sans findings.

La date de publication (**Publié le**) est vide pour les avis importés avant la version 15.15,
jusqu'à la prochaine mise à jour de la base.

## API REST

`GET /api/v1/vulnerabilities` renvoie les mêmes données, par exemple pour un script qui surveille
les nouveaux avis, avec un [jeton API](tokens.md) :

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/vulnerabilities?search=CVE-2021-44228"
```

| Paramètre | Valeur |
|---|---|
| `search` | Paquet, `paquet@version` ou identifiant d'avis ; absent : ce qui touche les projets |
| `severity` | `critical`, `high`, `medium` ou `low`, peut être répété |
| `sort_by`, `sort_direction` | `published` (par défaut) ou `severity` ; `desc` (par défaut) ou `asc` |
| `limit`, `offset` | Page (50 par défaut, au plus `SECREVIEW_MAX_LIST_LIMIT`) |

Chaque avis a ses `impacts` (projet, paquet, version, fichier, `recommended_upgrade`,
`report_id`) ; `projects_unchecked` nomme les projets non vérifiés, à traiter comme « inconnus ».
