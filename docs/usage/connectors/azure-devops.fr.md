# Azure DevOps

Le connecteur **Azure DevOps** crée un **élément de travail Azure Boards** pour chaque finding envoyé, sur
Azure DevOps Services ou Server. Les variables sont dans
[Connecteurs en détail](../../advanced/connectors.md#azure-devops).

## Connexion

| Champ | Valeur |
|---|---|
| URL | L'adresse de l'organisation, en HTTPS (`https://dev.azure.com/acme`), ou de la collection d'un serveur |
| **Jeton d'accès personnel** | Un jeton avec le scope *Work Items (read and write)* |
| **Type d'élément de travail** | `Bug` par défaut ; `Issue` avec le processus *Basic*, qui n'a pas de *Bug* |

Le compte du jeton a seulement besoin de créer des éléments de travail dans les projets utilisés. Un jeton
expire : l'envoi échoue alors, et la cloche le signale.

## Destination

La destination d'un projet est le **nom du projet Azure DevOps** (`Shop`), comme dans son adresse.

## Contenu d'un élément de travail

- **Titre** : `[HIGH] shop-api: SQL injection` ;
- **Description** (et **Repro Steps** d'un *Bug*) : le projet, la criticité, l'emplacement, la règle, la
  CWE, la branche, le commit et un lien vers le rapport, puis la description, la preuve et la
  recommandation du finding ;
- **Tags** : `security-review` et `severity-<criticité>`.

Les textes écrits par les agents sont affichés tels quels : jamais comme du HTML (liens, images).
