# Harbor

Le connecteur **Harbor** n'envoie rien : comme [Artifactory](artifactory.md), il **importe les dépendances
des images déjà livrées**. Un projet sans pipeline obtient ainsi un inventaire, que la page
[**Vulnérabilités**](../vulnerabilities.md) compare à chaque nouvel avis.

Il lit le SBOM que Harbor a généré pour chaque image (Harbor 2.11 ou plus récent). L'image elle-même n'est
jamais téléchargée.

## Avant de commencer

Dans chaque projet Harbor qui reçoit les images mises en production :

1. cochez **SBOM generation** dans l'onglet **Configuration** : les images poussées ensuite reçoivent leur
   SBOM ;
2. pour une image déjà présente, sélectionnez-la et cliquez sur **Generate SBOM** ;
3. créez un **compte robot** avec les permissions *read* sur les dépôts (repository), les artefacts
   (artifact) et leurs compléments (artifact addition), et *list* sur les deux premiers.

## Connexion

Un administrateur remplit l'onglet **Connexion** de la carte, clique sur **Tester la connexion**, puis
active le connecteur :

| Champ | Valeur |
|---|---|
| URL | L'adresse de Harbor, en HTTPS (`https://harbor.acme.example`) |
| **Compte robot** | Son nom complet, préfixe compris (`robot$secreview`) |
| **Secret** | Le secret affiché à la création du compte |
| **Projets Harbor** | Les projets à lire, séparés par des virgules (`prod, shared`), 20 au plus. Aucun autre n'est lu |

## Associer les applications

Tout se passe [comme pour Artifactory](artifactory.md#associer-les-applications) : dans l'onglet
**Projets**, un administrateur associe chaque projet à ses applications, une par une ou en nombre, et
décide des demandes des membres.

Une application est un dépôt avec son projet Harbor, une version est un tag :

| Application | Version |
|---|---|
| `prod/acme/orders` | `1.4.2` |

La **version en production** peut être :

| Choix | Quand l'utiliser |
|---|---|
| **Choisie à la main** (défaut) | Harbor ne dit pas quelle version tourne |
| **Dernière version livrée** | Le projet ne reçoit que les images mises en production |
| **Label…** | Le pipeline ajoute un label Harbor à l'image en production (`production`). La dernière image qui l'a l'emporte |

Seules les 100 dernières images taguées d'une application sont lues.

## Importer la version en production

Dans la page du projet, comme [pour Artifactory](artifactory.md#importer-la-version-en-production). Un
projet peut avoir des applications des deux : elles sont importées ensemble.

- Pour une image construite pour plusieurs plateformes, celle de `linux/amd64` est lue, sinon la première.
- Les paquets système sont écartés.
- L'image d'un front-end compilé (Angular...) ne contient plus aucun paquet npm : son import est refusé.
  Scannez son lockfile avec [`security-review-ci scan-deps`](../../advanced/architecture/ci.md).

## En cas d'échec

| Message | Cause |
|---|---|
| `not_indexed` | Harbor n'a pas de SBOM de cette image : générez-le, puis importez de nouveau |
| `no_dependency` | Aucune dépendance applicative dans cette image |
| `not_listed` | Le projet Harbor n'est pas dans la liste de la connexion |
| `auth` | Le secret est faux ou expiré, ou il manque une permission au compte robot |

Les variables et les limites sont dans [Connecteurs en détail](../../advanced/connectors.md#harbor).
