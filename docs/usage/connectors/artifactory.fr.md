# Artifactory

Le connecteur **Artifactory** fonctionne dans l'autre sens : il n'envoie rien, il **importe les
dépendances des applications déjà livrées**. Un projet sans pipeline obtient ainsi un inventaire,
que la page [**Vulnérabilités**](../vulnerabilities.md) compare à chaque nouvel avis.

Il lit Artifactory et **JFrog Xray**, qui génère le SBOM d'une version à la demande : aucun SBOM n'a
besoin d'avoir été stocké, et rien d'autre que ce SBOM n'est téléchargé. Sans Xray, ou pour des
centaines d'applications à la fois, utilisez le
[script d'import](../../advanced/delivered-images.md).

## Connexion

Un administrateur remplit l'onglet **Connexion** de la carte, puis **Tester la connexion**, qui
vérifie à la fois Artifactory et Xray :

| Champ | Valeur |
|---|---|
| URL | L'adresse de la plateforme JFrog, en HTTPS (`https://acme.jfrog.io`), sans `/artifactory` ni `/xray` |
| **Jeton d'accès** | Un jeton avec la permission *Read* sur les dépôts ci-dessous et sur les builds. Aucun autre droit n'est nécessaire |
| **Dépôts** | Les dépôts des versions mises en production, séparés par des virgules (`docker-prod-local, libs-release-local`), 20 au plus. Aucun autre n'est lu. Ils doivent être indexés par Xray |

Activez ensuite le connecteur.

## Associer les applications

Dans l'onglet **Projets**, un administrateur associe chaque projet aux applications qu'il livre (10
au plus) : recherchez une partie du chemin (`acme/orders`), choisissez l'application, puis le projet.
Si le projet n'existe pas encore, choisissez **+ Nouveau projet…** (permission `projects.create`) et
donnez-lui le nom de son dépôt Git : ses prochaines revues rejoindront ainsi le même projet.

Une application est le dossier qui contient ses versions :

| Livraison | Application | Version |
|---|---|---|
| Image | `docker-prod-local/acme/orders` | `1.4.2` |
| war, ear ou jar au format Maven | `libs-release-local/com/acme/orders` | `1.4.2` |

Seuls les administrateurs recherchent dans les dépôts : les membres d'un projet ne voient
d'Artifactory que les versions de leurs propres applications.

## Importer la version en production

La page du projet affiche alors la carte **Applications livrées**. Un membre autorisé à enregistrer
des rapports (`reports.write`) :

1. clique sur **Choisir les versions** ;
2. choisit la version en production de **chaque** application ;
3. clique sur **Importer**.

L'import enregistre un scan de dépendances du projet, sur la branche `production`, qui devient son
inventaire. Importez de nouveau après chaque livraison : Artifactory ne sait pas quelle version
tourne, rien n'est donc importé tout seul.

- **Tout ou rien** : si les dépendances d'une application ne peuvent pas être lues, rien n'est
  enregistré. Un inventaire partiel ferait passer le projet pour sûr.
- **Les paquets système** d'une image (rpm, deb...) sont écartés : Security Review ne les vérifie
  pas.
- **Le dernier scan de dépendances d'un projet est son inventaire**, quelle que soit sa source. Une
  fois le projet doté d'un pipeline qui lance `scan-deps`, n'importez plus, ou utilisez un projet
  séparé.

## Front-ends compilés (Angular...)

L'image d'un front-end compilé ne contient plus aucun paquet npm. L'import les lit alors dans le
**build-info** de l'image, si son pipeline en a publié un avec son module npm.

Sinon, l'import est refusé, avec le dépôt Git et le commit quand le build-info les donne : scannez
ce commit avec [`security-review-ci scan-deps`](../../advanced/architecture/ci.md).

## En cas d'échec

| Message | Cause |
|---|---|
| `not_indexed` | Xray n'a pas indexé cette version : indexez son dépôt, ou la version dépasse la conservation de Xray |
| `no_dependency` | Aucune dépendance applicative dans cette version, ni dans son build-info |
| `in_progress` | Un autre import est en cours : réessayez dans un instant |
| `disabled`, `not_configured` | Le connecteur est désactivé, ou sa connexion est incomplète |
| `not_listed` | Le dépôt n'est pas dans la liste de la connexion |

Les variables, les limites et l'API REST sont dans
[Connecteurs en détail](../../advanced/connectors.md#artifactory).
