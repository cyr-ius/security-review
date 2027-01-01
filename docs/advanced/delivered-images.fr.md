# Applications déjà livrées

Une application livrée avant la mise en place de Security Review n'a pas de pipeline qui la scanne.
Le script d'exemple
[`import_images.py`](https://github.com/sec-review/security-review/blob/master/examples/delivered-images/import_images.py)
lui donne un inventaire de dépendances à partir de ce qui a été livré (image, war...), sans son
pipeline : la page
[**Vulnérabilités**](../usage/vulnerabilities.md) indique alors lesquelles de ces applications une
nouvelle vulnérabilité touche.

**Aucun SBOM n'a besoin d'avoir été stocké**, le script obtient celui de chaque image auprès de :

- **JFrog Xray**, qui le génère à la demande depuis son index, sans télécharger l'image ;
- **[Syft](https://github.com/anchore/syft)**, qui télécharge l'image et l'analyse, quel que soit
  son registre (Harbor, Nexus, GitLab, Artifactory sans Xray...).

C'est un script à lancer vous-même : utilisez-le sans Xray, ou pour de nombreuses applications à la
fois. Avec Artifactory et Xray, le
[connecteur Artifactory](../usage/connectors/artifactory.md) importe les versions en production d'un
projet depuis l'interface web ; le [connecteur Harbor](../usage/connectors/harbor.md) aussi, avec les SBOM
de Harbor.

## Ce que dit une image

| Application | Dans l'image | À faire |
|---|---|---|
| Java (jar exécutable, war) | Les dépendances, transitives comprises | Importer l'image ou le war |
| Angular, compilée et servie par un serveur web (nginx, httpd...) | Du JavaScript compilé : **aucun paquet npm n'est identifiable** | Importer l'image : le script cherche les paquets dans son build-info ([voir plus bas](#applications-angular)) |

- Les paquets système (rpm, deb...) sont écartés : Security Review ne les vérifie pas. Continuez à
  les suivre avec votre scanner d'images.
- Un SBOM liste des dépendances, pas du code : une revue du code demande le dépôt.

## Prérequis

- Python 3.11 ou plus récent, `security-review-ci` ([installation](architecture/ci.md#installation)).
- L'un des deux :
    - Artifactory et Xray : les dépôts indexés, et un jeton d'accès avec la permission **Read** sur
      les dépôts et les builds ;
    - Syft : la commande `syft`, et un accès en lecture au registre (`docker login`).
- Un [jeton `ci`](architecture/ci.md#jeton-ci-et-projets-visibles) autorisé sur **tous** les projets à importer.
  La création du jeton crée les projets manquants.
- Une [base de vulnérabilités](../review/analysis/dependencies.md#base-de-vulnerabilites-hors-ligne-format-osv) avec les
  écosystèmes `Maven` et `npm`.

## 1. Lister les applications

### Depuis Artifactory

Aucun accès au cluster n'est nécessaire :

```bash
export XRAY_URL=https://company.jfrog.io XRAY_TOKEN=<token>
python3 import_images.py --list docker-prod-local --list libs-release-local > images.txt
```

La liste contient la dernière version livrée de chaque image, war et ear. **Relisez-la avant
l'import** : Artifactory ne sait pas quelle version est en service.

- Donnez le dépôt qui reçoit les versions mises en production, pas celui de tous les builds.
- Corrigez la version d'une ligne si une plus ancienne est en production, et retirez ce qui ne sert
  plus.
- Les jars ne sont pas listés, la plupart étant des bibliothèques : ajoutez la ligne d'un jar
  exécutable.

### Depuis le cluster

Avec un accès à Kubernetes, la liste est exacte. `oc` accepte les mêmes arguments :

```bash
kubectl get pods -n my-namespace \
  -o jsonpath='{range .items[*].status.containerStatuses[*]}{.imageID}{"\n"}{end}' \
  | sort -u > images.txt
```

`imageID` contient l'empreinte de l'image réellement exécutée, ce qu'un tag ne garantit pas.

### Nom du projet

Le projet est le nom de l'image, ou le dossier au-dessus de la version. Ajoutez un autre nom en fin de
ligne si le dépôt s'appelle autrement :

```text
docker-prod-local/acme/orders/1.4.2/manifest.json
libs-release-local/com/acme/billing-war/2.0.1/billing-war-2.0.1.war billing
registry.example.com/docker-prod/acme/stock-img@sha256:<digest> stock
```

Utilisez le nom du dépôt Git : le pipeline poursuivra plus tard le même projet. Plusieurs images d'un
projet sont enregistrées dans un seul scan.

## 2. Importer

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com SECREVIEW_CI_TOKEN=<ci token>

python3 import_images.py images.txt --dry-run   # lit les SBOM, n'enregistre rien
python3 import_images.py images.txt
python3 import_images.py images.txt --syft      # sans Xray : retirez les deux variables XRAY_
# code de sortie : 0 = toutes les images importées, 2 = au moins une ne l'est pas (NOT IMPORTED)
```

| Option | Effet |
|---|---|
| `--list` | Afficher les dernières versions d'un dépôt Artifactory, sans rien importer ; option répétable |
| `--branch` | Branche des rapports (`production` par défaut) |
| `--syft` | Analyser avec Syft toutes les images sans `XRAY_URL`, sinon seulement celles dont Xray ne donne pas le SBOM |
| `--cafile` | CA qui a signé le certificat de Xray |
| `--dry-run` | Compter les dépendances trouvées, sans rien enregistrer |

- **Non indexé par Xray** : indexez le dépôt dans Xray, ou ajoutez `--syft`. Syft ne lit que les
  lignes d'images avec leur empreinte (`@sha256:`), pas les chemins d'Artifactory.
- **Image sans aucune dépendance applicative** : elle est signalée et n'est pas enregistrée, car un
  inventaire vide ferait passer l'application pour saine.
- Les findings comptent dans la [gate](../review/gate.md) du projet, comme ceux de tout scan
  enregistré.
- Relancez l'import après chaque livraison, jusqu'à ce que le pipeline de l'application
  [scanne ses dépendances](architecture/ci.md) : les scans de la branche par défaut, quand elle est
  connue, remplacent alors ceux de `production`.

## Applications Angular

Les paquets npm ne sont pas dans l'image, mais le build-info publié dans Artifactory par son pipeline
peut les contenir. Le script le trouve avec les propriétés `build.name` et `build.number` de l'image :

| Build-info | Résultat |
|---|---|
| Avec un module npm (`jf npm ci` dans le build) | Les paquets sont importés, le `package-lock.json` est inutile |
| Avec la révision Git seulement (`jf rt build-add-git`) | `NOT IMPORTED`, avec le dépôt et le commit à scanner |
| Aucun | `NOT IMPORTED` : retrouvez le tag livré dans le dépôt |

Le build-info doit être dans le dépôt par défaut, pas dans celui d'un projet JFrog.

Dans les deux derniers cas, prenez le `package-lock.json` au commit ou au tag livré, sans rien
installer :

```bash
git -C orders-web show v1.4.2:package-lock.json > package-lock.json
security-review-ci scan-deps package-lock.json --project orders-web \
  --branch production --no-git --save --require-database
```

Si le front et le back partagent un projet, envoyez leurs fichiers dans **une seule** commande
`scan-deps` : deux scans sans commit ne s'additionnent pas, seul le dernier est l'inventaire du projet.

Une image qui exécute Node.js contient aussi les paquets de `npm` lui-même : le script y trouve des
dépendances, mais pas celles compilées dans l'application Angular.
