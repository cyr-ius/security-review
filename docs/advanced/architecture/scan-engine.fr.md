# Moteurs de scan

Avec de nombreux développeurs, les scans de code des pipelines (`security-review-ci scan-codebase`,
et [`scan_codebase`](../../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase)
des agents) et les [fragments de `scan_code` délégués par le serveur MCP](../../review/analysis/opengrep.md#scans-de-fragments-scan_code)
prennent le processeur et la mémoire du serveur Controller : les règles internes tournent dans son
processus, OpenGrep dans ses sous-processus. Les **moteurs de scan** (`security-review-scan-engine`)
reprennent ce travail, avec autant de réplicas que nécessaire. Ils sont **facultatifs** : sans
eux, le serveur Controller scanne lui-même, comme avant.

```mermaid
flowchart LR
    ci(["security-review-ci"]) -- "jeton ci" --> ctl
    mcp(["Serveur MCP<br/>scan_code"]) -- "jeton de l'appelant" --> ctl
    subgraph ctl["Serveur Controller"]
        ctlr["/api/v1/ci/scan/code<br/>/api/v1/scan/content"]
    end
    ctl -- "secret partagé<br/>POST /engine/v1/scan<br/>(URL donnée à l'enrôlement)" --> eng
    eng -. "enrôlement, battement de cœur, règles<br/>jeton OAuth" .-> ctl
    subgraph eng["Moteurs de scan × N"]
        engr["règles + OpenGrep"]
    end
    ctl --> db[("PostgreSQL")]
```

| | Serveur Controller | Moteur de scan |
|---|---|---|
| Rôle | Authentification, tickets de scan, droits sur les projets, rapports, SARIF, verdict | Règles et OpenGrep sur les fichiers reçus, rien d'autre |
| Base de données | Lecture et écriture | **Aucune** : il lit les règles par l'API REST du serveur Controller |
| Règles et règles OpenGrep | Les gère et les sert aux moteurs | Les copie et cherche des règles plus récentes avant chaque scan |
| Identifiants | Enrôle les moteurs, émet leurs jetons d'accès | Secret partagé pour s'enrôler, puis son propre jeton d'accès OAuth |
| Adresses | Aucune à configurer : il envoie chaque scan à un moteur enrôlé et actif | Donne sa propre URL en s'enrôlant |
| Clients | Personnes, pipelines, serveur MCP | Le serveur Controller seulement |

Le scan des dépendances (`scan-deps`) reste sur le serveur Controller : il lit la base d'avis de
vulnérabilité.

## Activation

!!! tip "Exemples prêts à l'emploi"
    - **Docker Compose** : [`docker-compose.scan-engines.yml`](https://github.com/sec-review/security-review/blob/{{ release_tag }}/examples/docker/docker-compose.scan-engines.yml),
      le déploiement complet avec deux moteurs. Voir [Docker : moteurs de scan](../deployment/docker.md#moteurs-de-scan).
    - **Kubernetes** : [`scan-engine.yaml`](https://github.com/sec-review/security-review/blob/{{ release_tag }}/examples/kubernetes/scan-engine.yaml), deux réplicas.
      Voir [Kubernetes : moteurs de scan](../deployment/kubernetes.md#moteurs-de-scan).

1. Générez un secret partagé par le serveur Controller et les moteurs :

    ```bash
    openssl rand -hex 32
    ```

2. Donnez-le au serveur Controller : il active les moteurs. **Aucune adresse des moteurs** n'est
   nécessaire, ni répartiteur de charge devant eux :

    ```bash
    SECREVIEW_SCAN_ENGINE_TOKEN=<secret>
    ```

3. Démarrez les moteurs avec le même secret, l'adresse interne du serveur Controller et les
   réglages OpenGrep (les `SECREVIEW_OPENGREP_*` s'appliquent désormais aux moteurs). Ils n'ont
   besoin d'**aucune base de données** :

    ```bash
    SECREVIEW_SCAN_ENGINE_TOKEN=<secret> \
    SECREVIEW_CONTROLLER_URL=http://controller:8000 \
    security-review-scan-engine --host 0.0.0.0 --port 8000
    ```

    Avec l'image : `docker run -e SECREVIEW_OPENGREP_ENABLED=true ... ghcr.io/sec-review/security-review:latest scan-engine` ;
    avec Compose : le fichier [`examples/docker/docker-compose.scan-engines.yml`](https://github.com/sec-review/security-review/blob/{{ release_tag }}/examples/docker/docker-compose.scan-engines.yml), le déploiement
    complet avec deux moteurs (voir [Docker](../deployment/docker.md#moteurs-de-scan)) ;
    sur Kubernetes : [`examples/kubernetes/scan-engine.yaml`](https://github.com/sec-review/security-review/blob/{{ release_tag }}/examples/kubernetes/scan-engine.yaml) (deux réplicas, Deployment et
    NetworkPolicy, l'IP du pod donnée dans `SECREVIEW_SCAN_ENGINE_ADVERTISE_URL`, voir
    [Kubernetes](../deployment/kubernetes.md#moteurs-de-scan)).

4. Les moteurs prennent les règles OpenGrep dans la base du serveur Controller : les règles par
   défaut y sont installées à son démarrage. Lancez-le avec la même version que les moteurs ; son
   image valide les règles OpenGrep créées ou modifiées dans l'interface web, OpenGrep activé ou
   non. Activez-y aussi OpenGrep (`SECREVIEW_OPENGREP_ENABLED=true`) pour les scans qu'il exécute
   quand aucun moteur ne répond.

Un moteur refuse de démarrer sans le secret ou sans `SECREVIEW_CONTROLLER_URL`, lue dans
son environnement uniquement, jamais dans un fichier `.env`. `SECREVIEW_PUBLIC_URL`, si elle est
définie sur un moteur, l'emporte sur `SECREVIEW_CONTROLLER_URL`.

| Variable | Défaut | Où | Rôle |
|---|---|---|---|
| `SECREVIEW_SCAN_ENGINE_TOKEN` | — | les deux | Secret partagé, 32 caractères au moins : les scans envoyés aux moteurs, et leur enrôlement. Défini sur le serveur Controller, il active les moteurs ; absent : le serveur Controller scanne lui-même |
| `SECREVIEW_SCAN_ENGINE_NETWORKS` | réseaux privés et de bouclage | Serveur Controller | Réseaux (CIDR) où les moteurs peuvent annoncer leur adresse : une adresse IP de l'un d'eux, jamais un nom d'hôte |
| `SECREVIEW_SCAN_ENGINE_TIMEOUT_SECONDS` | `660` | Serveur Controller | Durée maximale d'un scan par un moteur, au-delà de `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` des moteurs |
| `SECREVIEW_SCAN_ENGINE_FALLBACK` | `refuse` | Serveur Controller | Quand aucun moteur ne répond : refuser le scan (`refuse`) ou scanner localement (`local`) ; non définie, réglée dans la page [**Activité**](../../usage/activity.md#moteurs-de-scan) |
| `SECREVIEW_SCAN_ENGINE_ACCESS_TOKEN_MINUTES` | `15` | Serveur Controller | Durée de validité du jeton d'accès OAuth d'un moteur (1 à 1440) |
| `SECREVIEW_SCAN_ENGINE_RETENTION_DAYS` | `7` | Serveur Controller | Un moteur absent depuis ce nombre de jours est supprimé (1 à 365) |
| `SECREVIEW_CONTROLLER_URL` | — | Moteur de scan | Adresse interne du serveur Controller, où le moteur s'enrôle et lit les règles (obligatoire) |
| `SECREVIEW_SCAN_ENGINE_ADVERTISE_URL` | adresse IP du nom d'hôte et port d'écoute | Moteur de scan | URL racine où le serveur Controller envoie les scans à ce moteur, donnée à son enrôlement (par ex. `http://10.42.0.17:8000`, l'IP du pod) |

## Enrôlement et jetons d'accès

Un moteur ne lit aucune base de données. À son démarrage, chaque réplica :

1. **s'enrôle** auprès du serveur Controller : `POST /engine/v1/enroll` avec le secret partagé,
   son nom (nom d'hôte), sa version et **son URL**, où le serveur Controller lui envoie les scans. Le serveur Controller lui attribue son propre client OAuth,
   un identifiant (`eng_…`) et un secret client, donnés une seule fois et gardés uniquement en
   mémoire par le moteur ;
2. obtient un **jeton d'accès** par le flux OAuth 2.0 `client_credentials`
   (`POST /engine/v1/token`, client authentifié en HTTP Basic), valable
   `SECREVIEW_SCAN_ENGINE_ACCESS_TOKEN_MINUTES`. Il le renouvelle avant son expiration, en tâche de
   fond, ce qui indique aussi au serveur Controller qu'il est actif ;
3. envoie un **battement de cœur** avec ses créneaux OpenGrep libres, sa capacité, les scans et
   fichiers en cours de traitement et ce qu'il a fait depuis son démarrage (scans de code,
   fragments, fichiers, échecs, scans refusés car occupé) (`POST /api/v1/engine/heartbeat`) :
   toutes les 30 secondes au repos, toutes les 5 secondes pendant un scan, et aussitôt (au plus une
   fois par seconde) quand un scan commence ou se termine ;
4. lit les règles avec ce jeton par l'API REST du serveur Controller (`/api/v1/engine/*`, voir
   [Règles](#regles)) ;
5. quand il s'arrête (`SIGTERM` : mise à jour progressive, nœud drainé, réduction du nombre de
   réplicas), une fois ses scans en cours terminés, **se retire** du serveur Controller
   (`DELETE /api/v1/engine/self` avec son jeton d'accès), qui l'oublie aussitôt. À son prochain
   démarrage, sur le même nœud ou sur un autre, il s'enrôle comme un nouveau moteur : les moteurs
   arrêtés ne s'accumulent pas sur la page **Activité**.

## Comment les scans parviennent aux moteurs

Le serveur Controller n'a besoin d'aucune adresse des moteurs : il envoie chaque scan de code ou
fragment de `scan_code` à `POST /engine/v1/scan` à l'URL d'un moteur **actif**, dont le dernier
battement de cœur date de moins de 90 secondes, **celui qui a le plus de créneaux libres** pour ce
type de scan d'abord (ordre aléatoire entre égaux). Un moteur occupé ou injoignable est remplacé par
le suivant, jusqu'à 3 moteurs par scan. Plusieurs réplicas du serveur Controller partagent cette
liste (elle est en base).

L'URL d'un moteur doit avoir une **adresse IP** comme hôte, dans `SECREVIEW_SCAN_ENGINE_NETWORKS`
(réseaux privés et de bouclage par défaut), vérifiée à son enrôlement : les fichiers des scans de
code ne partent jamais vers un nom d'hôte, ni hors de ces réseaux. Sans
`SECREVIEW_SCAN_ENGINE_ADVERTISE_URL`, un moteur donne l'adresse IP de son nom d'hôte (l'IP de son
pod ou de son conteneur) et son port d'écoute, en `https` quand [TLS](../tls.md) y est activé.

Le jeton d'accès d'un moteur a le rôle `engine` : il n'atteint que les routes sous
`/api/v1/engine/`, et aucun autre identifiant (session, jeton `admin` ou `api`) ne les atteint.
Le secret partagé ne sert qu'à l'enrôlement et aux scans envoyés par le serveur Controller.

Si le serveur Controller est injoignable au démarrage d'un moteur, celui-ci s'enrôle à son premier
scan.

## Administration

Les moteurs enrôlés sont listés et révoqués dans la section **Moteurs de scan** de la page
[**Activité**](../../usage/activity.md) (permission `settings.manage`), qui montre aussi le
[diagramme d'activité](../../usage/activity.md#diagramme-dactivite), et par `security-review-controller engine list` : nom, version,
état (actif tant que son battement de cœur est récent), URL, créneaux libres, date d'enrôlement et
dernière activité, jamais un secret.

- **Révoquer** un moteur (page, ou `security-review-controller engine revoke <id>`) : son client et
  son jeton d'accès cessent aussitôt de fonctionner, il ne reçoit plus de scans, et ses scans
  échouent. Il ne se réenrôle pas
  de lui-même : il ne s'enrôle de nouveau qu'à son redémarrage. Pour écarter tous les moteurs,
  changez le secret partagé.
- Un moteur qui s'arrête normalement se retire de lui-même : il n'y a rien à révoquer.
- Un moteur absent depuis `SECREVIEW_SCAN_ENGINE_RETENTION_DAYS` (un réplica disparu sans se
  retirer : plantage, processus tué, nœud perdu, serveur Controller injoignable à son arrêt) est
  supprimé au prochain enrôlement ou à la prochaine consultation de la liste. D'ici là, il reste
  listé, inactif, et ne reçoit aucun scan.

Les enrôlements, révocations, retraits et suppressions sont inscrits au
[journal d'audit](../audit-log.md) (`scan_engine.enrolled`, `scan_engine.revoked`,
`scan_engine.left`, `scan_engine.expired`).

## Règles

Avant chaque scan, un moteur met à jour sa copie des règles du serveur Controller :

- **Règles internes** : `GET /api/v1/engine/rules` avec l'empreinte de sa copie (`If-None-Match`).
  Si rien n'a changé, le serveur Controller répond `304`. Sinon, il renvoie les règles actives
  (sans les règles désactivées), que le moteur valide de nouveau (expressions régulières comprises)
  avant de s'en servir.
- **Règles OpenGrep** (quand OpenGrep est activé sur le moteur) :
  `GET /api/v1/engine/opengrep-rules` renvoie le SHA-256 de chaque règle, ou `304` si rien n'a
  changé. Le moteur les compare à sa copie et ne télécharge **que les règles nouvelles ou
  modifiées** (`POST`, par lots de 20), vérifie chacune avec son empreinte et retire les règles
  supprimées. Il écrit cette nouvelle version des règles à côté de la précédente dans
  `SECREVIEW_OPENGREP_RULES_DIR` (un cache local, accessible en écriture au moteur) : les
  scans en cours gardent les règles avec lesquelles ils ont commencé, et la version précédente est
  supprimée à la fin du dernier d'entre eux.

Les règles modifiées sur le serveur Controller (interface web, CLI, propositions OpenGrep
approuvées) atteignent donc les moteurs **à leur scan suivant**. Quand le serveur Controller ne
répond pas, le moteur scanne avec la copie dont il dispose (et journalise un avertissement), sans
redemander pendant 10 secondes ; sans aucune copie, il ne peut pas scanner et le serveur Controller
le considère comme indisponible (voir plus bas). Ces requêtes ne sont pas soumises à la
[limitation des requêtes](../../reference/configuration.md#limitation-des-requetes) de l'API REST : seules
les requêtes refusées (jeton d'accès invalide) comptent.

## Fichiers déjà scannés

Le serveur Controller [reprend le résultat d'un scan
récent](../../review/analysis/scan-codebase.md#fichiers-deja-scannes) des mêmes fichiers avec les mêmes
règles, sans appeler de moteur. La version d'OpenGrep et les réglages des moteurs peuvent différer, et
le serveur Controller ne les connaît pas : il garde chaque résultat sous l'identifiant du moteur qui l'a
trouvé.

- Un moteur reçoit un nouvel identifiant à chaque démarrage : après une mise à jour ou un changement de
  ses réglages, ses anciens résultats ne servent plus. Ceux d'un moteur arrêté, révoqué ou inactif non
  plus.
- Avec des moteurs réglés différemment, le résultat repris est celui de l'un des moteurs actifs, dont
  n'importe lequel aurait pu recevoir le scan.
- Un moteur indique avec chaque résultat si OpenGrep a abandonné des règles et quelles règles il a
  utilisées. Un résultat trouvé avec d'autres règles que les règles actuelles n'est pas gardé, ni aucun
  résultat d'un moteur d'une version antérieure, qui n'indique ni l'un ni l'autre : mettez à jour les
  moteurs avec le serveur Controller.

`secreview_scan_engine_requests_total` ne compte pas un résultat repris : aucun moteur n'a été appelé.

## Quand un moteur ne répond pas

| Situation | Réponse au client |
|---|---|
| Moteur injoignable, en échec, révoqué, sans règles ou réponse inattendue, `SECREVIEW_SCAN_ENGINE_FALLBACK=refuse` (défaut) | `503` avec `Retry-After` : le serveur Controller reste déchargé |
| Idem, avec `SECREVIEW_SCAN_ENGINE_FALLBACK=local` | Le serveur Controller scanne lui-même (règles, et OpenGrep s'il y est activé) |
| Moteur occupé (tous ses créneaux OpenGrep pris) | `503` avec `Retry-After`, jamais de scan local |
| Fichiers au-delà des limites du moteur | `422` avec le motif |

Pour un fragment de `scan_code`, un `503` fait scanner le serveur MCP avec ses propres règles,
comme lorsque le serveur Controller ne peut pas répondre. `security-review-ci` renvoie un scan
refusé avec `503` et `Retry-After` (`--busy-retries`, voir [Client de pipeline](ci.md)). Il est
rarement refusé : il attend d'abord son tour dans la
[file d'attente des scans de code](ci.md#file-dattente-des-scans-de-code), qui laisse tourner autant de
scans que les moteurs actifs ont de créneaux.

Les scans envoyés aux moteurs sont comptés par `secreview_scan_engine_requests_total` (voir
[Métriques Prometheus](../../reference/metrics.md)).

## Dimensionnement

Chaque moteur exécute `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` scans de dépôt et
`SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS` fragments en même temps : un scan de dépôt
avec `SECREVIEW_OPENGREP_JOBS` cœurs et `SECREVIEW_OPENGREP_MAX_MEMORY_MB` de mémoire, un fragment
avec un cœur et `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` (4 Gio en tout par défaut). Ajoutez
des réplicas plutôt que d'augmenter ces valeurs. Un moteur ne garde aucun état : on peut ajouter ou
retirer des réplicas à tout moment (chaque nouveau réplica s'enrôle, un réplica disparu ne reçoit
plus de scans 90 secondes après son dernier battement de cœur). Chaque scan coûte au serveur
Controller deux requêtes courtes (`304` si les règles n'ont pas changé).

### Durée et mémoire d'un scan

C'est la quantité de code qui compte, plus que le nombre de fichiers. Un scan complet par un moteur
avec les réglages par défaut (2 jobs, analyse entre fichiers), hors attente :

| Code envoyé | Exemple | Durée | Mémoire du moteur | Scans par heure et par moteur |
|---|---|---|---|---|
| Jusqu'à 5 Mo, 1 000 fichiers, 130 000 lignes | RailsGoat, Juice Shop, WebGoat | 10 s à 2 min 30 | 0,5 à 1 Gio | 25 à 300 |
| 15 à 25 Mo, 2 000 à 4 000 fichiers, 300 000 à 600 000 lignes | BookStack, Django, Gitea | 1 à 2 min | 1 à 2 Gio | 30 à 60 |
| 32 Mo, 10 000 fichiers, 800 000 lignes | Spring Boot | 2 min | 1,7 Gio | 28 |
| 45 Mo, 2 800 fichiers | Mattermost, serveur seul | 3 min 50 | 2,5 Gio | 16 |
| 96 Mo, 10 000 fichiers, 2,4 millions de lignes | Mattermost, entier | 6 min | 3,5 Gio | Refusé par défaut : au-dessus de `SECREVIEW_MAX_SCAN_REQUEST_MB` (64) |

Un projet qui contient beaucoup de JavaScript recopié (WebGoat) prend plus de temps que sa taille ne
le laisse penser : excluez le code tiers (`--exclude`).

Le nombre de moteurs pour l'heure de pointe, avec 30 % de marge, est le nombre de scans de cette heure
× les minutes d'un scan ÷ 60 ÷ 0,7 :

| Scans dans l'heure de pointe | Scans de 1 min | Scans de 2 min | Scans de 4 min |
|---|---|---|---|
| 20 | 1 | 1 | 2 |
| 60 | 2 | 3 | 6 |
| 200 | 5 | 10 | 20 |

Avec moins de moteurs, aucun scan n'est perdu : il attend son tour plus longtemps. Un moteur a tenu
60 scans de BookStack par heure avec 1, 2 ou 4 clients simultanés, sans refus ; avec 4 clients, le
dernier a attendu 4 minutes. Son client abandonne après `--queue-wait` (15 minutes par défaut).

**Placez les moteurs sur des machines différentes.** Deux moteurs sur la même machine à 8 cœurs ont
donné 82 à 89 scans par heure au lieu de 60 avec un seul, et non 120 : ils se ralentissent.

**Plus de jobs aide peu**, et prend plus de mémoire (OpenGrep et règles intégrées, en secondes) :

| Projet | 2 jobs | 4 jobs | 8 jobs |
|---|---|---|---|
| Django | 109 s, 1,0 Gio | 85 s, 1,1 Gio | 77 s, 1,3 Gio |
| Gitea | 114 s, 1,9 Gio | 86 s, 1,9 Gio | 89 s, 2,2 Gio |
| Spring Boot | 124 s, 1,5 Gio | 96 s, 1,7 Gio | 93 s, 2,0 Gio |
| Mattermost, entier | 363 s, 3,5 Gio | 279 s, 3,4 Gio | 200 s, 3,0 Gio, **findings perdus** |

!!! warning "Très gros projets : règles abandonnées, scan réussi quand même"
    `SECREVIEW_OPENGREP_MAX_MEMORY_MB` (2048) borne l'analyse de tout le scan, tous jobs confondus.
    Quand la limite est atteinte, OpenGrep abandonne des règles et le scan réussit quand même. Le
    processus qui lance OpenGrep (le moteur de scan, ou le serveur Controller sans moteur) journalise
    alors l'avertissement `OpenGrep scan incomplete, findings may be missing`, avec le nombre d'erreurs
    `Out of memory` et `Timeout` et les identifiants des règles, jamais les chemins du code.
    `security-review-ci` affiche un avertissement et le rapport liste les règles ; une politique peut
    [bloquer la gate](../../review/policies.md#scans-de-code-incomplets). Sur
    Mattermost entier, c'est arrivé avec 2 jobs (aucune alerte perdue) et avec 8 jobs, où
    le scan a donné 73 alertes au lieu de 126. Ce n'est pas arrivé à 2 jobs sur les six autres projets
    vérifiés, jusqu'à 32 Mo. Avec 6144 Mio et 2 jobs, aucune règle n'a été abandonnée faute de
    mémoire, mais le scan a pris 12 min 30 et 7,2 Gio, au-dessus du
    `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` par défaut (600). Au-dessus de 40 Mo, excluez le code
    généré et tiers, scannez les parties du dépôt séparément et gardez 2 à 4 jobs. Cela réduit les
    pertes sans garantie : les fichiers Go de Mattermost scannés seuls ont encore perdu une règle.

Mesuré le 28/12/2026 avec OpenGrep 2.2.0 et les 297 règles par défaut (commit `fc35565b`), sur un AMD
Ryzen 7 5700G (8 cœurs, 16 threads) avec 15 Gio de mémoire, un passage par chiffre, avec
[`scripts/detection_benchmark.py` et `scripts/load_test_scans.py`](../../contributing/tests.md#test-de-charge-des-scans-du-depot).
La mémoire est celle du processus du moteur et d'OpenGrep ensemble. Mesurez vos propres dépôts avec le
second script avant de choisir.

## Sécurité

- Le secret partagé part en jeton Bearer du serveur Controller vers l'URL d'un moteur enrôlé
  uniquement (une adresse IP de `SECREVIEW_SCAN_ENGINE_NETWORKS`),
  et d'un moteur vers `/engine/v1/enroll` uniquement, sans proxy ni redirection ; chaque côté en
  garde l'empreinte SHA-256, la compare en temps constant et refuse (`401`) une requête qui ne le
  porte pas **avant d'en lire le corps**. Seul `/healthz` répond sans lui sur un moteur.
- Un moteur s'authentifie auprès de l'API REST avec son propre jeton d'accès uniquement, de rôle
  `engine`, de courte durée et renouvelé ; le serveur Controller ne garde que les empreintes
  SHA-256 du secret client et du jeton d'accès en cours, comparées en temps constant. Un moteur
  révoqué est refusé aussitôt.
- Un moteur ne lit aucune base de données, ne sert aucune documentation ni autre route, n'écrit
  rien d'autre que sa copie des règles OpenGrep et ne charge aucun module du serveur Controller. Sa
  seule connexion sortante va vers `SECREVIEW_CONTROLLER_URL`, sans proxy ni redirection, avec une
  durée maximale ; les réponses sont bornées et validées (identifiants de règle seulement, qui
  deviennent des noms de fichier, chaque règle OpenGrep vérifiée avec son SHA-256, chaque règle
  interne validée de nouveau).
- L'enrôlement et le point d'émission des jetons ne sont servis qu'avec
  `SECREVIEW_SCAN_ENGINE_TOKEN`, en dehors des jetons du serveur Controller ; leurs corps sont
  bornés, et 1000 moteurs au plus sont enrôlés en même temps.
- Les requêtes sont bornées des deux côtés (`SECREVIEW_MAX_SCAN_REQUEST_MB`,
  `SECREVIEW_MAX_SCAN_FILES`, `SECREVIEW_MAX_SCAN_FILE_CHARS`, `SECREVIEW_MAX_CONTENT_CHARS`) ;
  la réponse d'un moteur est bornée en taille et validée (identifiants de règle, sévérités,
  correspondances par fichier) par le serveur Controller, qui masque à nouveau les secrets des
  extraits.
- Gardez les moteurs sur un réseau interne, joignables par le serveur Controller seulement
  (`NetworkPolicy` Kubernetes), ou activez [TLS](../tls.md) sur eux (`SECREVIEW_TLS_CERTFILE`), et
  utilisez une `SECREVIEW_CONTROLLER_URL` en `https` si ce réseau n'est pas de confiance.
- Le serveur MCP ne contacte jamais les moteurs : il passe toujours par le serveur Controller.
