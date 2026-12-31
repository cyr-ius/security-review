# Mise en service

Cette page met en place le **mode partagé (HTTP)** pour une équipe : le serveur Controller (interface web,
administration, pipelines) et le serveur MCP (utilisé par les agents), sur la même base. Voir
[comment ça marche](../services.md).

```mermaid
flowchart LR
    dev(["Développeur"]) --> agent
    subgraph ws["Poste du développeur"]
        agent["Agent IA<br/>VS Code, Claude"]
    end
    analyst(["Analyste cyber<br/>(navigateur)"])
    ci(["Pipeline CI/CD<br/>security-review-ci"])
    subgraph srv["Serveur ou cluster (conteneurs)"]
        mcp["Conteneur serveur MCP<br/>security-review-mcp"]
        ctl["Conteneur du serveur Controller<br/>security-review-controller<br/>interface web, API REST"]
        pg[("Conteneur PostgreSQL<br/>rapports, règles, jetons")]
    end
    agent -- "HTTPS /mcp<br/>jeton MCP" --> mcp
    analyst -- "HTTPS /ui<br/>compte utilisateur" --> ctl
    ci -- "HTTPS /api/v1/ci<br/>jeton ci" --> ctl
    mcp --> pg
    ctl --> pg
```

À la fin, vous disposez :

- d'une interface web où les personnes consultent et trient les rapports ;
- d'un endpoint `/mcp`, protégé par des jetons, auquel se connectent les hôtes des
  développeurs ;
- d'un compte `admin` pour gérer les utilisateurs, les jetons et les règles.

## Avec Docker

L'image est disponible sur [Docker Hub](https://hub.docker.com/r/cyrius44/security-review) et
[GitHub Packages](https://github.com/sec-review/security-review/pkgs/container/security-review).
Une seule image contient tous les services : le paramètre donné au démarrage choisit celui à lancer,
`mcp`, `controller` ou `scan-engine` ([détails](../advanced/deployment/docker.md#choisir-le-processus)).

Vous trouverez des exemples dans le [répertoire `examples`](https://github.com/sec-review/security-review/tree/{{ release_tag }}/examples)
du dépôt
([`docker-compose.scan-engines.yml`](https://github.com/sec-review/security-review/blob/{{ release_tag }}/examples/docker/docker-compose.scan-engines.yml)).

### Démarrer maintenant

Copiez-collez ces commandes dans un terminal (Docker Compose est nécessaire). Elles :

- téléchargent le fichier `docker-compose.yml` et génèrent les secrets dans `.env` ;
- démarrent PostgreSQL, le serveur Controller et le serveur MCP.

```bash
mkdir secreview && cd secreview
curl -fsSLO https://raw.githubusercontent.com/sec-review/security-review/{{ release_tag }}/examples/docker/docker-compose.yml
(umask 077 && printf 'POSTGRES_PASSWORD=%s\nSECREVIEW_SECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env)
docker compose up -d --wait
```

Les services répondent sur :

- `http://127.0.0.1:8080/ui/` pour l'interface web. Connectez-vous avec le compte `admin` ;
- `http://127.0.0.1:8000/mcp` pour le serveur MCP.

!!! warning "Obtenir le mot de passe"
    Le compte par défaut est **admin**. Cette commande génère son mot de passe et l'affiche une seule
    fois :

    ```bash
    docker compose exec controller security-review-controller user reset-password admin
    ```

    Si vous le perdez, relancez-la : l'ancien mot de passe ne fonctionne plus. Autres commandes sur
    les comptes : [Ligne de commande](../reference/cli.md#comptes-et-roles).

**Pour plus d'informations :** voir [Docker](../advanced/deployment/docker.md) dans la section **Avancé**
(ouverture à l'équipe, TLS, mise à jour OSV, sans Docker Compose), et [Base de données](../advanced/database.md)
pour les sauvegardes et la mise à niveau de PostgreSQL.

## Avec Kubernetes

Copiez-collez ces commandes dans un terminal. Dans le namespace `secreview`, elles :

- déploient PostgreSQL, le serveur Controller et le serveur MCP ;
- affichent le mot de passe du premier administrateur.

Le serveur Controller crée les tables de la base à son démarrage.

```bash
kubectl create namespace secreview

# 1. PostgreSQL (image officielle) : un mot de passe, dans le Secret de la base et dans l'URL
PGPASSWORD="$(openssl rand -hex 24)"
kubectl -n secreview create secret generic secreview-postgres \
    --from-literal=POSTGRES_PASSWORD="$PGPASSWORD"
kubectl -n secreview create secret generic secreview-db \
    --from-literal=SECREVIEW_DATABASE_URL="postgresql+psycopg2://secreview:${PGPASSWORD}@secreview-postgres:5432/secreview"
unset PGPASSWORD
kubectl -n secreview apply -f https://raw.githubusercontent.com/sec-review/security-review/{{ release_tag }}/examples/kubernetes/postgres.yaml
kubectl -n secreview rollout status statefulset/secreview-postgres

# 2. Security Review : secret des sessions, serveur Controller et serveur MCP
kubectl -n secreview create secret generic secreview-controller \
    --from-literal=SECREVIEW_SECRET_KEY="$(openssl rand -hex 32)"
kubectl -n secreview apply -f https://raw.githubusercontent.com/sec-review/security-review/{{ release_tag }}/examples/kubernetes/security-review.yaml
kubectl -n secreview rollout status deploy/secreview-controller
kubectl -n secreview rollout status deploy/secreview-mcp

# 3. Premier administrateur (le mot de passe n'est affiché qu'une fois)
kubectl -n secreview exec deploy/secreview-controller -c controller -- \
    security-review-controller user reset-password admin
```

### Premier essai

Les manifestes n'exposent rien hors du cluster. Pour vous connecter :

1. Saisissez sur votre poste :

    ```bash
    kubectl -n secreview port-forward svc/secreview-controller 8080:80
    ```

2. Ouvrez <http://127.0.0.1:8080/ui/> dans votre navigateur.
3. Connectez-vous avec l'utilisateur `admin` et le mot de passe affiché par les commandes.

Gardez le terminal ouvert : la connexion s'arrête quand vous le fermez.

### Pour l'équipe

1. Exposez chaque Service par un Ingress avec TLS :

    | Service | Utilisé par |
    |---|---|
    | `secreview-mcp` | les agents |
    | `secreview-controller` | les développeurs (interface web) et la CI |

2. Dans la ConfigMap du manifeste, renseignez :

    - `SECREVIEW_PUBLIC_URL` : l'adresse publique du serveur Controller ;
    - `SECREVIEW_FORWARDED_ALLOW_IPS` : les adresses des pods de l'ingress controller. Sans ce
      réglage, tous les clients semblent venir de l'Ingress.

Pour que les agents se connectent par le navigateur plutôt qu'avec un jeton, voir
[Connexion OAuth des clients MCP](../advanced/mcp-oauth.md). Avec un Ingress par Service, rien
d'autre n'est à configurer.

**Pour aller plus loin :** [Kubernetes](../advanced/deployment/kubernetes.md) (PostgreSQL
existant, contenu des manifestes, Secrets, exposition, mise à jour OSV, plusieurs réplicas).

## Ajouter des moteurs de scan (facultatif)

Avec beaucoup de développeurs ou de pipelines, les scans de code chargent le serveur Controller.
Des [moteurs de scan](../advanced/architecture/scan-engine.md) peuvent les reprendre, avec autant
de réplicas que nécessaire. Sans eux, le serveur Controller scanne lui-même.

## Étape suivante

[Connectez l'hôte](host.md) de chaque développeur au serveur MCP. Chacun crée son
[jeton personnel](../usage/tokens.md#jetons-personnels) dans l'interface web.

Pour aller plus loin :
[jetons](../advanced/bearer-tokens.md), [TLS](../advanced/tls.md), [connexion OIDC](../usage/sso.md).
