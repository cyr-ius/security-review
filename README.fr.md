![Security Review : un finding signalé dans le code](https://raw.githubusercontent.com/sec-review/security-review/master/docs/assets/banner.svg)

# Security Review

![licence] ![Python] ![Angular] [![ci::status]][ci::github] [![pypi::version]][pypi::web] [![docker::pulls]][docker::hub] [![documentation::badge]][documentation::web]

[licence]: https://img.shields.io/github/license/sec-review/security-review?label=Licence&color=blue
[python]: https://img.shields.io/badge/Python-3.14%2B-blue?logo=python
[angular]: https://img.shields.io/badge/Angular-22-blue?logo=angular
[ci::status]: https://img.shields.io/github/actions/workflow/status/sec-review/security-review/tests.yml?branch=dev&label=Tests&color=blue&logo=github
[ci::github]: https://github.com/sec-review/security-review/actions
[pypi::version]: https://img.shields.io/pypi/v/security-review?color=blue&logo=pypi&logoColor=white
[pypi::web]: https://pypi.org/project/security-review/
[docker::pulls]: https://img.shields.io/docker/pulls/cyrius44/security-review.svg?logo=docker
[docker::hub]: https://hub.docker.com/r/cyrius44/security-review
[documentation::badge]: https://img.shields.io/badge/Documentation-MkDocs-green?logo=materialformkdocs
[documentation::web]: https://docs.security-review.net/fr/

**Security Review est un serveur MCP de revue de code sécurité assistée par l'IA.** Il fait de
votre agent IA (GitHub Copilot, Claude, Codex...) un relecteur sécurité qui suit vos règles,
et conserve chaque finding jusqu'à ce qu'une personne décide de son sort.

📖 **Documentation complète : <https://docs.security-review.net/fr/>** · 🇬🇧 [English version](README.md)

## Pourquoi

Les agents IA écrivent et relisent vite, mais livrés à eux-mêmes ils oublient des
vérifications, inventent leurs propres critères et ne laissent aucune trace. Security Review
leur apporte :

- **une méthode** : prompts de revue et checklists par technologie, identiques pour toute l'équipe ;
- **des outils** : un scan du code et des dépendances, exécuté par le serveur ;
- **une mémoire** : chaque revue est enregistrée, chaque finding suivi jusqu'à sa correction ou son acceptation ;
- **un garde-fou** : un agent ne ferme jamais un finding, c'est une personne qui le fait, dans l'interface web.

## Comment ça marche

1. Dans votre éditeur, vous demandez une revue à l'agent : *« fais une revue de sécurité de mes changements »*.
2. L'agent suit le prompt `security-review`, scanne le code et déroule la checklist.
3. Il enregistre son rapport sur le serveur, avec chaque finding (fichier, ligne, criticité, correction).
4. Votre équipe trie les findings dans l'interface web : corrigé, risque accepté, faux positif.
5. En CI/CD, le **gate** bloque la fusion tant que des findings graves restent ouverts.

## Ce que vous obtenez

| | |
|---|---|
| 🔍 **Détection** | plus de 330 règles et 300 items de checklist pour une vingtaine de langages et plateformes (Python, Java, Go, C#, TypeScript, Docker, Kubernetes, Terraform, CI...) et [13 frameworks](https://docs.security-review.net/fr/review/checklists/#frameworks) (Django, Spring, Next.js, Laravel...), et 297 règles SAST [OpenGrep](https://docs.security-review.net/fr/review/analysis/opengrep/) (dont 165 de propagation) |
| 📦 **Dépendances** | manifestes, lockfiles et SBOM comparés à la [base OSV](https://docs.security-review.net/fr/review/analysis/dependencies/), hors ligne ; [projets impactés](https://docs.security-review.net/fr/usage/vulnerabilities/) par une nouvelle CVE, sans rescanner, les exploitées d'abord |
| 🛡️ **Injection de prompt** | [détection des instructions cachées](https://docs.security-review.net/fr/review/analysis/read-guard/) visant les agents IA dans les fichiers qu'ils lisent |
| 📐 **Vos normes** | vos propres [règles](https://docs.security-review.net/fr/review/rules/), [checklists](https://docs.security-review.net/fr/review/checklists/) et [normes de développement](https://docs.security-review.net/fr/review/standards/), transmises à l'agent avant qu'il code |
| 🧩 **Agents sans MCP** | la revue exportée en [Agent Skill](https://docs.security-review.net/fr/advanced/agent-skill/) (AWS Transform, Kiro...) depuis la page **Règles** ou la CLI, enregistrée avec `security-review-ci report` |
| 🖥️ **Interface web** | tableau de bord, [synthèse OWASP Top 10 et CRA](https://docs.security-review.net/fr/usage/projects/#referentiels-de-securite) de chaque projet avec un rapport PDF pour les auditeurs, [triage](https://docs.security-review.net/fr/usage/triage/), projets, comptes et [rôles](https://docs.security-review.net/fr/usage/access-control/), [connexion OIDC](https://docs.security-review.net/fr/usage/sso/) ; en anglais, français ou espagnol |
| 📏 **Politiques de sécurité** | risque acceptable par projet (code et dépendances) appliqué par la gate : [politiques de sécurité](https://docs.security-review.net/fr/review/policies/) |
| 🌍 **Carte d'identité** | ce qu'est l'application et si elle est exposée sur Internet, remplie par l'agent et confirmée par une personne, avec des [recommandations WAF](https://docs.security-review.net/fr/usage/projects/#carte-didentite) |
| 🚦 **CI/CD** | client [`security-review-ci`](https://docs.security-review.net/fr/advanced/architecture/ci/) : [gate](https://docs.security-review.net/fr/review/gate/) (tout le projet, les nouveaux findings d'une pull request, ou le New Code et l'Overall Code d'une branche autonome, code et dépendances), [SARIF](https://docs.security-review.net/fr/advanced/reports/sarif/), tendances, scan de tout le dépôt |
| 💻 **Éditeurs** | [extension VS Code et plugin IntelliJ](https://docs.security-review.net/fr/getting-started/ide/) : findings de votre branche (avec ceux hérités de la branche dont elle est partie) et leur rapport, mis à jour quand une revue est enregistrée, scan à l'enregistrement, détection du texte caché et revue de vos changements par l'agent dans l'éditeur ([source](https://github.com/sec-review/security-review-ide)) |
| 🔗 **Connecteurs** | findings envoyés vers [Jira, ServiceNow, GitHub, GitLab, Azure DevOps](https://docs.security-review.net/fr/usage/connectors/) ou votre propre outil ; notifications envoyées vers [Slack, Mattermost, Teams, e-mail ou un webhook](https://docs.security-review.net/fr/usage/connectors/notifications/) ; dépendances des applications livrées importées depuis [Artifactory](https://docs.security-review.net/fr/usage/connectors/artifactory/) ou [Harbor](https://docs.security-review.net/fr/usage/connectors/harbor/) |
| 🔐 **Sécurité** | [jetons](https://docs.security-review.net/fr/usage/tokens/) avec expiration, [connexion OAuth](https://docs.security-review.net/fr/advanced/mcp-oauth/) des clients MCP, [TLS](https://docs.security-review.net/fr/advanced/tls/), [journal d'audit et métriques Prometheus](https://docs.security-review.net/fr/usage/audit-metrics/) |

## Démarrage rapide

Le produit a deux parties principales qui partagent une base de données : le **serveur MCP**,
utilisé par les agents IA, et le **serveur Controller**, utilisé par les personnes
(interface web, API REST). Voir [les services et leurs rôles](https://docs.security-review.net/fr/services/).

Dans un dossier vide, démarrez PostgreSQL, le serveur Controller et le serveur MCP avec Docker
Compose, puis obtenez le mot de passe du compte `admin` :

```bash
mkdir secreview && cd secreview
curl -fsSLO https://raw.githubusercontent.com/sec-review/security-review/master/examples/docker/docker-compose.yml
(umask 077 && printf 'POSTGRES_PASSWORD=%s\nSECREVIEW_SECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env)
docker compose up -d --wait
docker compose exec controller security-review-controller user reset-password admin   # mot de passe affiché une fois
# interface web : http://127.0.0.1:8080/ui/   endpoint MCP : http://127.0.0.1:8000/mcp
```

Ensuite :

1. Connectez-vous à <http://127.0.0.1:8080/ui/> en `admin`.
2. Sur la page **Général**, saisissez `http://127.0.0.1:8080` comme **URL publique du serveur Controller**.
3. Sur la page **Jetons**, saisissez `http://127.0.0.1:8000/mcp` comme **Point d’accès MCP** et
   activez **Connexion OAuth**.
4. Déclarez le serveur dans `.mcp.json` à la racine de votre dépôt (VS Code, GitHub Copilot,
   Claude Code). Aucun jeton à fournir : à la première connexion, l'hôte ouvre le navigateur pour
   vous connecter.

```json
{
  "mcpServers": {
    "security-review": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

> [!WARNING]
> Ces URL en HTTP simple servent à un essai sur votre machine, mais les ports sont ouverts sur
> toutes les interfaces. Pour une équipe, [activez le HTTPS](https://docs.security-review.net/fr/advanced/tls/).

Pour aller plus loin : [mise en service](https://docs.security-review.net/fr/getting-started/deploy/) ·
[connexion de l'hôte](https://docs.security-review.net/fr/getting-started/host/) ·
[mode local, sans serveur](https://docs.security-review.net/fr/getting-started/stdio/) ·
[sans conteneurs](https://docs.security-review.net/fr/advanced/deployment/manual-install/) ·
[images Docker](https://docs.security-review.net/fr/advanced/deployment/docker/#images-publiees) ·
[architecture et Kubernetes](https://docs.security-review.net/fr/advanced/architecture/) ·
[configuration](https://docs.security-review.net/fr/reference/configuration/)

## En bref

| | |
|---|---|
| **Prompts** | `security-review`, `codebase-review`, `dependency-review`, `triage-report`, `development-standards` |
| **Outils principaux** | `scan_code`, `scan_changes`, `scan_diff`, `scan_dependencies`, `scan_codebase`, `get_review_checklist`, `save_security_report`, `propose_finding_status`, `check_project_gate`, `export_sarif`, `export_findings_report` ([liste complète](https://docs.security-review.net/fr/reference/prompts-tools/)) |
| **Agent Skills** | Normes de développement et checklists servies comme skills par MCP, pour les hôtes qui les lisent ([détails](https://docs.security-review.net/fr/reference/prompts-tools/#agent-skills)) |
| **Commandes** | `security-review-mcp` (serveur MCP), `security-review-controller` (serveur Controller et administration), `security-review-ci` (pipelines), `security-review-scan-engine` ([moteurs de scan](https://docs.security-review.net/fr/advanced/architecture/scan-engine/) facultatifs) — [référence CLI](https://docs.security-review.net/fr/reference/cli/) |

## Limites

Avec OpenGrep (fourni dans l'image Docker, activé par `SECREVIEW_OPENGREP_ENABLED`), le scan
est une analyse statique (SAST) qui suit le flux de données dans un fichier et d'un fichier à l'autre
([résultats sur l'OWASP Benchmark](https://docs.security-review.net/fr/reference/detection-benchmark/)) ;
sans lui, le scan par motifs ne donne que des pistes. La
revue par l'IA couvre le
reste. Voir
[sécurité et limites](https://docs.security-review.net/fr/reference/security/).

## Contribuer

```bash
uv sync --extra dev && uv run pytest && uv run ruff check .
```

Le développement se fait sur `dev` ; les versions sont créées par Release Please. Voir le
[guide de contribution](https://docs.security-review.net/fr/contributing/) et
[`AGENTS.md`](AGENTS.md) (consignes pour les agents IA).

## Sécurité et licence

Signalez une vulnérabilité en privé, comme décrit dans [`SECURITY.md`](SECURITY.md). Le projet
est distribué sous [licence Apache 2.0](LICENSE).
