# Security Review

**Security Review est un serveur MCP de revue de code sécurité assistée par l'IA.**

Security Review fait des agents IA de vos développeurs des relecteurs sécurité qui appliquent vos
règles. Votre équipe sécurité obtient une vue centrale de tout ce qu'ils trouvent.

Les agents que vos équipes utilisent déjà (GitHub Copilot, Claude, Cursor...) se connectent au
serveur par **MCP** (Model Context Protocol). Ils y trouvent la méthode de revue, vos règles et de
quoi enregistrer leurs rapports.

Chaque changement peut alors être relu **au moment où le code est écrit**. Chaque résultat est
enregistré au même endroit, où votre équipe sécurité le lit, le trie et en assure le suivi.

Le serveur MCP est livré prêt à l'emploi, avec **plus de 300
[points de contrôle](review/checklists.md)** et **plus de 330 [règles de scan](review/rules.md)**,
classés par technologie. L'agent n'utilise que ceux qui concernent le code à relire.

En mode partagé, 297 règles d'[analyse statique](review/analysis/opengrep.md) peuvent s'y ajouter.

## Pourquoi l'adopter

### Trouver et suivre les failles

- **Dès la première ligne de code.** Le développeur trouve les failles dans l'éditeur, quand leur
  correction coûte le moins cher.
- **Les mêmes exigences partout.** Vous gérez au même endroit les [règles de scan](review/rules.md),
  les [checklists de revue](review/checklists.md) et les
  [normes de développement](review/standards.md). Chaque agent les reçoit.
- **Une vue durable.** Les rapports sont conservés dans SQLite ou PostgreSQL. L'[interface web](usage/index.md) montre, par projet, les findings ouverts, la
  posture de sécurité et sa [tendance](advanced/architecture/ci.md#rapport-de-tendance).
- **Les personnes décident, pas l'IA.** Un agent peut seulement *proposer* de clore un finding.
  Une personne connectée décide et est enregistrée comme approbateur. Une acceptation de risque porte
  aussi un motif et une date d'expiration, selon votre politique, pour les audits
  ([triage](usage/triage.md)).

### S'intégrer à vos outils

- **Dans votre chaîne de livraison.** Une [gate](review/gate.md) bloque un déploiement tant que des
  findings graves restent ouverts.
- **Exports et dépendances.** Les résultats s'exportent en [SARIF](advanced/reports/sarif.md) (GitHub code scanning, Jenkins). Les
  [dépendances](review/analysis/dependencies.md) sont vérifiées avec OSV, même sans Internet.
- **Outils de l'entreprise.** [Authentification unique (OIDC)](usage/sso.md),
  [rôles et projets](usage/access-control.md), envoi des findings vers
  [Jira, ServiceNow, GitHub, GitLab ou Azure DevOps](usage/connectors/index.md),
  [syslog et Prometheus](usage/audit-metrics.md).

### Garder la maîtrise

- **Votre code reste chez vous.** Auto-hébergé, installable hors ligne, open source (Apache 2.0). Le
  serveur MCP n'établit aucune connexion sortante et les secrets sont masqués avant stockage
  ([Sécurité et limites](reference/security.md)).
- **Une large couverture.** Python (FastAPI), Java (Spring), TypeScript / Node.js, Angular, Go, C#,
  Rust, PHP, Ruby, Kotlin, Terraform, fichiers de configuration, pipelines CI et instructions cachées
  destinées aux agents IA. L'[analyse statique](review/analysis/opengrep.md) facultative suit les
  données à travers le code.

## Comment ça marche, en trois étapes

1. **Le développeur demande une revue** (« relis mes changements côté sécurité »). L'agent
   suit la méthode de revue du serveur : prompts, checklists, scan par motifs.
2. **L'agent enregistre son rapport** : chaque finding avec sa sévérité, son fichier, sa
   preuve et une recommandation.
3. **L'équipe sécurité trie** les findings dans l'interface web, et le pipeline vérifie avec la
   gate qu'aucun finding grave ne reste ouvert avant de déployer.

Le rôle de chacun, un exemple et le choix entre mode local et mode partagé :
[Comment ça marche](services.md).

## Par où continuer

La documentation suit l'ordre d'une mise en œuvre. **Démarrage**, **Revue de sécurité** et
**Application** contiennent ce qu'il faut pour travailler ; **Avancé** regroupe les détails et les fonctions facultatives.

| Étape | Page |
|---|---|
| 1. Déployer le serveur Controller et le serveur MCP (Docker Compose ou Kubernetes), créer les premiers comptes | [Mise en service](getting-started/deploy.md) |
| 2. Connecter VS Code ou Claude, obtenir un jeton | [Connexion de l'hôte](getting-started/host.md) |
| 3. Renforcer les consignes données à l'agent (facultatif) | [Le fichier AGENTS.md](getting-started/agents-md.md) |
| 4. Lancer une revue | [Fonctionnement d'une revue](review/index.md) (règles, checklists), [Prompts et outils](reference/prompts-tools.md) |
| 5. Consulter et trier les rapports | [Interface web](usage/index.md) |
| 6. Bloquer un déploiement sur des findings ouverts | [Gate](review/gate.md) |

| Pour aller plus loin (Avancé) | Page |
|---|---|
| Docker, Kubernetes, PostgreSQL, sans conteneur | [Architecture](advanced/architecture/index.md), [Docker](advanced/deployment/docker.md), [Kubernetes](advanced/deployment/kubernetes.md), [Installation manuelle](advanced/deployment/manual-install.md) |
| Jetons restreints à un projet, enrôlement, renouvellement, TLS | [Jetons Bearer](advanced/bearer-tokens.md), [Enrôlement](advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet), [TLS](advanced/tls.md) |
| Se connecter avec le fournisseur d'identité de l'entreprise | [Connexion OIDC](usage/sso.md) |
| Scanner tout un dépôt, les dépendances, ajouter les règles de mon entreprise | [Analyse du code complet](review/analysis/scan-codebase.md), [Analyse des dépendances](review/analysis/dependencies.md), [Règles](review/rules.md) |
| SARIF, tendances, journal d'audit, Prometheus | [Export SARIF](advanced/reports/sarif.md), [Rapport de tendance](advanced/architecture/ci.md#rapport-de-tendance), [Journal d'audit](usage/audit-metrics.md), [Métriques Prometheus](reference/metrics.md) |
