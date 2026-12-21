# Agent Skill pour les agents sans MCP

Certains agents de développement ne savent pas se connecter à un serveur MCP mais lisent des
**Agent Skills** : un dossier avec un fichier `SKILL.md` (consignes avec un en-tête YAML) et ses
références. AWS Transform custom en fait partie ; GitHub Copilot, Claude Code, Codex et Kiro
lisent aussi les skills. Pour ces agents, le serveur Controller exporte la revue de sécurité en
Agent Skill : la méthode de revue, les checklists, la liste des règles de scan et les normes de
développement, telles qu'elles sont en base (modifications des administrateurs comprises).

Le skill ne remplace pas le [serveur MCP](../getting-started/host.md) : c'est une copie, à
regénérer quand les règles changent, et l'agent ne peut pas trier les findings (voir
[Limites](#limites)). Il enregistre sa revue avec `security-review-ci report`, comme
`save_security_report`.

## Exporter le skill

| Depuis | Comment | Permission |
|---|---|---|
| Interface web | Page **Règles**, bouton **Agent Skill**, puis le dossier de l'agent | `rules.manage` |
| Ligne de commande | `security-review-controller rules skill [--target T] [-o FICHIER]` | opérateur du serveur Controller |
| API REST | `GET /api/v1/packs/skill[?target=T]` | `rules.manage` |

L'export est un zip à extraire à la racine d'un dépôt. `--target` (ou `target`) choisit le
dossier de skills qu'il contient :

| Cible | Dossier | Lu par |
|---|---|---|
| `agents` (défaut) | `.agents/skills/security-review/` | Dossier commun à GitHub Copilot, Claude Code, Codex et au CLI AWS Transform |
| `atx` | `.aws/atx/skills/security-review/` | CLI AWS Transform seul (skills du projet) |
| `kiro` | `.kiro/skills/security-review/` | Kiro |
| `claude` | `.claude/skills/security-review/` | Claude Code |

```bash
security-review-controller rules skill --target atx -o security-review-skill.zip
unzip security-review-skill.zip -d /path/to/repository
```

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" -o security-review-skill.zip \
  "https://secreview.example.com/api/v1/packs/skill?target=agents"
```

## Contenu

| Fichier | Contenu |
|---|---|
| `SKILL.md` | Nom, description, mise en place, méthode de revue, règles de la revue, langue des rapports et sévérité à corriger (quand les administrateurs les ont choisies), section **What to Report** (format du rapport) et enregistrement de la revue (format de `security-report.json`) |
| `scripts/secreview-ci.sh` | Lance [`security-review-ci`](architecture/ci.md), téléchargé depuis le serveur Controller par `uvx`, à la version du serveur |
| `references/checklists/<domaine>.md` | Un fichier par checklist (`all-languages.md` pour `*`) |
| `references/rules.md` | Identifiant, sévérité, CWE, langages et titre de chaque règle active (sans son motif : le serveur Controller exécute le scan) |
| `references/standards/` | `index.md` et un fichier par norme de développement activée, s'il y en a |

## Utiliser le skill

1. Extrayez le zip à la racine du dépôt (ou dans le dossier de skills de votre compte).
2. Définissez `SECREVIEW_CONTROLLER_URL` et un jeton `ci` personnel dans `SECREVIEW_CI_TOKEN`
   dans l'environnement de l'agent ([jetons](../usage/tokens.md#jetons-mcp-et-ci-personnels)).
   Sans eux, l'agent fait la revue sans les scans et le signale dans son rapport.
3. Demandez une revue de sécurité à l'agent : il scanne avec `scripts/secreview-ci.sh scan-codebase`
   et `scan-deps`, parcourt les checklists, écrit son rapport dans `SECURITY_REPORT.md` et
   l'enregistre ([Enregistrer la revue](#enregistrer-la-revue)).

Avec **AWS Transform custom**, l'agent ne lit un skill client que si la transformation
definition le lui demande : créez une analyse personnalisée dont les consignes disent de suivre
le skill `security-review`, ou utilisez `SKILL.md` comme transformation definition (sa section
**What to Report** est celle qu'AWS Transform attend d'une analyse).

## Enregistrer la revue

L'agent écrit sa revue dans `security-report.json` (les champs de `save_security_report` :
`summary`, `scope`, `review_type`, `findings`, `checklist_results`, `scan_rules`,
`files_reviewed`...) et l'envoie avec
[`security-review-ci report`](architecture/ci.md#commandes) :

```bash
scripts/secreview-ci.sh report security-report.json --project shop-api \
  --branch feat/login --commit 3f2a9c1
```

Le serveur Controller l'enregistre comme une revue du serveur MCP : l'utilisateur du jeton `ci`
personnel en est l'auteur, les résultats des checklists sont contrôlés avec les checklists
actives (la commande affiche les items sans résultat et les identifiants inconnus), les secrets
sont masqués et le gate, la posture et les tendances en tiennent compte. `--fail-on SEV` sort
avec `1` quand la revue contient un finding de cette sévérité ou au-dessus. La route,
`POST /api/v1/ci/reports`, demande un jeton `ci` ou `admin` qui peut enregistrer des rapports
sur le projet (`reports.write`).

## Limites

- **Copie** : le skill contient une copie des checklists, règles et normes. Exportez-le à
  nouveau après un changement sur les pages **Règles**, **Checklists** ou **Normes**.
- **Pas de demande de projet** : le jeton doit déjà atteindre le projet (`request_project`
  n'existe que sur le serveur MCP).
- **Pas de triage** : un agent avec le skill ne peut proposer ni un statut ni une règle OpenGrep
  (`propose_finding_status` et `propose_opengrep_rule` n'existent que sur le serveur MCP).

## Sécurité

- Le zip ne contient ni URL ni secret : le script lit l'URL du serveur Controller et le jeton
  dans l'environnement de l'agent.
- L'export exige `rules.manage` : il copie les checklists, règles et normes de l'entreprise hors
  du serveur Controller. Il n'écrit rien sur le serveur, et le serveur Controller journalise
  qui l'a exporté.
