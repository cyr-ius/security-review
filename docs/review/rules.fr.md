# Règles

Une règle est un motif recherché dans votre code par `scan_code` et
`security-review-ci scan-codebase`. Elle donne des **pistes** : l'agent les confirme en lisant le
code. Votre équipe sécurité peut ajouter, modifier, activer ou désactiver des règles **sans
toucher au code**.

Les règles sont stockées en base : tous les serveurs qui la partagent appliquent les mêmes.
Gérez-les dans la page **Règles** de l'[interface web](../usage/index.md) ou avec
`security-review-controller rules`. Les mêmes packs portent les [checklists](checklists.md).
Détails techniques : [Règles et checklists en détail](../advanced/rules.md).

## Règles par défaut

Le serveur est livré avec des règles et checklists par défaut, copiées en base au premier
lancement.

- Vous pouvez **modifier** une règle par défaut (motif, sévérité, conseil) ou la **désactiver**,
  pas la supprimer. `rules list` l'affiche alors `modified` (`modified: true` en JSON).
- Les nouvelles versions ajoutent et corrigent des règles par défaut, mais **n'écrasent jamais
  celle que vous avez modifiée**.
- Pour revenir aux valeurs par défaut, utilisez `rules import --replace`.

## Commande `rules`

| Commande | Rôle |
|---|---|
| `rules list [--language L] [--custom] [--format text\|json]` | Liste les règles avec origine (`builtin`, `modified`, `custom`) et état (`enabled` / `disabled`) |
| `rules import PATH… [--replace]` | Importe des packs TOML (fichiers, ou dossiers de `*.toml`, lus par ordre alphabétique) |
| `rules export [-o FICHIER]` | Exporte ce qui diffère des valeurs par défaut, en un pack réimportable |
| `rules skill [--target T] [-o FICHIER]` | Exporte la revue en [Agent Skill](../advanced/agent-skill.md) pour les agents sans MCP |
| `rules disable ID…` / `rules enable ID…` | Désactive ou réactive des règles par défaut ou personnalisées |
| `rules delete ID…` | Supprime des règles ou items de checklist personnalisés |

```bash
security-review-controller rules disable PY-008            # règle par défaut trop bruyante
security-review-controller rules export -o rules.toml      # sauvegarde ou revue
security-review-controller rules import --replace rules.toml
```

```bash
security-review-controller rules import examples/rules/company.toml   # importer un pack
security-review-controller rules list --custom                        # vérifier
```

- Un import est **tout ou rien** : une entrée invalide et rien n'est importé.
- Une nouvelle règle demande votre propre préfixe, par exemple `ACME-001` : les préfixes par
  défaut sont [réservés](../advanced/rules.md#prefixes-reserves).
- Avec `--replace`, le contenu personnalisé est **supprimé** avant l'import.

## Import et export dans l'interface web

Les pages **Règles** et **Checklists** ont deux boutons :

| Bouton | Permission | Ce qu'il fait |
|---|---|---|
| **Exporter** | `rules.read` | Télécharge ce qui diffère des valeurs par défaut, comme `rules export` |
| **Importer** | `rules.manage` | Importe un pack (256 Kio au plus), tout ou rien |

- L'export est `security-review-rules.toml` (règles et règles désactivées) depuis **Règles**, et
  `security-review-checklists.toml` (items) depuis **Checklists**.
- L'import marche sur l'une ou l'autre page. Il ajoute ou remplace des entrées par identifiant et
  garde les autres. Le message donne le nombre importé, ou les erreurs.
- Pour revenir aux valeurs par défaut, utilisez `rules import --replace` en CLI.
- **Agent Skill** (`rules.manage`, page **Règles**) télécharge un
  [Agent Skill](../advanced/agent-skill.md) pour les agents sans MCP.

[Les mêmes opérations avec l'API REST](../advanced/rules.md#les-packs-par-lapi-rest).

## Format d'un pack

Un pack TOML est le format d'échange de `rules import` et `rules export` :

```toml
disabled_rules = ["PY-008"]                  # règles désactivées (par défaut ou personnalisées)

[[rules]]
id = "ACME-001"                              # identifiant unique, ex. ACME-001 (50 caractères max.)
title = "Connexion JDBC directe"
severity = "medium"                          # critical | high | medium | low | info
cwe = "CWE-400"                              # optionnel
languages = ["java"]                         # ou ["*"]
pattern = '''DriverManager\.getConnection\s*\('''
advice = "Utiliser la DataSource gérée."
ignore_case = true                           # optionnel (vrai par défaut)

[[checklist]]
domain = "company"                           # "company" et "*" sont ajoutés à TOUS les prompts de revue
id = "ACME-CL-01"
title = "Isolation des tenants"
what_to_look_for = "Chaque requête est filtrée par le tenant du jeton."
cwe = "CWE-639"
```

Un exemple complet est fourni dans `examples/rules/company.toml`.

## Comportement

- Un `id` identique à une règle par défaut la **modifie** : elle apparaît `modified` et n'est plus
  mise à jour par les nouvelles versions.
- Une modification s'applique aux serveurs en cours d'exécution en quelques secondes, sans
  redémarrage.
- Une règle invalide est ignorée et signalée. [Validation](../advanced/rules.md#validation-et-rechargement).

!!! warning "Contenu de confiance"
    Les règles internes sont du contenu **de confiance** : seuls les opérateurs qui ont accès à
    la base (CLI) et le rôle `admin` de l'interface web peuvent les modifier. Versionnez les
    packs dans un dépôt revu et déployez-les avec `rules import --replace`.

## Règles par défaut par plateforme

Résumé par famille. La liste complète de ce que chaque famille détecte est dans
[Couverture complète](../advanced/rules.md#couverture-complete-des-regles-par-defaut).

| Famille | Technologie | Couverture principale |
|---|---|---|
| `GEN-*` | Tous langages | Secrets et jetons en dur, protocoles en clair, TLS désactivé |
| `PY-*` | Python | Injections, désérialisation, crypto faible, TLS désactivé, SSRF, réglages web |
| `JV-*` | Java | Désérialisation, injections, XXE, crypto faible, TLS, SSRF |
| `NG-*` | Angular, JavaScript, TypeScript | Puits HTML, contournement du sanitizer, stockage des jetons, redirections, risques Node.js |
| `TS-*` | Backend TypeScript et JavaScript | SQL brut et NoSQL, secrets, cookies, SSRF, réglages des frameworks |
| `GO-*` | Go | Injections, TLS, crypto faible, SSRF, réglages du serveur |
| `CS-*` | C#, ASP.NET Core, Razor, Blazor | SQL, désérialisation, TLS, XSS, JWT, réglages ASP.NET |
| `RS-*` | Rust | SQL et commandes, TLS, `unsafe`, crypto faible, chemins |
| `PHP-*` | PHP | Commandes, `eval`, désérialisation, SQL, XSS, mots de passe faibles |
| `RB-*` | Ruby, Rails | Commandes et SQL, désérialisation, XSS, CSRF, réglages Rails |
| `KT-*` | Kotlin, Android | Manifeste Android, injections, WebView, TLS, crypto faible |
| `TF-*` | Terraform, avec `CFG-*` | Exposition réseau, ressources publiques, chiffrement, IAM, journaux d'audit |
| `CFG-*` | Docker, Compose, Kubernetes, serveurs | Conteneurs privilégiés, ports exposés, secrets, serveurs mal réglés, WAF |
| `GL-*` | GitLab CI | `include` distant, secrets affichés, variables non sûres, artefacts publics |
| `JK-*` | Jenkinsfile | Injection dans `sh`, bibliothèques non épinglées, sandbox désactivée |
| `CI-*` | CI/CD commun | Vérification désactivée, traçage shell, installation sans lockfile |
| `SP-*` | Spring | Actuator, configuration de sécurité, TLS, détails d'erreur |
| `FA-*` | FastAPI, Starlette, Uvicorn | CORS, vérification JWT, modes debug et reload |
| `DJ-*` | Django, Django REST framework | SQL brut, réglages HTTPS, CORS, permissions, échappement des templates |
| `FL-*` | Flask | Envoi de fichiers, serveur de développement, CORS, CSRF, débogueur |
| `RC-*` | React et front-ends | HTML non assaini, liens pris dans l'URL, secrets publics |
| `NX-*` | Next.js | Images, Server Actions, redirections, source maps, Auth.js |
| `VU-*` | Vue, Nuxt | `v-html`, liens et navigation pris dans l'URL |
| `NS-*` | NestJS | CORS, GraphQL, `synchronize`, jetons expirés |
| `LV-*` | Laravel | Blade, SQL brut, affectation de masse, debug, proxys |
| `SF-*` | Symfony | `\|raw`, CSRF, DQL, contrôle d'accès, hachage |
| `AI-*` | Instructions d'agents IA | Texte caché et instructions adressées à un agent IA |

`scan_code` accepte ces langages :

- `python`, `java`, `typescript`, `javascript`, `angular`, `go`, `csharp`, `rust` ;
- `config`, `yaml`, `docker`, `gitlab-ci`, `jenkins` ;
- `agent-instructions` : fichiers qui pilotent un agent IA (`AGENTS.md`, `CLAUDE.md`,
  `.cursorrules`...), seules les règles de tous les langages s'y appliquent.

Alias : `golang`, `c#`, `cs`, `dotnet`, `rs`, `jenkinsfile`, `groovy`, `gitlab`, `yml`...

## Supprimer un faux positif

Ajoutez un commentaire sur la ligne concernée :

```python
subprocess.run(cmd, shell=True)  # secreview:ignore PY-004 commande figée, aucune entrée utilisateur
```

Sans identifiant, toutes les règles de la ligne sont ignorées.

Les suppressions ne sont **pas cachées** : `scan_code` les renvoie dans `suppressed`, et les
prompts demandent à l'agent de signaler toute suppression injustifiée (un auteur de MR pourrait
sinon masquer une faille).

### Effet sur un finding déjà enregistré

Le commentaire **ne ferme pas** un finding enregistré par un scan précédent : il reste ouvert, et
dans la gate du projet, jusqu'à la décision d'une personne. Quand un scan enregistré
(`scan-codebase --save`) lit le commentaire, le serveur Controller **propose** le statut **Faux
positif** avec votre motif, signé `secreview:ignore`. Une personne l'applique ou le rejette ensuite
dans la [vue **Propositions**](../usage/triage.md).

- Écrivez un vrai motif, d'au moins 10 caractères. Sans motif, ou avec le texte `(justify)` inséré
  par les éditeurs, rien n'est proposé.
- Une proposition rejetée ne revient pas avec le même motif ; un nouveau motif crée une nouvelle
  proposition.
- Quand la règle détecte encore une autre ligne du fichier, rien n'est proposé : le nouveau rapport
  remplace les findings précédents de cette règle dans le fichier.
- Le commentaire ne s'applique qu'aux règles internes (`PY-*`, `CFG-*`...), pas aux résultats
  d'[OpenGrep](analysis/opengrep.md).
