# Checklists

Une checklist liste les points que l'agent vérifie **à la main**, un par un, pendant une revue.
Elle couvre ce qu'une [règle](rules.md) ne voit pas : la logique métier, les droits d'accès, les
flux entre fichiers. Chaque item dit quoi chercher, par exemple « chaque requête est filtrée par
le tenant du jeton ».

Comme les règles, les checklists sont stockées dans la **base de données** : toutes les
instances du serveur qui partagent la base utilisent les mêmes items, et vos équipes sécurité
les ajoutent ou les modifient **sans toucher au code**.

## Domaines

Une checklist couvre un **domaine**. Le serveur fournit des items par défaut, copiés en base au
premier démarrage, pour ces domaines :

| Domaine | Exemples de points |
|---|---|
| `*` | Divulgation d'informations, secrets dans les journaux, contrôles fermés en cas d'échec, isolation, traçabilité, erreurs |
| `python`, `java`, `go`, `csharp`, `rust`, `php`, `ruby`, `kotlin` | Pièges du langage et des frameworks |
| `terraform` | Exposition réseau, IAM, chiffrement du stockage, secrets dans les variables et l'état, journaux d'audit, modules et providers, provisioners, restauration, plan et apply dans le pipeline |
| `angular`, `node` | Front-end, et backend TypeScript et JavaScript |
| `django`, `flask`, `fastapi`, `spring`, `react`, `nextjs`, `vue`, `express`, `nestjs`, `aspnet`, `laravel`, `symfony`, `rails` | Ce que le framework ajoute à son langage : voir [Frameworks](#frameworks) |
| `api` | Validation des jetons OAuth/OIDC, webhooks, flux métier sensibles, désynchronisation HTTP, injection CRLF, upload de fichiers, WebSocket et server-sent events, GraphQL, gRPC, files de messages |
| `auth` | Réinitialisation du mot de passe, changement d'e-mail, MFA et ses contournements, énumération de comptes, révocation des sessions, liaison de comptes SSO, élévation de privilèges, comptes de service |
| `llm` | Injection de prompt, sortie du modèle non contrôlée, droits des agents, serveurs MCP, RAG, données envoyées, coûts, provenance |
| `privacy` | Données personnelles : minimisation, conservation et suppression, demandes d'export et d'effacement, consentement et traceurs, partage avec des tiers, journaux et URL, données sensibles, données de test |
| `internet-exposed` | Accès direct à l'origine, force brute, requêtes coûteuses, routes d'administration et de documentation, TLS en bordure, navigateur, points oubliés, détection |
| `config` | Durcissement Kubernetes, RBAC, en-têtes du proxy, WAF, connexions chiffrées vers les services (LDAPS...), instructions des agents IA |
| `cicd` | Secrets et injection de script dans les pipelines, isolation des runners, gates de sécurité |
| `dependencies` | Versions vulnérables connues, intégrité des lockfiles, confusion de dépendances, code exécuté à l'installation |

Le domaine `*` vérifie aussi :

- aucune divulgation par les sorties, les journaux, les erreurs ou les réponses d'API ;
- jetons, mots de passe et URL avec identifiants absents des journaux, masqués avant stockage et
  dans les extraits renvoyés ;
- les conditions exceptionnelles : rollback, libération des ressources, erreurs non gérées ou
  avalées, valeurs inattendues.

`get_review_checklist` et la page **Checklists** de l'interface web les affichent en entier.

Vous pouvez créer n'importe quel autre domaine (lettres minuscules, chiffres, `-` et `_`,
31 caractères au plus). Deux domaines sont particuliers et ajoutés à **chaque** prompt de
revue, quel que soit le langage :

- `*` contient les points valables pour tous les langages (comme une règle avec
  `languages = ["*"]`) ;
- `company` contient les exigences de votre organisation.

### Frameworks

La checklist d'un framework **complète** celle de son langage : elle ne contient que les pièges du
framework lui-même, ceux qu'une revue du langage seul laisse passer.

| Domaine | Langage | Exemples de points |
|---|---|---|
| `django` | Python | Lookups choisis par le client (`filter(**request.GET)`), `get_queryset` non filtré, ordre des mixins, permissions Django REST framework jamais exécutées |
| `flask` | Python | `login_required` au-dessus de `@app.route`, session lisible côté client, aucune protection CSRF par défaut, débogueur Werkzeug |
| `fastapi` | Python | Router ou `mount()` sans la dépendance de sécurité, `response_model`, `OAuth2PasswordBearer` pris pour une vérification, appels bloquants |
| `spring` | Java, Kotlin | Ordre des matchers, `@PreAuthorize` qui ne s'exécute pas, repositories publiés, SpEL, audience des jetons |
| `react` | TypeScript, JavaScript | Props étalées, URL `javascript:`, secrets dans les variables publiques, état écrit dans la page |
| `nextjs` | TypeScript, JavaScript | Server Actions sans contrôle, autorisation dans le seul middleware, données envoyées aux composants client, cache partagé |
| `vue` (et Nuxt) | TypeScript, JavaScript | `v-html`, templates construits avec des données, routes `server/api`, `runtimeConfig.public`, état partagé entre requêtes |
| `express` | TypeScript, JavaScript | Ordre des middlewares, comparaison des chemins, type des paramètres, promesses rejetées, options de `res.render` |
| `nestjs` | TypeScript, JavaScript | Guards hors de portée, DTO jamais validé, `@Exclude` sans effet, état gardé dans un provider |
| `aspnet` | C# | Ordre du pipeline, `FallbackPolicy`, antiforgery des minimal APIs, Blazor, clés Data Protection, Identity |
| `laravel` | PHP | Route model binding sans policy, `$guarded`, Blade, propriétés Livewire, `APP_KEY`, liens signés |
| `symfony` | PHP | Première règle d'`access_control`, voters, `#[MapRequestPayload]`, Twig, profiler et `APP_SECRET` |
| `rails` | Ruby | Portée des requêtes, `permit`, `render` et `redirect_to`, Active Storage, Action Cable, Devise |

Pour un projet Next.js, `react` et `nextjs` servent tous les deux.

## Checklists des prompts de revue

Les prompts intègrent déjà les checklists les plus utiles.

| Prompt | Checklists intégrées |
|---|---|
| `security-review` | Celles de `language`, puis `api` |
| `codebase-review` | Celles de `languages`, puis `api`, `config` et `cicd` |
| `dependency-review` | `dependencies` |

`*` et `company` sont ajoutées à chaque prompt.

**Certains langages apportent plus que leur checklist** (`security-review`) :

| `language` | Checklists |
|---|---|
| `kotlin` | `kotlin` et `java` |
| `terraform` | `terraform` et `config` |
| `typescript`, `javascript` | `angular` et `node` |
| `docker`, `yaml`, `config` | `config` |
| `gitlab-ci`, `jenkins`, fichiers qui ressemblent à un pipeline | aussi `cicd` |

`dependencies` est ajoutée quand le code ou le diff cite un manifeste, un lockfile ou un SBOM
(`pyproject.toml`, `uv.lock`, `package-lock.json`, `pom.xml`..., par exemple dans un en-tête
`+++ b/web/package-lock.json`).

**Frameworks.** Nommez-le (`python, django`) pour intégrer sa checklist. `security-review`
l'ajoute aussi quand votre code l'importe. Sinon l'agent la récupère.

**Les autres domaines** sont listés à la fin ; l'agent récupère ceux qui s'appliquent :

| Domaine | Récupéré quand le code... |
|---|---|
| `auth` | gère la connexion, les comptes, les sessions, les rôles ou les comptes de service |
| `internet-exposed` | appartient à un projet dont la [carte d'identité](../usage/projects.md#carte-didentite) l'indique |
| `llm` | appelle un modèle de langage ou gère des agents, du RAG ou du MCP |
| `privacy` | traite des données personnelles |

Sans prompt, l'agent appelle `list_checklists` puis `get_review_checklist`
([choix des checklists](index.md#comment-le-systeme-choisit-les-checklists)). Les hôtes qui lisent
les skills par MCP trouvent aussi chacune sous forme
d'[Agent Skill](../reference/prompts-tools.md#agent-skills)
(`skill://secreview/<domain>-checklist/SKILL.md`).

Dans le rapport, l'agent donne le résultat de chaque point. Un point sauté est enregistré en
`not_covered` ([couverture de la revue](../reference/prompts-tools.md#couverture-de-la-revue)).

## Créer un item de checklist

Un item a ces champs :

| Champ | Contenu |
|---|---|
| `domain` | Domaine de l'item (`*`, `company`, `python`, ou un nouveau domaine) |
| `id` | Unique tous domaines confondus, majuscules et un tiret, ex. `ACME-CL-01` (50 caractères au plus) |
| `title` | Nom court du point (300 caractères au plus) |
| `what_to_look_for` | Ce que l'agent doit vérifier (5000 caractères au plus) |
| `cwe` | Facultatif, par exemple `CWE-639` |

Ne réutilisez jamais un `id` pour un autre point : les agents le citent dans leurs rapports. Un
nouvel item ne peut pas utiliser le préfixe d'une famille par défaut (`PY`, `GEN`, `API`... :
[réservés](rules.md#commande-rules)).

### Depuis l'interface web

La page **Checklists** (permission `rules.read`) liste tous les items, avec recherche, tri et
filtres par domaine et origine.

- Avec `rules.manage`, vous créez, modifiez et supprimez les items personnalisés.
- Un item par défaut se modifie mais ne se supprime pas. Modifié, les nouvelles versions ne le
  mettent plus à jour.
- Les changements s'appliquent aussitôt, y compris dans les prompts de revue.

### Avec un pack TOML

Les entrées `[[checklist]]` d'un [pack TOML](rules.md#format-dun-pack) ajoutent ou remplacent
des items par identifiant :

```toml
[[checklist]]
domain = "company"                           # "company" et "*" sont ajoutés à TOUS les prompts de revue
id = "ACME-CL-01"
title = "Tenant isolation"
what_to_look_for = "Every query is filtered by the tenant of the token."
cwe = "CWE-639"
```

```bash
security-review-controller rules import examples/rules/company.toml   # importer un pack
security-review-controller rules delete ACME-CL-01                    # supprimer un item personnalisé
```

Le pack s'importe avec `security-review-controller rules import` ou avec le bouton **Importer**
de la page **Checklists**, qui exporte aussi les items personnalisés ou modifiés
(`security-review-checklists.toml`) ; voir
[import et export](rules.md#import-et-export-dans-linterface-web).

### Avec l'API REST

Voir [les checklists par l'API REST](../advanced/rules.md#les-checklists-par-lapi-rest).

!!! warning "Contenu de confiance"
    Le texte des items est lu par les agents à chaque revue : comme les règles, c'est un contenu
    **de confiance** que seuls les administrateurs modifient. Versionnez vos packs dans un dépôt
    relu.
