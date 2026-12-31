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
| `*` | Points valables pour tous les langages : divulgation d'informations par les sorties, les journaux, les erreurs ou les réponses d'API ; secrets absents des journaux (jetons, mots de passe, URL avec identifiants) et masqués avant stockage et dans les extraits renvoyés ; contrôles qui échouent en mode fermé ; isolation entre tenants ; traçabilité des actions sensibles ; conditions exceptionnelles (rollback, libération des ressources, erreurs non gérées ou avalées, valeurs inattendues) |
| `python`, `java`, `go`, `csharp`, `rust`, `php`, `ruby`, `kotlin` | Pièges du langage et des frameworks |
| `terraform` | Exposition réseau, IAM, chiffrement du stockage, secrets dans les variables et l'état, journaux d'audit, modules et providers, provisioners, restauration, plan et apply dans le pipeline |
| `angular`, `node` | Front-end, et backend TypeScript et JavaScript |
| `django`, `flask`, `fastapi`, `spring`, `react`, `nextjs`, `vue`, `express`, `nestjs`, `aspnet`, `laravel`, `symfony`, `rails` | Ce que le framework ajoute à son langage : voir [Frameworks](#frameworks) |
| `api` | Validation des jetons OAuth/OIDC, webhooks, flux métier sensibles, désynchronisation HTTP, injection CRLF, upload de fichiers, WebSocket et server-sent events, GraphQL, gRPC, files de messages |
| `auth` | Réinitialisation du mot de passe, changement d'e-mail, MFA et ses contournements, énumération de comptes, révocation des sessions, liaison de comptes SSO, élévation de privilèges, comptes de service |
| `llm` | Injection de prompt directe et indirecte, sortie du modèle non contrôlée, droits excessifs des outils et des agents, serveurs MCP, cloisonnement du RAG, données envoyées au fournisseur, limites de coût, provenance des modèles |
| `privacy` | Données personnelles : minimisation, conservation et suppression, demandes d'export et d'effacement, consentement et traceurs, partage avec des tiers, journaux et URL, données sensibles, données de test |
| `internet-exposed` | Application accessible depuis Internet : accès direct au serveur d'origine, force brute, requêtes coûteuses, routes d'administration et de documentation, TLS en bordure, protections du navigateur, points d'entrée oubliés, détection des attaques |
| `config` | Durcissement Kubernetes, RBAC, en-têtes du proxy, WAF, connexions chiffrées vers les services (LDAPS...), instructions des assistants IA |
| `cicd` | Secrets et injection de script dans les pipelines, isolation des runners, gates de sécurité |
| `dependencies` | Versions vulnérables connues, intégrité des lockfiles, confusion de dépendances, code exécuté à l'installation |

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

| Prompt | Checklists intégrées |
|---|---|
| `security-review` | Celles de `language` (`python`, `java`, `go`, `csharp`, `rust`, `php`, `ruby`, `kotlin` avec `java`, `terraform` avec `config`, `angular` et `node` pour `typescript` et `javascript`, `config` pour `docker`, `yaml` et `config`, plus `cicd` pour `gitlab-ci`, `jenkins` et les fichiers qui ressemblent à un pipeline), puis `api`, plus `dependencies` quand le code cite un fichier de dépendances |
| `codebase-review` | Celles de `languages`, puis `api`, `config` et `cicd` |
| `dependency-review` | `dependencies` |

Les [checklists de framework](#frameworks) sont ajoutées quand l'appelant nomme le framework
(`language` ou `languages` : `python, django`) et, dans `security-review`, quand le code fourni
l'importe. Sinon, le prompt nomme celles du serveur, et `get_review_checklist` sur un langage nomme
celles de ses frameworks : l'agent récupère celles que le code utilise.

Un fichier de dépendances est un manifeste, un lockfile ou un SBOM pris en charge par
`scan_dependencies` (`pyproject.toml`, `uv.lock`, `package-lock.json`, `pom.xml`...), cité dans
le code ou le diff, par exemple dans un en-tête `+++ b/web/package-lock.json`.

Les checklists `*` et `company` sont ajoutées à chaque prompt. Les autres domaines, internes compris, sont
nommés à la fin des checklists : l'agent récupère avec `get_review_checklist` ceux qui
s'appliquent au code qu'il relit. Pour `auth`, `internet-exposed`, `llm` et `privacy`, qu'aucun langage ne sélectionne, le prompt dit
quand les récupérer : `auth` quand le code gère la connexion, les comptes, les sessions, les rôles ou les comptes de
service, `internet-exposed` quand la [carte d'identité](../usage/projects.md#carte-didentite) du projet l'indique, `llm` quand il appelle un modèle de langage ou gère des agents, du RAG ou du MCP, `privacy` quand il traite des données personnelles. Sans prompt, l'agent appelle lui-même `list_checklists` puis
`get_review_checklist` (voir [Fonctionnement d'une revue](index.md#comment-le-systeme-choisit-les-checklists)).
Les hôtes qui lisent les skills par MCP trouvent aussi chaque checklist sous forme
d'[Agent Skill](../reference/prompts-tools.md#agent-skills) (`skill://secreview/<domain>-checklist/SKILL.md`).

L'agent déclare ensuite le résultat de chaque point parcouru dans `save_security_report` ; un
item d'un domaine utilisé mais non déclaré est enregistré comme `not_covered`
([couverture de la revue](../reference/prompts-tools.md#couverture-de-la-revue)).

## Créer un item de checklist

Un item a ces champs :

| Champ | Contenu |
|---|---|
| `domain` | Domaine de l'item (`*`, `company`, `python`, ou un nouveau domaine) |
| `id` | Identifiant unique, en majuscules avec au moins un tiret, par exemple `ACME-CL-01` (50 caractères au plus). Les agents le citent dans leurs rapports : ne le réutilisez jamais pour un autre point. Il doit être unique tous domaines confondus, et un nouvel item ne peut pas utiliser le préfixe d'une famille par défaut (`PY`, `GEN`, `API`... : [réservés](rules.md#commande-rules)) |
| `title` | Nom court du point (300 caractères au plus) |
| `what_to_look_for` | Ce que l'agent doit vérifier (5000 caractères au plus) |
| `cwe` | Facultatif, par exemple `CWE-639` |

### Depuis l'interface web

La page **Checklists** (permission `rules.read`) liste tous les items, avec recherche, tri et
filtres par domaine et origine. Les utilisateurs avec `rules.manage` créent, modifient ou suppriment les items
personnalisés. Un item par défaut peut être modifié, mais pas supprimé ; un item par défaut
modifié n'est plus mis à jour par les nouvelles versions du serveur. Chaque changement
s'applique aussitôt et est repris dans les prompts de revue.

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

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/v1/checklists` | Liste les items stockés (origine, modifié ou non) et les erreurs de chargement |
| `POST` | `/api/v1/checklists` | Crée un item : corps `{"domain", "id", "title", "what_to_look_for", "cwe"}` |
| `PUT` | `/api/v1/checklists/{domain}/{id}` | Modifie un item |
| `DELETE` | `/api/v1/checklists/{domain}/{id}` | Supprime un item personnalisé |

`GET` exige la permission `rules.read`, les autres routes `rules.manage`.

!!! warning "Contenu de confiance"
    Le texte des items est lu par les agents à chaque revue : comme les règles, c'est un contenu
    **de confiance** que seuls les administrateurs modifient. Versionnez vos packs dans un dépôt
    relu.
