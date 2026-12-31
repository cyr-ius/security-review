# Règles

Une règle de scan est un motif recherché dans le code par `scan_code` et
`security-review-ci scan-codebase` : elle donne des pistes que l'agent confirme en lisant le code.
Toutes les règles sont stockées dans la **base de données** : toutes les instances du serveur qui
partagent la base appliquent les mêmes règles. Vos équipes sécurité peuvent ajouter des règles,
modifier les règles par défaut et activer ou désactiver n'importe quelle règle, **sans toucher
au code**.

Les règles se gèrent avec la commande `security-review-controller rules` (import et export de packs
TOML, activation, désactivation, suppression) ou depuis la page **Règles** de
l'[interface web](../usage/index.md), qui
[importe et exporte aussi les packs TOML](#import-et-export-dans-linterface-web). Les mêmes packs
portent les [checklists](checklists.md).

## Règles par défaut

Le serveur est livré avec un jeu de règles et de checklists par défaut, décrit dans le fichier
`default_rules.toml` du paquet (même format qu'un [pack](#format-dun-pack)).

- **Au premier lancement** (création de la base par le serveur ou par une commande CLI), ce
  contenu est copié en base.
- **À chaque démarrage**, les règles par défaut ajoutées par une nouvelle version du serveur
  sont ajoutées, et celles qu'elle a corrigées sont mises à jour, **sauf si un administrateur
  les a modifiées** : une règle modifiée n'est jamais écrasée. Une règle par défaut retirée par
  une nouvelle version est supprimée de la base, sauf si un administrateur l'a modifiée : elle
  est alors conservée comme règle personnalisée.
- Une règle par défaut peut être **modifiée** (motif, sévérité, conseil...) ou **désactivée**,
  mais pas supprimée. `rules list` l'affiche alors avec l'origine `modified` (`modified: true`
  en JSON).
- Si la base est inaccessible ou n'a jamais été initialisée, le serveur applique directement
  les règles du fichier : le scan ne tourne jamais sans règles.
- Pour revenir aux règles par défaut, utilisez `rules import --replace` (voir plus bas).


## Commande `rules`

| Commande | Rôle |
|---|---|
| `rules list [--language L] [--custom] [--format text\|json]` | Liste toutes les règles avec leur origine (`builtin`, `modified`, `custom`) et leur état (`enabled` / `disabled`) |
| `rules import PATH… [--replace]` | Importe des packs TOML (fichiers, ou dossiers dont les `*.toml` sont lus par ordre alphabétique) |
| `rules export [-o FICHIER]` | Exporte en un pack TOML réimportable ce qui diffère des valeurs par défaut (règles personnalisées ou modifiées, règles désactivées) |
| `rules skill [--target T] [-o FICHIER]` | Exporte la revue de sécurité en Agent Skill (zip), pour les agents qui lisent des skills mais pas de serveur MCP ([Agent Skill](../advanced/agent-skill.md)) |
| `rules disable ID…` / `rules enable ID…` | Désactive ou réactive des règles **par défaut ou personnalisées** |
| `rules delete ID…` | Supprime des règles personnalisées ou des items de checklist personnalisés |

- L'import est **tout ou rien** : si une entrée est invalide, rien n'est importé et la commande
  liste les erreurs (code de sortie `2`).
- Sans `--replace`, l'import ajoute ou remplace les entrées par identifiant et ajoute les
  identifiants de `disabled_rules` aux règles déjà désactivées. Avec `--replace`, le contenu
  stocké est d'abord **remis aux valeurs par défaut** (règles et checklists personnalisées
  supprimées, modifications annulées, toutes les règles réactivées) : la base correspond alors
  aux règles par défaut plus les packs importés (pratique pour versionner les règles dans un
  dépôt revu et les déployer depuis la CI).
- `enable`, `disable` et `delete` refusent un identifiant inconnu sans rien modifier. Une règle
  ou un item de checklist par défaut ne peut pas être supprimé : désactivez ou modifiez-le.
- Une **nouvelle** règle ou un **nouvel** item de checklist personnalisé ne peut pas utiliser le
  préfixe d'une famille par défaut (`PY`, `GEN`, `API`, `DEP`... voir
  [Règles par défaut par plateforme](#regles-par-defaut-par-plateforme)) : ces préfixes sont
  réservés aux règles par défaut des versions suivantes, qui ne sont jamais copiées sur une
  entrée existante. Utilisez votre propre préfixe, par exemple `ACME-001`. Reprendre
  l'identifiant d'une entrée par défaut reste permis : cela modifie cette entrée. L'import, la
  CLI et l'interface web refusent un tel identifiant en donnant la raison.
- La commande ne suit pas les liens symboliques ; un pack est limité à 256 Kio.

```bash
security-review-controller rules disable PY-008            # règle par défaut trop bruyante
security-review-controller rules export -o rules.toml      # sauvegarde ou revue
security-review-controller rules import --replace rules.toml
```

```bash
security-review-controller rules import examples/rules/company.toml   # importer un pack
security-review-controller rules list --custom                        # vérifier
```

## Import et export dans l'interface web

Les pages **Règles** et **Checklists** ont des boutons **Exporter** (permission `rules.read`) et
**Importer** (permission `rules.manage`) :

- **Exporter** télécharge un pack TOML de ce qui diffère des valeurs par défaut, comme
  `rules export` : `security-review-rules.toml` (règles personnalisées ou modifiées, règles
  désactivées) depuis la page **Règles**, `security-review-checklists.toml` (items de checklist
  personnalisés ou modifiés) depuis la page **Checklists**.
- **Importer** lit un pack TOML choisi sur votre poste (256 Kio au plus), depuis l'un ou l'autre
  page : les règles, items de checklist et `disabled_rules` qu'il contient sont importés,
  **tout ou rien**, comme `rules import` sans `--replace` (entrées ajoutées ou remplacées par
  identifiant, les autres entrées conservées). Le message donne le nombre d'entrées importées,
  ou les erreurs quand rien n'a été importé. Pour revenir aux valeurs par défaut, utilisez
  `rules import --replace` en CLI.
- **Agent Skill** (permission `rules.manage`, page **Règles**) télécharge la revue de sécurité
  en Agent Skill pour les agents sans MCP, comme `rules skill` (voir
  [Agent Skill](../advanced/agent-skill.md)).

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/v1/packs/rules[?sections=rules\|checklist]` | `rules.read` : pack TOML (les deux sections par défaut) |
| `GET` | `/api/v1/packs/skill[?target=agents\|atx\|kiro\|claude]` | `rules.manage` : Agent Skill (zip) |
| `POST` | `/api/v1/packs/rules` | `rules.manage` : corps `{"name": "acme.toml", "content": "<TOML>"}` ; `422` avec les erreurs si le pack est invalide |

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" -o rules.toml \
  "https://secreview.example.com/api/v1/packs/rules?sections=rules"
```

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

- Un `id` identique à une règle par défaut la **modifie** (elle apparaît alors comme
  `modified` et n'est plus mise à jour par les nouvelles versions du serveur).
- Une modification (CLI, interface web) est prise en compte par chaque serveur en cours
  d'exécution **en quelques secondes**, sans redémarrage ; une modification faite dans la page
  **Règles** s'applique aussitôt sur le serveur Controller, et l'outil `reload_rules` l'applique
  aussitôt sur le serveur MCP.
- Une règle stockée qui ne passe plus la validation est **ignorée et signalée** (outil
  `list_rules`, champ `load_errors`) ; si la base est inaccessible, les règles par défaut du
  fichier `default_rules.toml` s'appliquent.
- Les motifs avec quantificateurs imbriqués (`(a+)+`), trop longs (500 caractères) ou qui
  matchent la chaîne vide sont refusés. Les lignes de plus de 2000 caractères sont tronquées
  avant analyse.
- `security-review-ci scan-codebase` applique les règles de la base du serveur Controller.

!!! warning "Contenu de confiance"
    Les règles internes sont du contenu **de confiance** : seuls les opérateurs qui ont accès à
    la base (CLI) et le rôle `admin` de l'interface web peuvent les modifier. Versionnez les
    packs dans un dépôt revu et déployez-les avec `rules import --replace`.

## Règles par défaut par plateforme

| Famille | Couverture principale |
|---|---|
| `GEN-*` (tous langages) | Identifiants en dur, clés privées, clés cloud, jetons au format connu (GitHub, GitLab, Slack, Google, Stripe, npm), identifiants dans une URL, JWT en dur, SSL/TLS obsolète, secrets écrits dans les journaux, HTTP en clair, URL LDAP, FTP, AMQP, Redis, MQTT ou Telnet en clair, TLS désactivé dans un paramètre de connexion (`sslmode=disable`, `useSSL=false`, Kafka `PLAINTEXT`), certificat non vérifié hors HTTP (`TLS_REQCERT never`, `trustServerCertificate=true`) |
| `PY-*` (Python) | `eval`/`exec`, désérialisation (pickle, `torch.load`, `joblib`...), YAML, commandes shell, SQL formaté, TLS désactivé, crypto faible ou mode ECB, aléa non cryptographique, XXE (lxml), SSTI, `SECRET_KEY` en dur, `ALLOWED_HOSTS = ['*']`, CSRF désactivé, `mark_safe`, cookies sans `Secure`/`HttpOnly`, SSRF, mot de passe haché par une fonction rapide (SHA-256...), comparaison de secrets non constante, fichiers temporaires, vérification de signature JWT désactivée |
| `JV-*` (Java) | Désérialisation (dont XStream, SnakeYAML), commandes OS, SQL et LDAP concaténés, XXE, CSRF, CORS, crypto faible, TLS « trust all », chemins et redirections construits depuis la requête, SSRF via une URL directement issue de la requête, JNDI `lookup` contrôlé par la requête, SpEL/EL, cookies, `Random`, `printStackTrace` |
| `NG-*` (Angular, JavaScript, TypeScript) | Contournement du sanitizer, `innerHTML` et autres puits HTML, mutation de la chaîne de prototypes, `eval`, `setTimeout` avec chaîne, jetons en web storage, `postMessage('*')`, XSRF désactivé, redirections ouvertes ; côté Node.js : commandes shell, SQL interpolé, `$where`, chemins de fichiers, CORS ouvert, TLS désactivé, `jwt.decode`, crypto faible |
| `TS-*` (backend TypeScript et JavaScript : Express, NestJS, Fastify, Prisma, TypeORM, Sequelize) | SQL brut non sûr (`$queryRawUnsafe`, `where` interpolé, `literal`), objet de requête utilisé comme filtre NoSQL, corps de requête lié à un modèle, `vm`/`vm2`, `unserialize`, secret JWT ou de cookie en dur, cookie de session sans `httpOnly`/`secure`, SSRF, `RegExp` construite depuis la requête, réponse réfléchie, `ValidationPipe` sans whitelist, limite de corps énorme, `trust proxy` à `true`, fichiers cachés servis, comparaison de secrets non constante ; politique Helmet désactivée, répertoire du projet servi, `res.render` qui reçoit la requête |
| `GO-*` (Go) | SQL construit avec `fmt.Sprintf`, `sh -c`, `InsecureSkipVerify`, MD5/SHA-1/DES/RC4, `math/rand`, conversions `template.HTML`, chemins, SSRF et redirections depuis la requête, serveur sans timeouts, zip slip, JWT `ParseUnverified` et `none`, CORS ouvert, cookies, `net/http/pprof`, TLS obsolète, modes accessibles en écriture à tous, lecture du corps sans limite |
| `CS-*` (C#, ASP.NET Core, Razor, Blazor) | SQL concaténé ou interpolé (ADO.NET, `FromSqlRaw`, Dapper), `BinaryFormatter` et `TypeNameHandling`, `cmd`/`powershell`, validation de certificat désactivée, crypto faible, `Random`, XXE, `Html.Raw`/`MarkupString`, antiforgery désactivé, CORS ouvert, page d'exception développeur, validation JWT affaiblie, cookies, chemins, redirections et SSRF depuis la requête, filtres LDAP, TLS obsolète, scripts XSLT ; `AllowAnonymous`, proxys non restreints, taille de requête illimitée, valeurs EF Core dans les journaux, mots de passe Identity faibles et absence de verrouillage |
| `RS-*` (Rust) | SQL construit avec `format!`, `sh -c`, `danger_accept_invalid_certs`, blocs `unsafe` et primitives mémoire non sûres (`transmute`, `from_raw_parts`), crypto faible, générateur aléatoire initialisé ou non cryptographique, chemins depuis la requête, CORS permissif, validation JWT désactivée, cookies, HTML construit avec `format!` ou `PreEscaped`, `bincode` sans limite, TLS obsolète |
| `PHP-*` (PHP) | Commandes shell et backticks avec variables, `eval`, `unserialize` sans `allowed_classes`, SQL interpolé, `include` depuis la requête, `echo` de données de la requête, `CURLOPT_SSL_VERIFYPEER` désactivé, mots de passe en `md5`/`sha1`, `==` souple sur des secrets, redirections, `extract($_POST)`, SSRF, secrets en `rand`/`uniqid` |
| `RB-*` (Ruby, Rails) | Commandes et SQL interpolés (`where("... #{}")`), `eval`/`send`/`constantize` depuis `params`, `Marshal.load`/`YAML.unsafe_load`, `html_safe`/`raw`, `params.permit!`, CSRF contourné, `VERIFY_NONE`, redirections et fichiers depuis `params`, MD5/SHA-1, regex de validation ancrées avec `^`/`$` ; Rails : redirection vers un autre hôte, `force_ssl` désactivé, `config.hosts` vidé, template pris dans la requête, moteurs d'administration montés, contrôle d'origine d'Action Cable |
| `KT-*` (Kotlin, Android) | `AndroidManifest.xml` et `network_security_config.xml` : debuggable, sauvegardes, trafic en clair, CA utilisateur acceptées ; commandes et SQL construits par templates de chaîne, pont JavaScript et accès fichiers d'une WebView, certificats ou noms d'hôte acceptés sans contrôle, ECB ou chiffrements faibles, MD5/SHA-1, secrets en `Random`, `MODE_WORLD_READABLE`, `ObjectInputStream` |
| `TF-*` (Terraform, avec les règles `CFG-*`) | Entrée depuis `::/0` ou `*`, blocages d'accès public désactivés, bases et IP publiques, chiffrement au repos désactivé, actions ou principaux `*`, IMDSv1, TLS non imposé ou obsolète, journaux d'audit désactivés |
| `CFG-*` (Docker, Compose, Kubernetes, serveurs) | Conteneur privilégié ou root, socket Docker, namespaces de l'hôte, capacités dangereuses, élévation de privilèges, montages sensibles, ports de bases exposés, secrets dans `ENV`/`ARG`, `ADD` distant, mots de passe par défaut, services sans authentification, RBAC `*` ou `cluster-admin`, buckets publics, CORS `*`, listage de répertoires, SSH faible, `curl \| sh`, debug, WAF désactivé, en mode détection seule ou avec des exclusions trop larges (ModSecurity, Coraza, Ingress NGINX) |
| `GL-*` (GitLab CI) | `include` distant, secrets affichés, DinD sans TLS, `allow_failure`, jeton CI en ligne de commande, variables non fiables évaluées par un shell, `CI_DEBUG_TRACE`, artefacts publics, `GIT_SSL_NO_VERIFY` |
| `JK-*` (Jenkinsfile) | Injection dans `sh`, bibliothèque partagée non épinglée, `agent any`, sandbox désactivée, identifiant interpolé dans une chaîne Groovy, API interne `Jenkins.instance` |
| `CI-*` (CI/CD commun) | Vérification TLS ou de signature désactivée, traçage shell, installation sans lockfile |
| `SP-*` (Spring) | Actuator exposé ou non protégé, console H2, TLS désactivé, logs SQL, `permitAll`, entités liées au corps de requête, détails d'erreur renvoyés, mot de passe dans la configuration, `web.ignoring()`, en-têtes de sécurité désactivés ; motif d'origine `*`, mots de passe en clair, `/**` autorisé, pare-feu HTTP assoupli, fixation de session, `ddl-auto`, `th:utext` |
| `FA-*` (FastAPI, Starlette, Uvicorn) | CORS `*` ou regex `.*`, signature JWT non vérifiée, mode `reload`, `TrustedHostMiddleware` avec `*`, clé de session dans le code, `forwarded_allow_ips="*"`, `debug=True` ; `verify_exp` ou `verify_aud` désactivé, `extra="allow"`, texte d'exception renvoyé |
| `DJ-*` (Django, Django REST framework) | `extra()` et `RawSQL` formaté, `fields = "__all__"`, HTTPS et HSTS désactivés, CORS ouvert, sessions pickle, `AllowAny`, protection contre le clickjacking retirée, hachages de mots de passe rapides, `\|safe` et `autoescape off` (Jinja et Twig compris) |
| `FL-*` (Flask) | `send_file` avec une valeur de la requête, serveur de développement sur `0.0.0.0`, Flask-CORS ouvert, CSRF désactivé pour un formulaire, débogueur Werkzeug |
| `RC-*` (React et front-ends) | `dangerouslySetInnerHTML` sans assainissement, liens pris dans l'URL, secrets dans les variables `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`..., état sérialisé non échappé, HTML brut dans le Markdown |
| `NX-*` (Next.js) | Images de n'importe quel hôte, SVG, Server Actions ouvertes à toutes les origines, redirection vers un paramètre, source maps publiées, comptes liés par e-mail (Auth.js) |
| `VU-*` (Vue, Nuxt) | `v-html`, liens liés à la route, navigation vers un paramètre de l'URL |
| `NS-*` (NestJS) | CORS ouvert, playground et introspection GraphQL, `synchronize: true`, jetons expirés acceptés |
| `LV-*` (Laravel) | `{!! !!}`, SQL brut avec une variable, `$guarded = []`, `create($request->all())`, `APP_DEBUG`, exemptions CSRF, `APP_KEY` dans un fichier, redirections, tous les proxys acceptés |
| `SF-*` (Symfony) | `\|raw`, CSRF désactivé, DQL concaténé, `access_control` public sur `^/`, hachages faibles, `allow_extra_fields` |
| `AI-*` (tous langages, instructions d'assistants IA) | Texte caché à une personne mais lu par un assistant IA : Unicode tags et sélecteurs de variante supplémentaires (`AI-001`), contrôles bidirectionnels de Trojan Source (`AI-002`), caractères de largeur nulle (`AI-003`) ; texte adressé à l'assistant (remplacement de ses instructions, jetons de modèle de conversation comme `<\|im_start\|>`, `AI-004`) ou demandant d'écarter un finding (`AI-005`) |

Langages acceptés par `scan_code` : `python`, `java`, `typescript`, `javascript`, `angular`,
`go`, `csharp`, `rust`, `config`, `yaml`, `docker`, `gitlab-ci`, `jenkins`, `agent-instructions` (fichiers qui pilotent
un assistant IA : `AGENTS.md`, `CLAUDE.md`, `.cursorrules`... ; seules les règles de tous les
langages s'y appliquent) (alias : `golang`, `c#`, `cs`, `dotnet`, `rs`, `jenkinsfile`, `groovy`, `gitlab`, `yml`...).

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
