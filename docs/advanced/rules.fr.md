# Règles et checklists en détail

Cette page rassemble les détails techniques des règles, checklists et normes : mises à jour,
import, validation, API REST et couverture complète des règles par défaut. Pour l'usage
quotidien, voir [Règles](../review/rules.md), [Checklists](../review/checklists.md) et
[Normes de développement](../review/standards.md).

## Mise à jour du contenu par défaut

Les règles et checklists par défaut viennent du fichier `default_rules.toml` du paquet.

À chaque démarrage du serveur :

- les règles par défaut ajoutées par une nouvelle version sont ajoutées ;
- celles qu'elle a corrigées sont mises à jour, **sauf si un administrateur les a modifiées** ;
- une règle par défaut retirée par la nouvelle version est supprimée de la base, sauf si un
  administrateur l'a modifiée : elle est alors conservée comme règle personnalisée.

Si la base est inaccessible ou n'a jamais été initialisée, le serveur applique directement les
règles du fichier : le scan ne tourne jamais sans règles.

## Fonctionnement de l'import

- L'import est **tout ou rien** : si une entrée est invalide, rien n'est importé et la commande
  liste les erreurs (code de sortie `2`).
- Sans `--replace`, l'import ajoute ou remplace les entrées par identifiant, et ajoute les
  identifiants de `disabled_rules` aux règles déjà désactivées.
- Avec `--replace`, le contenu stocké est d'abord **remis aux valeurs par défaut** : règles et
  checklists personnalisées supprimées, modifications annulées, toutes les règles réactivées. La
  base correspond alors aux valeurs par défaut plus les packs importés.
- `enable`, `disable` et `delete` refusent un identifiant inconnu sans rien modifier.
- La commande ne suit pas les liens symboliques ; un pack est limité à 256 Kio.

### Préfixes réservés

Une **nouvelle** règle ou un nouvel item de checklist personnalisé ne peut pas utiliser le
préfixe d'une famille par défaut (`PY`, `GEN`, `API`, `DEP`...). Ces préfixes sont réservés aux
règles par défaut des versions suivantes, qui ne sont jamais copiées sur une entrée existante.

Utilisez votre propre préfixe, par exemple `ACME-001`. Reprendre l'identifiant d'une entrée par
défaut reste permis : cela modifie cette entrée. L'import, la CLI et l'interface web refusent un
identifiant réservé en donnant la raison.

## Validation et rechargement

- Une modification (CLI, interface web) est prise en compte par chaque serveur en cours
  d'exécution **en quelques secondes**, sans redémarrage.
- Une modification faite dans la page **Règles** s'applique aussitôt sur le serveur Controller ;
  l'outil `reload_rules` l'applique aussitôt sur le serveur MCP.
- Une règle stockée qui ne passe plus la validation est **ignorée et signalée** (outil
  `list_rules`, champ `load_errors`).
- Les motifs avec quantificateurs imbriqués (`(a+)+`), de plus de 500 caractères ou qui matchent
  la chaîne vide sont refusés.
- Les lignes de plus de 2000 caractères sont tronquées avant analyse.
- `security-review-ci scan-codebase` applique les règles de la base du serveur Controller.

## Les packs par l'API REST

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/v1/packs/rules[?sections=rules\|checklist]` | `rules.read` : pack TOML (les deux sections par défaut) |
| `GET` | `/api/v1/packs/skill[?target=agents\|atx\|kiro\|claude]` | `rules.manage` : Agent Skill (zip) |
| `POST` | `/api/v1/packs/rules` | `rules.manage` : importe un pack |

Le corps du `POST` est `{"name": "acme.toml", "content": "<TOML>"}`. Un pack invalide reçoit
`422` avec les erreurs.

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" -o rules.toml \
  "https://secreview.example.com/api/v1/packs/rules?sections=rules"
```

## Les checklists par l'API REST

| Méthode | Route | Rôle |
|---|---|---|
| `GET` | `/api/v1/checklists` | Liste les items stockés (origine, modifié ou non) et les erreurs de chargement |
| `POST` | `/api/v1/checklists` | Crée un item : corps `{"domain", "id", "title", "what_to_look_for", "cwe"}` |
| `PUT` | `/api/v1/checklists/{domain}/{id}` | Modifie un item |
| `DELETE` | `/api/v1/checklists/{domain}/{id}` | Supprime un item personnalisé |

`GET` exige la permission `rules.read`, les autres routes `rules.manage`.

## Normes de développement

### Réglages des consignes de l'agent

Le panneau **Consignes de l'agent** de la page **Normes** utilise les réglages du serveur
Controller. Les agents reçoivent un texte légèrement différent si le serveur MCP est lancé avec
une autre valeur de :

- `SECREVIEW_SCAN_CODE_MAX_LINES` ;
- `SECREVIEW_AGENT_CI_CLIENT_ENABLED` ;
- `SECREVIEW_REPORT_LANGUAGE` ;
- `SECREVIEW_FIX_MIN_SEVERITY`.

Le fichier `AGENTS.md` d'un dépôt et les instructions de l'hôte ne sont pas affichés.

### API REST

| Méthode | Route | Rôle requis |
|---|---|---|
| `GET` | `/api/v1/agent-guidance` | `standards.read` (instructions et prompts donnés aux agents) |
| `GET` | `/api/v1/standards` | `standards.read` (normes désactivées comprises) |
| `GET` | `/api/v1/standards/{slug}` | `standards.read` |
| `POST` | `/api/v1/standards` | `standards.manage` (`409` si l'identifiant existe déjà) |
| `PUT` | `/api/v1/standards/{slug}` | `standards.manage` (l'identifiant ne change pas) |
| `DELETE` | `/api/v1/standards/{slug}` | `standards.manage` |
| `GET` | `/api/v1/packs/standards` | `standards.read` : fichier TOML de toutes les normes |
| `POST` | `/api/v1/packs/standards` | `standards.manage` : importe un tel fichier |

Le corps de l'import est `{"name": "standards.toml", "content": "<TOML>"}`. Il renvoie les
identifiants créés (`created`) et remplacés (`updated`), ou `422` avec les erreurs si le fichier
est invalide.

```bash
curl -X POST https://secreview.example.com/api/v1/standards \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"slug": "python", "title": "Normes Python", "technologies": ["python", "fastapi"],
       "file_patterns": ["*.py", "pyproject.toml"], "content": "- PEP 8, ruff, typage."}'
```

## Couverture complète des règles par défaut

### `GEN-*` (tous langages)

- Identifiants en dur, clés privées, clés cloud, jetons au format connu (GitHub, GitLab, Slack, Google, Stripe, npm), identifiants dans une URL, JWT en dur, SSL/TLS obsolète ;
- secrets écrits dans les journaux, HTTP en clair, URL LDAP, FTP, AMQP, Redis, MQTT ou Telnet en clair ;
- TLS désactivé dans un paramètre de connexion (`sslmode=disable`, `useSSL=false`, Kafka `PLAINTEXT`), certificat non vérifié hors HTTP (`TLS_REQCERT never`, `trustServerCertificate=true`).

### `PY-*` (Python)

- `eval`/`exec`, désérialisation (pickle, `torch.load`, `joblib`...), YAML, commandes shell, SQL formaté, TLS désactivé, crypto faible ou mode ECB, aléa non cryptographique, XXE (lxml), SSTI, `SECRET_KEY` en dur ;
- `ALLOWED_HOSTS = ['*']`, CSRF désactivé, `mark_safe`, cookies sans `Secure`/`HttpOnly`, SSRF, mot de passe haché par une fonction rapide (SHA-256...), comparaison de secrets non constante, fichiers temporaires ;
- vérification de signature JWT désactivée.

### `JV-*` (Java)

- Désérialisation (dont XStream, SnakeYAML), commandes OS, SQL et LDAP concaténés, XXE, CSRF, CORS, crypto faible, TLS « trust all », chemins et redirections construits depuis la requête ;
- SSRF via une URL directement issue de la requête, JNDI `lookup` contrôlé par la requête, SpEL/EL, cookies, `Random`, `printStackTrace`.

### `NG-*` (Angular, JavaScript, TypeScript)

- Contournement du sanitizer, `innerHTML` et autres puits HTML, mutation de la chaîne de prototypes, `eval`, `setTimeout` avec chaîne, jetons en web storage, `postMessage('*')`, XSRF désactivé, redirections ouvertes ;
- côté Node.js : commandes shell, SQL interpolé, `$where`, chemins de fichiers, CORS ouvert, TLS désactivé, `jwt.decode`, crypto faible.

### `TS-*` (backend TypeScript et JavaScript : Express, NestJS, Fastify, Prisma, TypeORM, Sequelize)

- SQL brut non sûr (`$queryRawUnsafe`, `where` interpolé, `literal`), objet de requête utilisé comme filtre NoSQL, corps de requête lié à un modèle, `vm`/`vm2`, `unserialize` ;
- secret JWT ou de cookie en dur, cookie de session sans `httpOnly`/`secure`, SSRF, `RegExp` construite depuis la requête, réponse réfléchie, `ValidationPipe` sans whitelist, limite de corps énorme ;
- `trust proxy` à `true`, fichiers cachés servis, comparaison de secrets non constante, politique Helmet désactivée, répertoire du projet servi, `res.render` qui reçoit la requête.

### `GO-*` (Go)

- SQL construit avec `fmt.Sprintf`, `sh -c`, `InsecureSkipVerify`, MD5/SHA-1/DES/RC4, `math/rand`, conversions `template.HTML`, chemins, SSRF et redirections depuis la requête, serveur sans timeouts, zip slip, JWT `ParseUnverified` et `none` ;
- CORS ouvert, cookies, `net/http/pprof`, TLS obsolète, modes accessibles en écriture à tous, lecture du corps sans limite.

### `CS-*` (C#, ASP.NET Core, Razor, Blazor)

- SQL concaténé ou interpolé (ADO.NET, `FromSqlRaw`, Dapper), `BinaryFormatter` et `TypeNameHandling`, `cmd`/`powershell`, validation de certificat désactivée, crypto faible, `Random`, XXE, `Html.Raw`/`MarkupString`, antiforgery désactivé, CORS ouvert, page d'exception développeur ;
- validation JWT affaiblie, cookies, chemins, redirections et SSRF depuis la requête, filtres LDAP, TLS obsolète, scripts XSLT, `AllowAnonymous`, proxys non restreints, taille de requête illimitée ;
- valeurs EF Core dans les journaux, mots de passe Identity faibles et absence de verrouillage.

### `RS-*` (Rust)

- SQL construit avec `format!`, `sh -c`, `danger_accept_invalid_certs`, blocs `unsafe` et primitives mémoire non sûres (`transmute`, `from_raw_parts`), crypto faible, générateur aléatoire initialisé ou non cryptographique, chemins depuis la requête ;
- CORS permissif, validation JWT désactivée, cookies, HTML construit avec `format!` ou `PreEscaped`, `bincode` sans limite, TLS obsolète.

### `PHP-*` (PHP)

- Commandes shell et backticks avec variables, `eval`, `unserialize` sans `allowed_classes`, SQL interpolé, `include` depuis la requête, `echo` de données de la requête, `CURLOPT_SSL_VERIFYPEER` désactivé ;
- mots de passe en `md5`/`sha1`, `==` souple sur des secrets, redirections, `extract($_POST)`, SSRF, secrets en `rand`/`uniqid`.

### `RB-*` (Ruby, Rails)

- Commandes et SQL interpolés (`where("... #{}")`), `eval`/`send`/`constantize` depuis `params`, `Marshal.load`/`YAML.unsafe_load`, `html_safe`/`raw`, `params.permit!`, CSRF contourné, `VERIFY_NONE`, redirections et fichiers depuis `params`, MD5/SHA-1, regex de validation ancrées avec `^`/`$` ;
- Rails : redirection vers un autre hôte, `force_ssl` désactivé, `config.hosts` vidé, template pris dans la requête, moteurs d'administration montés, contrôle d'origine d'Action Cable.

### `KT-*` (Kotlin, Android)

- `AndroidManifest.xml` et `network_security_config.xml` : debuggable, sauvegardes, trafic en clair, CA utilisateur acceptées, commandes et SQL construits par templates de chaîne, pont JavaScript et accès fichiers d'une WebView ;
- certificats ou noms d'hôte acceptés sans contrôle, ECB ou chiffrements faibles, MD5/SHA-1, secrets en `Random`, `MODE_WORLD_READABLE`, `ObjectInputStream`.

### `TF-*` (Terraform, avec les règles `CFG-*`)

- Entrée depuis `::/0` ou `*`, blocages d'accès public désactivés, bases et IP publiques, chiffrement au repos désactivé, actions ou principaux `*`, IMDSv1, TLS non imposé ou obsolète ;
- journaux d'audit désactivés.

### `CFG-*` (Docker, Compose, Kubernetes, serveurs)

- Conteneur privilégié ou root, socket Docker, namespaces de l'hôte, capacités dangereuses, élévation de privilèges, montages sensibles, ports de bases exposés, secrets dans `ENV`/`ARG`, `ADD` distant ;
- mots de passe par défaut, services sans authentification, RBAC `*` ou `cluster-admin`, buckets publics, CORS `*`, listage de répertoires, SSH faible, `curl | sh`, debug, WAF désactivé ;
- en mode détection seule ou avec des exclusions trop larges (ModSecurity, Coraza, Ingress NGINX).

### `GL-*` (GitLab CI)

- `include` distant, secrets affichés, DinD sans TLS, `allow_failure`, jeton CI en ligne de commande, variables non fiables évaluées par un shell, `CI_DEBUG_TRACE`, artefacts publics, `GIT_SSL_NO_VERIFY`.

### `JK-*` (Jenkinsfile)

- Injection dans `sh`, bibliothèque partagée non épinglée, `agent any`, sandbox désactivée, identifiant interpolé dans une chaîne Groovy, API interne `Jenkins.instance`.

### `CI-*` (CI/CD commun)

- Vérification TLS ou de signature désactivée, traçage shell, installation sans lockfile.

### `SP-*` (Spring)

- Actuator exposé ou non protégé, console H2, TLS désactivé, logs SQL, `permitAll`, entités liées au corps de requête, détails d'erreur renvoyés, mot de passe dans la configuration, `web.ignoring()` ;
- en-têtes de sécurité désactivés, motif d'origine `*`, mots de passe en clair, `/**` autorisé, pare-feu HTTP assoupli, fixation de session, `ddl-auto`, `th:utext`.

### `FA-*` (FastAPI, Starlette, Uvicorn)

- CORS `*` ou regex `.*`, signature JWT non vérifiée, mode `reload`, `TrustedHostMiddleware` avec `*`, clé de session dans le code, `forwarded_allow_ips="*"`, `debug=True`, `verify_exp` ou `verify_aud` désactivé, `extra="allow"` ;
- texte d'exception renvoyé.

### `DJ-*` (Django, Django REST framework)

- `extra()` et `RawSQL` formaté, `fields = "__all__"`, HTTPS et HSTS désactivés, CORS ouvert, sessions pickle, `AllowAny`, protection contre le clickjacking retirée, hachages de mots de passe rapides ;
- `|safe` et `autoescape off` (Jinja et Twig compris).

### `FL-*` (Flask)

- `send_file` avec une valeur de la requête, serveur de développement sur `0.0.0.0`, Flask-CORS ouvert, CSRF désactivé pour un formulaire, débogueur Werkzeug.

### `RC-*` (React et front-ends)

- `dangerouslySetInnerHTML` sans assainissement, liens pris dans l'URL, secrets dans les variables `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`..., état sérialisé non échappé, HTML brut dans le Markdown.

### `NX-*` (Next.js)

- Images de n'importe quel hôte, SVG, Server Actions ouvertes à toutes les origines, redirection vers un paramètre, source maps publiées, comptes liés par e-mail (Auth.js).

### `VU-*` (Vue, Nuxt)

- `v-html`, liens liés à la route, navigation vers un paramètre de l'URL.

### `NS-*` (NestJS)

- CORS ouvert, playground et introspection GraphQL, `synchronize: true`, jetons expirés acceptés.

### `LV-*` (Laravel)

- `{!! !!}`, SQL brut avec une variable, `$guarded = []`, `create($request->all())`, `APP_DEBUG`, exemptions CSRF, `APP_KEY` dans un fichier, redirections, tous les proxys acceptés.

### `SF-*` (Symfony)

- `|raw`, CSRF désactivé, DQL concaténé, `access_control` public sur `^/`, hachages faibles, `allow_extra_fields`.

### `AI-*` (tous langages, instructions d'agents IA)

- Texte caché à une personne mais lu par un agent IA : Unicode tags et sélecteurs de variante supplémentaires (`AI-001`), contrôles bidirectionnels de Trojan Source (`AI-002`), caractères de largeur nulle (`AI-003`) ;
- texte adressé à l'agent (remplacement de ses instructions, jetons de modèle de conversation comme `<|im_start|>`, `AI-004`) ou demandant d'écarter un finding (`AI-005`).
