# OpenGrep en détail

Cette page s'adresse à ceux qui exploitent ou règlent le
[moteur OpenGrep](../review/analysis/opengrep.md) : stockage des règles, délégation des scans de
fragments, mémoire, analyse entre fichiers, test des règles proposées et routes de l'API.

## Déroulement d'un scan

- Le serveur Controller écrit les fichiers source reçus du client CI dans un répertoire temporaire
  privé.
- Il lance OpenGrep sans shell, lit sa sortie JSON, puis supprime le répertoire.
- Les findings sont normalisés au format habituel des rapports.
- OpenGrep ignore les chemins de sa liste d'exclusion par défaut (répertoires de tests tels que
  `tests/`, `node_modules/`...).

Les fichiers source ne sont jamais exécutés. Ne montez pas de secrets applicatifs ni de chemins de
l'hôte sans rapport dans l'espace de travail du scan.

La durée d'un scan, le nombre de scans simultanés, les cœurs et la mémoire d'un scan sont imposés
par Security Review : au délai, OpenGrep et ses processus sont tués. Gardez malgré tout des limites
de ressources sur le conteneur.

Avec des [moteurs de scan](architecture/scan-engine.md), ce sont eux qui lancent OpenGrep, à la
place du serveur Controller.

### Une faiblesse, un seul finding

Une correspondance d'une règle intégrée est écartée quand une correspondance OpenGrep est sur la
même ligne avec la même CWE. OpenGrep suit le flux de données, il est donc le plus précis des deux
(`PY-005` disparaît derrière `OPENGREP:secreview.python.taint-sql`).

- Les CWE proches comptent comme identiques : CWE-94 et CWE-95 (injection de code), CWE-326,
  CWE-327 et CWE-328 (cryptographie faible).
- Une correspondance avec une autre CWE reste, comme toutes les correspondances des règles quand
  OpenGrep ne s'exécute pas.
- La correspondance OpenGrep prend la sévérité de la règle qu'elle remplace quand elle est plus
  haute : la gate bloque comme avant.
- Les correspondances OpenGrep d'un fichier sont gardées en premier : les règles intégrées ne les
  évincent jamais des 200 correspondances gardées par fichier.

## Stockage et validation des règles

Les règles sont stockées en base, comme les règles internes. Chaque réplica du serveur Controller
voit les mêmes règles, et aucune n'est perdue au redémarrage d'un conteneur.

OpenGrep ne lit que des fichiers. Chaque processus qui le lance (le serveur Controller, un
[moteur de scan](architecture/scan-engine.md#regles)) copie les règles dans
`SECREVIEW_OPENGREP_RULES_DIR`, et met cette copie à jour avant un scan quand une règle a changé.
Ce répertoire est un cache : il n'a besoin d'aucun volume persistant ni partagé. Un fichier posé à
la main n'est pas lu.

Les écritures depuis l'interface web sont d'abord validées avec `opengrep validate`. Créer ou
modifier une règle demande donc l'exécutable OpenGrep sur le serveur Controller (fourni dans l'image
Docker, activé ou non). L'installation des règles par défaut n'en a pas besoin.

Le champ de recherche de l'onglet **Règles OpenGrep** porte sur l'identifiant, le message et la CWE.
Les colonnes sont lues dans le YAML de chaque règle : un champ écrit autrement affiche `—`.

### Mise à niveau depuis les fichiers de règles

Les versions précédentes gardaient les règles en fichiers dans `SECREVIEW_OPENGREP_RULES_DIR`. À son
premier démarrage après la mise à niveau (`db upgrade` crée la table), le serveur Controller les
importe une fois :

- les fichiers de règles de ce répertoire (`<id>.yaml` ou `<id>.yml`, une règle chacun) ;
- les règles par défaut notées dans son manifeste `.secreview-default-rules.json` : une règle par
  défaut modifiée le reste, une règle supprimée n'est pas réinstallée.

Démarrez d'abord un seul réplica, avec le répertoire monté comme avant. Les fichiers ne sont plus
lus ensuite et peuvent être supprimés.

## Délégation des scans de fragments

Quand la délégation est activée, le serveur MCP envoie le fragment de `scan_code` à
`POST /api/v1/scan/content` du serveur Controller, avec le jeton de l'agent. Le serveur Controller
applique ses règles, puis ses règles OpenGrep quand le moteur est activé, et n'enregistre rien.

La réponse indique les moteurs utilisés (`engines` : `rules`, `opengrep`). Tant que la délégation
est désactivée, la route répond `404` : un jeton `mcp` ne peut pas faire lancer OpenGrep pour une
fonction qui n'est pas utilisée.

### L'activer

Le serveur Controller décide, et enregistre son choix en base, où le serveur MCP le lit à chaque
appel.

`SECREVIEW_SCANCODE_DELEGATED`, défini sur le serveur Controller, prend :

| Valeur | Signification |
|---|---|
| `true` | Utiliser l'URL publique du serveur Controller |
| une URL racine | Adresse vue par le serveur MCP, comme `http://controller:8080` sous Compose : les fragments restent sur le réseau interne |
| `false` | Pas de délégation |

Sans la variable, l'interrupteur de la page **Activité** envoie les fragments à l'adresse publique
réglée sur la page **Général** (**Adresse du serveur Controller**). Le serveur MCP doit
l'atteindre.

L'interrupteur donne aussi à
[`scan_codebase`](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase) son ticket
de scan. Il :

- est désactivé par défaut et demande une adresse connue ;
- s'applique au prochain appel de `scan_code` ;
- se désactive quand l'adresse change : réactivez-le pour la nouvelle, afin que les jetons ne
  suivent jamais une adresse modifiée ;
- inscrit chaque changement au journal d'audit (`mcp_scan_delegation.changed`) ;
- est verrouillé quand la variable est définie.

### Jeton, repli et réseau

- Le jeton de l'agent est relayé tel quel. Un jeton `mcp` n'atteint que cette route, le ticket de
  scan et le [test d'une règle proposée](#test-dune-regle-proposee), pas le reste de l'API REST.
- L'appel ne part que vers l'URL configurée, sans proxy ni redirection, avec une réponse bornée.
  Utilisez une URL `https://` quand le serveur Controller n'est pas sur le même réseau privé.

`scan_code` scanne avec les règles du serveur MCP, et donne la raison dans `controller_error`,
quand :

- il n'y a pas de jeton d'appelant (stdio, serveur ouvert) ;
- le serveur Controller est injoignable ;
- OpenGrep reste occupé ;
- `SECREVIEW_MCP_SCAN_TIMEOUT_SECONDS` est dépassé.

Un OpenGrep occupé (`503` avec `Retry-After`) est d'abord réessayé :
`SECREVIEW_MCP_SCAN_BUSY_RETRIES` fois (2 par défaut), à
`SECREVIEW_MCP_SCAN_BUSY_WAIT_SECONDS` d'intervalle (3 s). Un scan de fragment libère son créneau en
quelques secondes : des agents qui appellent `scan_code` plusieurs fois à la fois obtiennent quand
même les règles OpenGrep.

## Concurrence et mémoire

Les fragments ont leurs propres créneaux OpenGrep
(`SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`). Des agents qui appellent beaucoup `scan_code`
ne font jamais attendre les scans de dépôt des pipelines.

Les deux réserves s'additionnent. Dimensionnez l'hôte pour
`SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` + `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`
scans à la fois :

| Scan | Cœurs | Mémoire |
|---|---|---|
| Scan de dépôt | `SECREVIEW_OPENGREP_JOBS` | `SECREVIEW_OPENGREP_MAX_MEMORY_MB` Mio |
| Fragment (un petit fichier) | 1 | `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` Mio |

Par défaut, cela fait 2 Gio + 4 × 512 Mio = 4 Gio. Gardez une limite de mémoire.

Pour les durées et le nombre de moteurs, voir le
[dimensionnement des moteurs de scan](architecture/scan-engine.md#dimensionnement).

## Variables de réglage

Définissez-les sur le serveur Controller, ou sur les moteurs de scan si vous en avez.

| Variable | Défaut | Effet |
|---|---|---|
| `SECREVIEW_OPENGREP_ENABLED` | `false` | Active OpenGrep pour les scans du code complet |
| `SECREVIEW_OPENGREP_BINARY` | `/usr/local/bin/opengrep` | Exécutable OpenGrep |
| `SECREVIEW_OPENGREP_RULES_DIR` | `/var/lib/secreview/rules/opengrep` | Copie de travail des règles de la base |
| `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` | `600` | Durée maximale d'un scan |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` | `1` | Scans simultanés dans un processus |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS` | `4` | [Fragments](#delegation-des-scans-de-fragments) scannés à la fois ; `0` : règles seulement |
| `SECREVIEW_OPENGREP_JOBS` | `2` | Cœurs d'un scan (`--jobs`) |
| `SECREVIEW_OPENGREP_MAX_MEMORY_MB` | `2048` | Mémoire d'un scan, en Mio (`--max-memory`, `0` : sans limite) |
| `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` | `512` | Mémoire d'un fragment, en Mio, un seul cœur (`0` : sans limite) |
| `SECREVIEW_OPENGREP_TAINT_INTRAFILE` | `true` | Suit les données d'une fonction à l'autre dans un fichier |
| `SECREVIEW_OPENGREP_INTERFILE` | `true` | Suit les données [d'un fichier à l'autre](#analyse-entre-fichiers) |
| `SECREVIEW_OPENGREP_INTERFILE_DEPTH` | `3` | Plus longue chaîne d'appels entre fichiers (1 à 10) |
| `SECREVIEW_OPENGREP_INTERFILE_TIMEOUT_SECONDS` | `300` | Durée maximale de l'analyse entre fichiers d'une règle |

- `SECREVIEW_OPENGREP_RULES_DIR` : un `emptyDir` suffit, jamais partagé entre réplicas. Les fichiers
  de règles laissés là par une version précédente sont importés une fois en base.
- `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` : un scan au-delà de la limite est refusé avec `503` et
  `Retry-After`. Pour les fragments, un `503` fait scanner le serveur MCP avec ses propres règles.
- `SECREVIEW_OPENGREP_TAINT_INTRAFILE` (`--taint-intrafile`) : environ 10 à 30 % plus long. Mettez
  `false` pour un exécutable OpenGrep plus ancien, sans l'option.
- `SECREVIEW_OPENGREP_INTERFILE` (`--enable-interfile`) demande OpenGrep 2.0 ou plus récent.
- `SECREVIEW_OPENGREP_INTERFILE_DEPTH` (`--interfile-depth`) borne aussi le
  `taint_interfile_depth` de chaque règle.
- `SECREVIEW_OPENGREP_INTERFILE_TIMEOUT_SECONDS` (`--interfile-timeout`) reste dans la limite de
  `SECREVIEW_OPENGREP_TIMEOUT_SECONDS`.

L'[image Docker](deployment/docker.md#images-publiees) embarque une version figée d'OpenGrep (2.2.0)
dans `/usr/local/bin/opengrep`. Elle est vérifiée par son empreinte SHA-256 à la construction : un
seul exécutable statique, en lecture seule pour l'utilisateur du service.

## Analyse entre fichiers

Seules les règles de propagation dont les options portent `taint_interfile: true` sont concernées :
toutes les règles de propagation par défaut.

Un [fragment de `scan_code`](#delegation-des-scans-de-fragments) et un fichier enregistré dans l'IDE
ne contiennent qu'un fichier : ils ne l'utilisent jamais. Un
[scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)
(`scan_changes`, `scan-codebase --changed`) l'utilise sur les fichiers modifiés et ceux qui les
entourent.

### Replis

Hormis sur un très gros projet, où OpenGrep
[abandonne des règles faute de mémoire](architecture/scan-engine.md#duree-et-memoire-dun-scan), ce
que l'analyse ne peut pas couvrir est scanné sans elle :

- Un fichier exclu du graphe entre fichiers (un projet TypeScript à part, par exemple) ne reçoit
  aucune règle de propagation entre fichiers. Une seconde passe sans l'analyse le couvre, et les
  correspondances des deux passes sont fusionnées.
- Quand le scan avec l'analyse échoue (délai, erreur, OpenGrep antérieur à la 2.0), il est relancé
  sans elle et le serveur Controller journalise un avertissement.

Avec la seconde passe ou le second scan, un scan peut prendre jusqu'à deux fois
`SECREVIEW_OPENGREP_TIMEOUT_SECONDS`.

### Coût

Mesuré sur le code de Security Review (450 fichiers) :

| Analyse | Durée | Mémoire |
|---|---|---|
| Sans | 14 s | 290 Mio |
| Avec | 55 s | 620 Mio |

Quand l'analyse d'une règle s'arrête à sa profondeur ou à son délai, ses correspondances sont
gardées, un flux plus long peut être manqué, et le serveur Controller journalise le nombre de règles
concernées. Résultats sur des projets open source :
[banc de détection](../reference/detection-benchmark.md#analyse-entre-fichiers).

## Ce que suivent les règles par défaut

Les packs de la communauté ne sont pas redistribués : leurs licences (Semgrep Rules License, ou LGPL
avec Commons Clause pour le fork `opengrep-rules`) interdisent leur usage dans un produit comme
celui-ci.

### Sources

Une valeur est suivie quand elle vient :

- de la requête : Flask, Django, FastAPI, aiohttp, Tornado, Bottle, Pyramid, Azure Functions,
  Spring, servlets, Express, NestJS, Koa, Hono, contrôleurs et Minimal APIs ASP.NET Core,
  superglobales PHP, Laravel, Symfony, Rails, `net/http`, Gin, Echo, Fiber, Ktor ;
- des paramètres qu'un framework remplit pour le handler : segments `<nom>` de Flask, paramètres
  d'URL de Django, paramètres de requête et modèles Pydantic de FastAPI déclarés dans le fichier ou
  nommés comme un schéma de requête (`ItemCreate`, `UserIn`), paramètres Spring sans annotation ;
- d'un socket, d'un websocket, d'un événement AWS Lambda ou d'un intent Android.

Elle est suivie à travers les variables, la construction de chaînes, les builders et les collections
(`StringBuilder.append`, `strings.Builder`, `list.add`, `push`, `<<`...) jusqu'à un appel
dangereux : SQL, commande, chemin de fichier, URL sortante, redirection, template, HTML,
désérialisation.

### Assainisseurs

Un assainisseur sur le chemin l'arrête :

- un nombre (`int()`) ;
- un nom de fichier (`secure_filename`, `path.basename`) ;
- un échappement adapté à la destination (`html.EscapeString`, `shlex.quote`, un identifiant SQL
  cité par le pilote, une valeur encodée dans une URL à l'hôte fixe) ;
- pour un journal en Python : un champ booléen ou numérique (`body.enabled`), les noms de champs
  d'un modèle Pydantic (`sorted(body.model_dump())`), un statut ou une sévérité (`body.status`), ou
  un paramètre de chemin d'un type autre que `str` (`Annotated[ProjectName, Path()]`).

Un contrôle dans un `if` (`url.startswith("/")`, `Url.IsLocalUrl`) n'est pas vu comme un
assainisseur : la valeur reste signalée.

### Ce qui n'est pas suivi

- Les données locales (arguments de ligne de commande, entrée standard, variables d'environnement)
  ne sont pas des sources : un outil en ligne de commande qui fait ce que son propre utilisateur
  demande ne franchit aucune frontière de confiance.
- Une valeur relue depuis la base, un fichier ou un cache non plus. Une valeur enregistrée par une
  requête et utilisée par une suivante (injection de second ordre) est laissée à la revue.
- La valeur est suivie dans un fichier, d'une fonction à l'autre
  (`SECREVIEW_OPENGREP_TAINT_INTRAFILE`), et, dans un scan du code, d'un fichier à l'autre
  ([analyse entre fichiers](#analyse-entre-fichiers)). Voir le
  [banc de détection](../reference/detection-benchmark.md).

### Structure et gestion des erreurs

- **Structure** : une option absente (fabrique XML sans `disallow-doctype-decl`, archive extraite
  sans filtre, serveur HTTP sans délais, Dockerfile sans `USER`) ou une combinaison d'arguments
  (CORS avec toute origine *et* identifiants).
- **Gestion des erreurs** (OWASP A10:2025) : une fonction nommée comme un contrôle de sécurité
  (`has_permission`, `verifyToken`, `isAllowed`...) qui répond oui dans sa branche d'erreur, une
  vérification dont l'erreur est ignorée, le message ou la pile d'une erreur inattendue envoyé au
  client.

Les règles de gestion des erreurs reposent sur les noms : un contrôle nommé autrement est laissé à la
revue (point `GEN-03` des checklists).

## Règles par défaut par langage

Les identifiants des règles suivent `secreview.<langage>.<contrôle>` (`secreview.go.zip-slip`). Leurs
métadonnées donnent la CWE et la catégorie OWASP, reprises dans les findings.

### Python (`python`) : 42 règles

**Flux de données (taint) :**

- SQL, NoSQL, commande, injection d'arguments, réflexion non sûre, sélection dynamique de vue/template, `eval`, SSRF, chemin, redirection, template, HTML (réponses Flask, Django et FastAPI), XPath, LDAP, session (trust boundary)
- désérialisation, mass assignment, expression régulière (ReDoS), modèle `str.format`, journal (message ou argument `%s` ; `%r` est sûr), en-tête Host dans les e-mails (liens de réinitialisation), en-têtes d'e-mail

**Autres contrôles :**

- TLS, YAML, JWT, debug, CORS, archives, hachages, cookies, XXE, `random` pour un secret, TLS 1.0/1.1, `requests` sans timeout, `csrf_exempt`, secrets comparés avec `==`, `SessionMiddleware` FastAPI sans `https_only`

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée
- Détails d'une erreur inattendue dans la réponse

### Java, Spring (`java`) : 43 règles

**Flux de données (taint) :**

- SQL/JPQL, commande, injection d'arguments, réflexion non sûre, sélection dynamique de vue/template, `ScriptEngine`/Groovy, chemin, SSRF, redirection, XSS, XPath, session (trust boundary), SpEL/OGNL, Velocity/FreeMarker, JNDI/LDAP, requêtes MongoDB, expression régulière (ReDoS)
- en-tête de réponse (CRLF), journal, en-tête Host dans les e-mails (liens de réinitialisation), en-têtes d'e-mail

**Autres contrôles :**

- Entité liée à la requête et enregistrée (mass assignment), désérialisation, XXE (DOM, SAX, StAX), CSRF, TLS sans vérification, nom d'hôte, chiffrements, hachages, cookies, Jackson, SnakeYAML, zip slip
- `Random` pour un secret, JWT non vérifié, TLS 1.0/1.1, `XMLDecoder`, XStream, CORS avec toute origine et identifiants, secrets comparés avec `equals`

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée

### JavaScript, TypeScript, Angular (`javascript`) : 35 règles

**Flux de données (taint) :**

- SQL, NoSQL, commande, injection d'arguments, réflexion non sûre, sélection dynamique de vue/template, désérialisation, mass assignment, `eval`/`vm`, chemin, SSRF, redirection, XSS, RegExp, templates, pollution de prototype, XPath, LDAP, journal
- XSS DOM depuis l'URL ou la route, en-tête Host dans les e-mails (liens de réinitialisation)

**Autres contrôles :**

- Données `message` lues sans vérifier leur origine, `bypassSecurityTrust*`, TLS, CORS, JWT, cookies, cryptographie, XXE (`noent`), `Math.random` pour un secret, `postMessage` vers toute origine, zip slip

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée
- Détails d'une erreur inattendue dans la réponse

### Go (`go`) : 26 règles

**Flux de données (taint) :**

- SQL, commande, injection d'arguments, réflexion non sûre, chemin, SSRF, redirection, XSS, templates, LDAP, MongoDB, `log` standard, en-tête Host dans les e-mails (liens de réinitialisation)

**Autres contrôles :**

- `InsecureSkipVerify`, zip slip, délais du serveur, cryptographie, `math/rand` pour un secret, JWT non vérifié, cookies, TLS 1.0/1.1, client HTTP sans timeout, secrets comparés avec `==`

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée
- Détails d'une erreur inattendue dans la réponse

### C#, ASP.NET Core (`csharp`) : 34 règles

**Flux de données (taint) :**

- SQL (ADO.NET, EF Core, Dapper), processus, Dynamic LINQ, injection d'arguments, réflexion non sûre, sélection dynamique de vue/template, chemin, SSRF, redirection, XSS, XPath, LDAP, MongoDB, scripts Roslyn
- templates (Razor, Scriban, DotLiquid), expression régulière sans délai (ReDoS), journal `ILogger`, en-tête Host dans les e-mails (liens de réinitialisation)

**Autres contrôles :**

- Désérialiseurs, validation des certificats, JWT, cryptographie, DTD, encodage HTML, CORS, zip slip, `System.Random` pour un secret, cookies, TLS 1.0/1.1, antiforgery désactivé, secrets comparés avec `==`
- Entité liée à la requête et enregistrée ou `TryUpdateModelAsync` sans liste de propriétés (overposting)

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée

### PHP : PHP natif, Laravel, Symfony (`php`) : 25 règles

**Flux de données (taint) :**

- SQL (mysqli, PDO, requêtes brutes Laravel), filtres MongoDB, commande, injection d'arguments, réflexion non sûre, templates (Twig, Smarty, Blade), inclusion de fichier, chemin
- fichier envoyé enregistré sous le nom choisi par le client, XPath, LDAP, expression régulière (ReDoS), journal, mass assignment, SSRF (cURL, Guzzle, HTTP Laravel), XSS (`echo`), redirection, `unserialize`
- injection d'en-tête HTTP de réponse, en-tête Host dans les e-mails (liens de réinitialisation), en-têtes d'e-mail

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée
- Détails d'une erreur inattendue dans la réponse

### Ruby, Rails (`ruby`) : 21 règles

**Flux de données (taint) :**

- fragments SQL d'Active Record, commande shell, injection d'arguments, réflexion non sûre, templates (ERB, Haml, `render inline:`), sélection de vue, XPath, LDAP, expression régulière (ReDoS), journal, mass assignment (`permit!`)
- `eval`/`send`/`constantize`, chemin et `send_file`, SSRF, `html_safe`/`raw`, redirection, `Marshal`/`YAML.unsafe_load`, en-tête Host dans les e-mails (liens de réinitialisation)

**Autres contrôles :**

- Zip slip

Les conditions par hash, les fonctions d'aide des routes et les enregistrements lus en base ne sont pas des sources.

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée
- Détails d'une erreur inattendue dans la réponse

### Kotlin : Spring, Ktor, Android (`kotlin`) : 26 règles

**Flux de données (taint) :**

- SQL (JDBC, JdbcTemplate, JPA, Exposed, SQLite), requêtes MongoDB, commande, moteurs de script, SpEL/OGNL, Velocity/FreeMarker, JNDI/LDAP, XPath, session (trust boundary), en-tête Host dans les e-mails, en-têtes d'e-mail
- redirection d'intent Android, injection d'arguments, réflexion non sûre, sélection dynamique de vue/template, chemin, SSRF (RestTemplate, WebClient, OkHttp, client Ktor), redirection, XSS (Ktor, servlets, WebView), `ObjectInputStream`, expression régulière (ReDoS)
- journal

**Autres contrôles :**

- Entité liée à la requête et enregistrée (mass assignment), zip slip

**Gestion des erreurs :**

- Contrôle de sécurité qui laisse passer en cas d'erreur
- Erreur d'un contrôle de sécurité ignorée

Les extras d'intent et les paramètres d'URI d'un composant Android sont des sources.

### Rust (`rust`) : 16 règles

**Flux de données (taint) :**

- SQL (sqlx, diesel, pilotes), commande, injection d'arguments, chemin, SSRF, redirection, HTML, templates (tera, handlebars, minijinja) depuis les extracteurs axum et actix-web

**Autres contrôles :**

- SQL construit avec `format!`, shell, TLS, cryptographie, JWT, CORS, cookies, HTML

### TypeScript : NestJS, Prisma, TypeORM (`typescript`) : 5 règles

**Autres contrôles :**

- `$queryRawUnsafe`/`$executeRawUnsafe` avec une chaîne construite, `query`/`where`/`orderBy` TypeORM construits par template literal ou `+`, `ValidationPipe` sans `whitelist: true`, `eval`/`Function` dynamique, algorithme JWT `none`

### Dockerfile (`dockerfile`) : 6 règles

**Autres contrôles :**

- Pas de `USER` avant `CMD`/`ENTRYPOINT`, dernier `USER` à root, `ADD` d'une URL sans `--checksum`, secret dans `ENV`/`ARG`, `curl \| sh`, image de base non épinglée sur un digest

### GitHub Actions (`github-actions`) : 12 règles

**Autres contrôles :**

- Injection de script avec `${{ }}`, `pull_request_target` qui récupère le code de la pull request, action non épinglée sur un SHA, `write-all`, artefacts de `workflow_run`
- Runner auto-hébergé sur les pull requests, `secrets: inherit` vers un autre dépôt, pas de `permissions`, `issue_comment` qui récupère une pull request, cache dans `pull_request_target`
- Images de containers non épinglées sur des digests, expressions écrites dans les fichiers d'environnement

### Kubernetes (`kubernetes`) : 3 règles

**Autres contrôles :**

- Containers privilégiés, volumes `hostPath` et charges de travail explicitement root ou dont l'exécution non-root est désactivée

### Terraform (`terraform`) : 3 règles

**Autres contrôles :**

- Ingress public de groupe de sécurité, réglages d'accès public S3 et identifiants AWS codés en dur

## Mises à jour des règles par défaut

À chaque démarrage, le serveur Controller copie les règles par défaut en base, qu'OpenGrep y
tourne ou non (les moteurs de scan les obtiennent de lui) :

| Règle | Ce qui se passe |
|---|---|
| Nouvelle | Installée |
| Laissée telle qu'installée | Mise à jour avec la nouvelle version |
| Modifiée ou supprimée dans l'onglet **Règles OpenGrep** | Non touchée |
| Plus fournie | Retirée, sauf si elle a été modifiée |

## Règles proposées par les agents

Le serveur MCP enregistre seulement la proposition en base. Les prompts de revue demandent à l'agent
de ne proposer une règle qu'après avoir enregistré le rapport.

### Ce qui est refusé

- Un YAML qui ne contient pas exactement une règle avec l'`id` proposé (le YAML est analysé : une
  seconde règle, une règle en style compact ou une clé répétée est refusée).
- Le préfixe `secreview.`, réservé aux règles par défaut.
- Une règle qui semble contenir un secret, ou avec des caractères invisibles.
- Un doublon : un identifiant déjà installé, ou une règle qui détecte le même code qu'une règle
  installée, une règle par défaut ou une autre proposition en attente.

Deux règles détectent le même code quand elles ne diffèrent que par leur `id`, `message`,
`metadata`, `severity` ou `fix`, leurs commentaires, l'indentation, les espaces ou les guillemets
autour d'une valeur. Le refus nomme la règle existante, ou la proposition quand elle est du même
projet.

### Limites

- Le jeton doit atteindre le projet et y avoir `reports.write`, comme pour `save_security_report`.
- Une nouvelle proposition avec l'identifiant d'une proposition en attente du même projet la
  remplace (depuis un autre projet, elle est refusée). C'est ainsi qu'un agent corrige une
  proposition en attente.
- Au plus `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS` propositions attendent en même temps.
- La raison est masquée et bornée comme celle d'une proposition de statut.

### Décision

Seule une personne connectée à l'interface web décide : un jeton Bearer, qu'un agent peut détenir,
obtient `403`. Une approbation valide la règle avec `opengrep validate` et l'installe. Elle ne
remplace jamais une règle installée (`409`). La proposition, l'approbation et le rejet sont inscrits
au [journal d'audit](audit-log.md).

## Test d'une règle proposée

Avant d'enregistrer la proposition, le serveur MCP envoie la règle et son code de test au serveur
Controller (`POST /api/v1/scan/rule-tests`), qui exécute OpenGrep dessus.

| Résultat | Quand |
|---|---|
| Réussi | Chaque ligne `ruleid:` est détectée et aucune ligne `ok:` |
| En échec | Un cas échoue, OpenGrep refuse la règle, ou une des deux sortes de cas manque |
| Non testée | Le test ne peut pas s'exécuter ; la raison est dans `test` |

Une règle en échec est refusée : l'agent reçoit les numéros de ligne, la corrige et la propose à
nouveau.

- Le test demande la [délégation de `scan_code`](#delegation-des-scans-de-fragments) et OpenGrep sur
  le serveur Controller lui-même (`SECREVIEW_OPENGREP_ENABLED`) : les moteurs de scan ne
  l'exécutent pas.
- En stdio, sans code de test, ou quand OpenGrep est occupé, la règle n'est pas testée.
- Personne n'a encore lu la règle : seuls les modes `search` et `taint` s'exécutent, sans alias
  YAML, une règle à la fois et dans les limites d'un scan de fragment. Les `paths` de la règle sont
  ignorés.
- La route n'enregistre et n'installe rien.
- Un test réussi ne porte que sur le YAML proposé : une règle corrigée par l'approbateur est
  affichée comme non testée.

## Routes de l'API

| Route | Permission | Rôle |
|---|---|---|
| `GET /api/v1/opengrep/proposals?status=pending` | `rules.manage` | Propositions d'un statut, les plus récentes d'abord, avec leur `total` |
| `POST /api/v1/opengrep/proposals/{id}/approve` | `rules.manage`, session web | Valide et installe la règle |
| `POST /api/v1/opengrep/proposals/{id}/reject` | `rules.manage`, session web | La règle n'est pas installée |

- `status` vaut `pending` (défaut), `approved` ou `rejected`.
- Corps de `approve` : `{"content": null}`, ou le YAML corrigé.
- Corps de `reject` : `{"reason": null}`.
