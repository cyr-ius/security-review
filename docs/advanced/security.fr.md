# Garanties de sécurité en détail

Cette page liste toutes les garanties de sécurité de Security Review, thème par thème. Pour le
résumé et ce que vous avez à faire, voir [Sécurité et limites](../reference/security.md).

## Processus et transport

### Deux processus séparés

Le serveur MCP (exposé aux agents) et le serveur Controller (API REST, interface web,
administration) tournent séparément et ne partagent que la base (voir
[Architecture](architecture/index.md)).

| Processus | Accepte |
|---|---|
| Serveur MCP | Jetons `mcp` et `admin` |
| Serveur Controller | Sessions web, jetons `admin` et `api` |
| Serveur Controller, routes de pipeline (`/api/v1/ci/`) | Aussi les jetons `ci` |

Sur `/api/v1/ci/`, un jeton `ci` lit le gate, le SARIF et la tendance, et lance des scans qui
enregistrent des rapports de ses projets. Il n'atteint rien d'autre.

Le serveur Controller n'expose aucune route d'écriture sans jeton. La compromission du serveur MCP
exposé ne donne pas accès à l'interface d'administration.

### Transport HTTP

L'authentification par jeton Bearer et le TLS sont intégrés (voir
[Jetons Bearer](bearer-tokens.md) et [TLS](tls.md)).

- Tant qu'aucun jeton n'existe, le serveur MCP reste fermé. Seul le serveur d'enrôlement, sans
  aucun outil, est accessible.
- Il ne s'ouvre sans jeton que s'il écoute sur localhost ou avec
  `SECREVIEW_ALLOW_UNAUTHENTICATED=true`, et que la [connexion OAuth](mcp-oauth.md) est
  désactivée.
- Si l'écoute n'est pas sur localhost, un avertissement est journalisé quand l'authentification
  ou le TLS manque.
- Le serveur ne génère jamais de certificat TLS. Le HTTPS utilise le certificat fourni par
  l'opérateur, signé par une [autorité de certification](tls.md#autorite-de-certification).
- Le serveur MCP n'a pas de limitation de débit. Le serveur Controller limite son API REST (voir
  [Comptes](#limites-sur-les-essais-et-les-requetes)).

### Taille des corps de requête

Sur le **serveur Controller**, chaque corps est borné avant d'être analysé (`413` au-delà) :

| Routes | Limite |
|---|---|
| Routes JSON, publiques comprises (connexion, SSO) | 512 Kio |
| Imports de packs | 8 Mio |
| Scans de pipeline | `SECREVIEW_MAX_SCAN_REQUEST_MB` |

Le `Content-Length` déclaré est vérifié d'abord, un corps fragmenté (chunked) au fil de la lecture.

Sur le **serveur MCP**, un corps sur `/mcp` n'est lu qu'après la vérification du jeton (`413`
au-delà) :

| Client | Limite |
|---|---|
| Authentifié | `SECREVIEW_MAX_MCP_REQUEST_MB` |
| Sans jeton, servi par le serveur d'enrôlement | 64 Kio |

Un jeton refusé reçoit son `401` avant que son corps soit lu.

## Jetons et rôles

### Stockage et révocation

Les jetons sont stockés en base et seules leurs empreintes SHA-256 sont conservées. Chaque requête
recherche l'empreinte du jeton présenté, ce qui ne révèle rien d'exploitable sans préimage. Elle la
vérifie ensuite en temps constant.

Une révocation est donc immédiate sur toutes les instances.

### Rôles

Chaque jeton porte un [rôle](../usage/tokens.md) : `mcp`, `api`, `admin`, `ci` ou `metrics`. Un
jeton ne crée jamais un autre jeton personnel.

Un jeton créé avec `--project` est limité à ce projet dans les outils MCP et les routes de
pipeline. Tout autre projet, rapport ou finding est traité comme inexistant (voir
[jetons restreints à un projet](bearer-tokens.md#jetons-restreints-a-un-projet)).

Un utilisateur web détient au plus `SECREVIEW_PERSONAL_TOKENS_PER_USER` jetons personnels de chaque
rôle (1 par défaut).

### Jetons `mcp`

- Un jeton `mcp` sans projet accède à tous les outils MCP et à tous les projets.
- Un jeton `mcp` personnel atteint les projets que son utilisateur peut lire à l'instant. Quand
  l'utilisateur n'en a pas, il n'en atteint aucun : jamais tous les projets par défaut.
- Il n'enregistre de rapport et ne propose de statut que sur les projets de `reports.write`. Lire
  un projet ne permet jamais à un agent d'y écrire.
- Il s'arrête quand l'utilisateur est supprimé ou doit changer un mot de passe défini par un
  administrateur.

### Jetons `api`

Un jeton `api` ne porte que des droits du contrôle d'accès, lus à chaque requête :

- **Jeton personnel** : les droits de son utilisateur. Il est supprimé avec l'utilisateur, et
  jamais renouvelé par un tiers, dont le nouveau secret porterait les droits de l'utilisateur.
- **Jeton de rôle** : les permissions de son rôle et ses droits par projet sur ses projets. Son
  créateur doit détenir chaque permission.

### Jetons de pipeline `ci`

- Toujours restreints à des projets. Un jeton `ci` sans projet ne peut pas être créé, et un jeton
  trouvé sans projet n'en atteint aucun.
- Un jeton `ci` personnel atteint les projets que son utilisateur peut lire à l'instant, et
  n'enregistre de scan que sur ceux de `reports.write`, comme un jeton `mcp` personnel.
- Un jeton `mcp` personnel n'atteint jamais les routes de pipeline (un usage par jeton).
- Il ne lit que le gate, le journal SARIF et la tendance de ses projets. Les autres routes du
  serveur Controller, `/mcp` et l'interface web répondent `403`, les autres projets `404`.

Le client de pipeline ([`security-review-ci`](architecture/ci.md)) :

- n'ouvre aucune base ;
- ne lit le jeton que dans l'environnement ou sur stdin ;
- refuse le HTTP en clair hors localhost, les identifiants dans l'URL et les redirections ;
- borne les réponses.

### Le rôle `ide`

Le rôle `ide` n'est jamais stocké : il marque le jeton d'accès OAuth d'un éditeur
([portée `ide`](mcp-oauth.md#editeurs-portee-ide), désactivée par défaut).

Il n'atteint que `/api/v1/ide/*`, jamais le serveur MCP ni une autre route :

- la lecture des findings ouverts et du gate des projets que lit son utilisateur ;
- un flux qui signale qu'un projet a changé, dont le jeton est revérifié au plus 5 minutes après ;
- le scan d'un fichier sans l'enregistrer.

Un jeton `mcp` ou `ci` n'atteint jamais `/api/v1/ide/*`.

### Expiration et renouvellement

- Un jeton expiré n'authentifie plus rien (`401`).
- `SECREVIEW_TOKEN_MAX_DAYS` borne la validité de tout jeton créé ou renouvelé.
- Les jetons expirés comptent toujours comme configurés : un serveur dont tous les jetons ont
  expiré reste fermé.
- Un renouvellement n'enregistre que l'empreinte du nouveau secret. L'empreinte précédente est
  conservée pendant le délai de grâce (168 heures au plus), comparée en temps constant comme
  l'actuelle.
- L'ancien secret d'un jeton expiré ne revient jamais.

Voir [expiration et renouvellement](bearer-tokens.md#expiration-et-renouvellement-des-jetons).

### Jetons refusés sur `/mcp`

Un jeton inconnu, révoqué ou expiré reçoit un `401`. Sa description invite l'utilisateur à se
connecter à l'interface web pour créer un nouveau jeton MCP personnel (voir
[jeton refusé](architecture/mcp-server.md#jeton-refuse-se-reconnecter)). Il n'atteint jamais le
serveur d'enrôlement.

Le serveur MCP journalise chaque refus en avertissement, avec l'adresse du client :
`Rejected unauthenticated request` ou `Rejected expired token`. La
[métrique](../reference/metrics.md) `secreview_auth_rejections_total` ne compte que les refus du
serveur Controller.

L'adresse de l'interface web donnée dans cette description (`SECREVIEW_PUBLIC_URL` + `/ui`) est une
URL publique. Elle ne contient aucun identifiant : ils sont refusés au démarrage et dans
l'interface web, où chaque modification est auditée.

### Métriques

`/metrics` n'existe que sur le serveur Controller (le serveur MCP garde `/mcp` et `/healthz`). Il
demande un jeton `metrics` ou `admin`, et un jeton `metrics` n'atteint rien d'autre.

La réponse contient des nombres et des noms de projets, jamais un finding, un label de jeton ou un
secret. Chaque valeur de label est échappée (voir
[métriques Prometheus](../reference/metrics.md)).

## Connexion OAuth des clients MCP

`SECREVIEW_MCP_OAUTH_ENABLED` est désactivée par défaut. Le serveur Controller est le serveur
d'autorisation ; le serveur MCP ne fait que vérifier les jetons en base. Voir
[Connexion OAuth des clients MCP](mcp-oauth.md).

### Clients et codes

- Tout client est public : PKCE `S256`, aucun secret client conservé.
- Les URI de redirection visent l'interface loopback, sauf hôte https ou schéma listé par
  l'opérateur. Aucun autre site ne reçoit de code.
- Au plus 10 000 demandes sont en attente à la fois.
- Les codes sont à usage unique (60 secondes).

### Jetons et autorisations

- Seules les empreintes SHA-256 des jetons sont conservées.
- Un rafraîchissement remplace les deux jetons, et un jeton de rafraîchissement réutilisé révoque
  l'autorisation.
- Portée `ide` : dans les 10 secondes qui suivent un rafraîchissement, un jeton réutilisé est
  seulement refusé, sans révocation, car les fenêtres d'un éditeur partagent l'autorisation.
- Un jeton agit comme un jeton `mcp` personnel de son utilisateur, sur le serveur MCP seulement, et
  est supprimé avec l'utilisateur.
- Une autorisation ne vaut que pour l'URL du point d'accès MCP pour laquelle elle a été émise
  (ressource RFC 8707). Après un changement de cette URL, ses jetons sont refusés et le client se
  reconnecte.

### La désactiver

Autoriser un client exige une session web. C'est refusé, comme toute autorisation et tout jeton
`mcp` ou `ci` personnel, avec `SECREVIEW_PERSONAL_TOKENS_ENABLED=false`.

Tant que la connexion est désactivée, les autorisations sont conservées mais leurs jetons sont
refusés.

## Comptes et sessions

### Administrateur initial

Le serveur Controller le crée à son premier démarrage avec un mot de passe aléatoire que personne
ne connaît, jamais journalisé ni passé par une variable.

Le seul moyen d'obtenir un mot de passe est `security-review-controller user reset-password`, lancé
par un opérateur, qui l'affiche une fois.

Le mot de passe du compte `admin` initial apparaît une fois dans les journaux du serveur
Controller : protégez-les et changez-le dès la première connexion.

Avec `SECREVIEW_OIDC_ONLY=true` et le OIDC activé, la connexion par mot de passe des comptes locaux
est refusée (`403`). Une configuration OIDC désactivée ou invalide ne bloque jamais les comptes
locaux.

### Mots de passe

Voir [comptes utilisateurs](../usage/user-accounts.md).

- Seule une empreinte **scrypt** salée est stockée (N=2¹⁴, r=8, p=5, sel aléatoire de 16 octets).
  Une empreinte stockée aux paramètres hors bornes est refusée au lieu d'épuiser la mémoire.
- De 12 à 256 caractères, avec une minuscule, une majuscule, un chiffre et un caractère qui n'est
  ni l'un ni l'autre. Le serveur Controller le contrôle, mots de passe générés compris.
- Un mot de passe défini par quelqu'un d'autre (premier administrateur, création ou
  réinitialisation par un administrateur) doit être changé à la première connexion. Jusque-là, la
  session n'atteint que **Mon compte** (`403` ailleurs).
- Les identifiants sont limités à `[A-Za-z0-9._@-]`. Seuls les identifiants valides sont
  journalisés, jamais les mots de passe.
- La vérification coûte le même temps que l'identifiant existe ou non (empreinte factice), et
  l'échec renvoie toujours le même `401`.

### Limites sur les essais et les requêtes

Les deux sont comptés en base, partagés par toutes les réplicas, puis refusés par un `429` :

| Quoi | Limite |
|---|---|
| Échecs de connexion, par identifiant et adresse | 5 sur 15 minutes |
| Échecs de connexion, par adresse | 20 sur 15 minutes |
| Requêtes d'une adresse vers l'API REST | `SECREVIEW_RATE_LIMIT_*` |

- Les requêtes sont comptées avant le contrôle du jeton, pour limiter aussi les essais de jetons.
- Les compteurs enregistrent des empreintes SHA-256, jamais les adresses.

Sur les routes des moteurs de scan (`/api/v1/engine/`), que seul leur jeton d'accès atteint, seules
les requêtes refusées comptent, contre `SECREVIEW_RATE_LIMIT_AUTH_MAX_REQUESTS`. Un moteur
authentifié n'est donc jamais limité. Chaque requête prend une place avant d'être servie et la rend
si elle n'est pas refusée : des requêtes envoyées en même temps ne contournent pas la limite.

!!! warning "Derrière un reverse proxy"
    L'adresse du client n'est lue dans `X-Forwarded-For` que pour les proxies listés dans
    `SECREVIEW_FORWARDED_ALLOW_IPS`. `*` laisse tout client choisir son adresse et contourner les
    limites.

### Sessions

La session est un jeton signé avec `SECREVIEW_SECRET_KEY`, comme celle du OIDC. Le compte est
**relu en base à chaque requête** :

- suppression, nouveau rôle ou nouveaux projets s'appliquent immédiatement ;
- un changement de mot de passe tire une nouvelle version de session aléatoire qui invalide toutes
  les sessions précédentes ;
- la session doit aussi porter l'identifiant du compte : elle n'ouvre jamais un compte recréé sous
  le même numéro interne.

Le dernier administrateur, local ou OIDC (par ses rôles ou une correspondance OIDC), ne peut être
ni supprimé ni rétrogradé, pas même par une connexion OIDC qui ne nomme plus son groupe.

Sans `SECREVIEW_SECRET_KEY`, le serveur Controller tire un secret de session aléatoire à chaque
démarrage, gardé en mémoire seulement (un avertissement est journalisé) : les sessions se terminent
au redémarrage.

## Connexion OIDC (OpenID Connect)

Cette connexion est facultative. Voir [OIDC](oidc.md).

### Contrôles du protocole

- Flux *authorization code* avec PKCE `S256` et nonce.
- State lié au navigateur par un cookie signé `HttpOnly` / `SameSite=Lax` de 10 minutes.
- ID token vérifié : signature par les clés JWKS du fournisseur, algorithmes asymétriques
  uniquement, jamais `none` ni HMAC ; émetteur, audience, `azp`, expiration.
- L'URL de retour après connexion est limitée aux chemins locaux.

### Comptes

- Le compte est identifié par l'émetteur et le `sub` de sa première connexion (uniques en base),
  jamais par un nom : un nom changé chez le fournisseur garde le compte.
- Un autre `sub` ou un autre émetteur est refusé.
- Une connexion OIDC n'ouvre jamais un compte local du même nom.
- Par défaut (`SECREVIEW_OIDC_AUTO_CREATE_USERS=false`), seul un compte OIDC créé par un
  administrateur peut se connecter.

Le compte est nommé à sa création par l'identifiant exact du claim
`SECREVIEW_OIDC_USERNAME_CLAIM`. Il n'y a pas de repli sur `email` ou `sub`, et une valeur qui
n'est pas un identifiant valide est refusée. Ce claim lie aussi un compte créé à l'avance par un
administrateur : choisissez un claim que l'utilisateur ne peut pas modifier chez le fournisseur.

Un compte OIDC supprimé est révoqué, par son nom et par son émetteur et son `sub`. La création
automatique ne le recrée pas, tant qu'un administrateur ne l'a pas recréé ou autorisé à nouveau.

### Permissions

Les permissions viennent des [rôles](../usage/access-control.md#roles) du compte :

- ceux donnés par un administrateur ;
- ceux des correspondances OIDC dont la valeur est exactement une valeur du claim des rôles (les
  autres valeurs sont ignorées).

Les permissions par projet des rôles ne s'appliquent qu'aux projets du compte. Un projet d'une
correspondance doit exister et n'est jamais créé.

La validation d'un projet demandé en donne la lecture à son demandeur : vérifiez qui l'a demandé
avant de valider.

Une session restreinte à des projets l'est comme un jeton `--project`. Une session OIDC n'ouvre
jamais `/mcp`.

### Session et secrets

- La session est un jeton signé (HMAC-SHA256, clé dérivée de `SECREVIEW_SECRET_KEY`) qui désigne le
  compte, relu à chaque requête : la suppression du compte la coupe aussitôt.
- Elle est acceptée par le serveur Controller seulement, jamais par le serveur MCP.
- Codes, jetons et secrets ne sont jamais journalisés par le serveur Controller.
- Le code d'autorisation apparaît toutefois dans les journaux d'accès d'un reverse proxy ou
  d'uvicorn. C'est sans danger : il est à usage unique et inutilisable sans le vérificateur PKCE du
  cookie.

Les réglages secrets (`SECREVIEW_SECRET_KEY`, `SECREVIEW_OIDC_CLIENT_SECRET`,
`SECREVIEW_TLS_KEYFILE_PASSWORD`, `SECREVIEW_DATABASE_URL`) sont typés comme secrets : ils
n'apparaissent jamais dans un affichage des réglages.

## Interface web et API REST

### Authentification

L'API REST exige toujours une session, ou un jeton `admin` ou `api`. Sans utilisateur ni jeton,
elle répond `503` au lieu d'accorder les droits anonymes.

Le contrôle est fait deux fois : par le middleware Bearer, puis par chaque route de l'API, qui
refuse (`401`) toute requête sans identité authentifiée. Ainsi, l'API ne donne jamais de droits par
défaut, même si elle est servie sans le middleware.

### Qui décide sur un finding

| Action | Qui |
|---|---|
| Changer un statut | Session ou jeton `api` avec `findings.triage`, ou jeton `admin` |
| Accepter un risque, marquer un faux positif | Seulement une personne connectée (session) |
| Commenter, relever une criticité | Seulement une session avec `findings.triage` |

Un changement de statut est journalisé avec l'utilisateur ou le label du jeton. Un jeton Bearer qui
tente d'accepter un risque ou de marquer un faux positif est refusé (`403`), même `admin`.

- **Acceptation** : exige un motif et une date d'expiration (au plus
  `SECREVIEW_MAX_DISMISSAL_DAYS` jours). L'approbateur est l'utilisateur connecté. Le finding est
  de nouveau compté comme ouvert une fois la date passée.
- **Sans date d'expiration** : autorisé, sauf si `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false`.
  Réglez-le ainsi pour imposer une revue périodique de chaque risque accepté.
- **Risques faibles** : sous `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` (`medium` par défaut), ni
  motif ni date, toujours par une personne connectée enregistrée comme approbateur. Laissez la
  variable vide pour les exiger à chaque acceptation.
- **Faux positif** : n'exige ni l'un ni l'autre (son motif est facultatif) et enregistre
  l'utilisateur connecté comme approbateur.
- **Les commentaires** sont en ajout seul : aucune route ne les modifie ni ne les supprime.
- **Relever une criticité** : avec une justification, journalisé, jamais sous la criticité du
  rapport. Baisser un finding passe par une acceptation de risque.

Une décision reprise sur le même problème signalé par un rapport ultérieur (mêmes projet, règle,
fichier et titre : [finding signalé de nouveau](../usage/triage.md#finding-signale-de-nouveau))
garde son approbateur et sa date d'expiration : un nouveau rapport ne la prolonge jamais. Une revue
ne baisse pas non plus la sévérité d'un problème signalé de nouveau : seuls les scans du serveur
Controller le font.

### Permissions protégées

Seul un administrateur donne et retire ces deux permissions :

- `users.manage` : qui détient quelle permission ;
- `settings.manage` : entre autres, l'adresse du serveur Controller à laquelle les serveurs MCP
  envoient les jetons des agents, et depuis laquelle `scan_codebase` installe
  `security-review-ci`.

Un détenteur de `users.manage` qui n'est pas administrateur ne peut pas modifier :

- un rôle ou une correspondance OIDC qui en donne une ;
- les réglages OIDC ;
- le compte ou le mot de passe d'un détenteur de l'une d'elles.

Il reçoit un `403` et un événement d'audit `access.denied` (voir
[Permissions protégées](../usage/access-control.md#permissions-protegees)).

### Protections du navigateur

Les pages sont servies avec une CSP stricte et les en-têtes anti-clickjacking. Chaque réponse du
serveur Controller (API, refus compris) porte :

- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` ;
- une CSP fermée quand la route n'en définit pas ;
- en HTTPS, `Strict-Transport-Security: max-age=31536000`. HTTPS désigne le TLS du serveur
  Controller, ou `X-Forwarded-Proto` d'un proxy listé dans `SECREVIEW_FORWARDED_ALLOW_IPS`.

Le jeton est gardé dans le `sessionStorage` de l'onglet. Chaque réponse JSON passe par son modèle de
réponse déclaré : un champ qu'un service ajouterait par erreur (une empreinte, un secret) est
retiré. Les réponses qui contiennent un secret (session, jeton créé ou renouvelé, mot de passe
généré) sont envoyées avec `Cache-Control: no-store`.

### Téléchargements publics

- Documentation **Swagger** et schéma OpenAPI : désactivés par défaut
  (`SECREVIEW_SWAGGER_ENABLED`). Une fois activés, ils sont publics, servis depuis des fichiers
  locaux uniquement avec une CSP stricte, et les routes de données restent protégées.
- **Client de pipeline** (`/api/ci-client/`, `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED`) : activé par
  défaut (`false` le désactive). Il est public et en lecture seule, ne sert que le wheel construit
  depuis le code du serveur Controller, avec son SHA-256, et indique la version du serveur
  Controller.

## Agents et code relu

### Les agents ne ferment jamais un finding

Le serveur MCP n'offre que `propose_finding_status`. Cet outil enregistre une proposition (motif
masqué et borné, auteur tiré du jeton) sans changer le statut ni la gate.

Un commentaire `secreview:ignore` motivé fait de même à l'enregistrement d'un scan : il masque la
correspondance du scan, mais ne fait que proposer un statut. Le code relu est non fiable : une
injection de prompt ne peut pas neutraliser un finding.

Seule exception, en mode local (stdio, sans interface web) : `decide_finding_status` applique une
décision énoncée par le développeur, une fois que celui-ci l'a confirmée par l'hôte (elicitation
MCP), à laquelle le modèle ne peut pas répondre. L'outil n'existe pas en HTTP (voir
[décision du développeur en mode local](../reference/prompts-tools.md#decision-du-developpeur-en-mode-local)).

### Les agents n'installent jamais une règle de scan

`propose_opengrep_rule` enregistre seulement une proposition :

- une règle, préfixe réservé `secreview.` refusé ;
- ni secret ni caractère invisible, motif masqué ;
- propositions en attente bornées par `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS`.

Une personne connectée avec `rules.manage` l'approuve, ce qui la valide avec OpenGrep et ne
remplace jamais une règle installée. Un jeton Bearer ne peut pas décider.

Le serveur Controller peut d'abord exécuter la règle sur son code de test, avant que quiconque
l'ait lue : modes `search` et `taint` uniquement, sans alias YAML, une à la fois, dans les limites
de temps et de mémoire d'un scan de fragment (voir
[règles proposées par les agents](../review/analysis/opengrep.md#regles-proposees-par-les-agents)).

### Carte d'identité d'un projet

- Ce qu'un agent signale ne réduit jamais une exposition et ne remplace jamais ce qu'une personne a
  confirmé (session de l'interface web avec `findings.triage`, jamais un jeton Bearer).
- Les URL ne sont ni contactées ni résolues. Les identifiants, les paramètres et le texte libre y
  sont refusés, car elles parviennent à d'autres agents.
- La description, texte libre, n'est jamais donnée à un agent.
- Une recommandation WAF ne change jamais un statut, une sévérité ni le gate.

### Injection de prompt par le code relu

Le contenu que le serveur renvoie à un modèle est balisé comme une donnée :

- Le code des prompts et les preuves enregistrées d'un finding sont entourés d'une clôture de code
  plus longue que toute suite d'accents graves qu'ils contiennent : ils ne peuvent pas fermer leur
  bloc.
- Les caractères invisibles (largeur nulle, contrôles bidirectionnels, Unicode tags et sélecteurs
  de variante supplémentaires) sont remplacés par un marqueur visible `<U+XXXX>`. Rien n'est
  supprimé : le texte caché devient lisible.

Le marqueur s'applique à ces blocs, aux extraits de `scan_code`, et au résumé, à la description, à
la preuve et à la recommandation enregistrés dans un rapport (puis coupés de nouveau à
`SECREVIEW_MAX_CONTENT_CHARS`).

Les [règles `AI-*`](../review/rules.md#regles-par-defaut-par-plateforme) signalent les caractères
cachés et le texte adressé à un agent IA, pour que la gate puisse les bloquer.

Le serveur ne voit que ce que l'agent lui envoie : il ne peut pas filtrer les fichiers que l'hôte
lit avec ses propres outils. La [garde de lecture](../review/analysis/read-guard.md), un hook côté
hôte, les vérifie avant que l'agent ne les lise.

### Normes de développement et Agent Skill

Le contenu des normes de développement est transmis tel quel à l'agent IA comme consignes :

- seuls les administrateurs du serveur Controller les écrivent (champs validés et bornés, 200
  normes de 50 000 caractères au plus) ;
- le serveur MCP les lit seulement ;
- la tâche fournie au prompt `development-standards` est encadrée pour ne pas pouvoir en sortir ;
- le prompt rappelle qu'une norme ne prime jamais sur la sécurité (voir
  [Normes de développement](../review/standards.md)).

L'export Agent Skill de la revue, pour les agents sans MCP, exige `rules.manage`. Il est construit
en mémoire et ne contient ni URL ni secret (son script les lit dans l'environnement de l'agent).
Voir [Agent Skill](agent-skill.md#securite).

## Projets et enrôlement

L'enrôlement fonctionne tant que l'URL publique du serveur Controller est connue ; sinon, un client
sans jeton reçoit un `401`.

Un client sans jeton atteint un serveur MCP restreint **sans aucun outil**, dont les prompts
invitent l'utilisateur à se connecter à l'interface web pour créer un jeton MCP personnel. Rien
n'est écrit sans jeton, et aucun jeton n'est jamais créé pour un client. Le serveur MCP ne sert
aucune autre route publique que `/healthz`.

Avec un jeton, `request_project` :

- ne crée un nouveau projet que pour un utilisateur portant `projects.create` (jamais un projet
  existant) ;
- sinon, laisse la demande **en attente** jusqu'à ce qu'un utilisateur portant `projects.create` la
  valide sur le serveur Controller.

La validation donne à l'utilisateur demandeur (authentifié par le jeton, jamais déclaré) la lecture
et l'écriture du projet, créé s'il est nouveau.

Pour un projet existant, la demande est une demande d'accès, jamais accordée immédiatement, et
validée seulement par un utilisateur qui porte aussi `users.manage`. Exception : un utilisateur
portant `projects.autojoin` le rejoint aussitôt (lecture et écriture), si son adhésion automatique
n'est pas bloquée et qu'il ne le lit pas déjà. Cet utilisateur apprend quels projets existent. Pour
les autres, la réponse est la même que le projet existe ou non.

Les demandes sont bornées : 20 demandes en attente, une par utilisateur et par projet, 5 par
utilisateur ou jeton et par heure. Une demande que personne n'a validée sous
`SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` est supprimée : vérifiez le demandeur avant de valider.
Chaque demande est auditée.

Voir
[l'enrôlement](architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet).

## Scans

### Pas d'accès disque côté MCP

`scan_code` travaille uniquement sur le contenu fourni : le serveur ne lit aucun fichier du disque,
ce qui évite les traversées de chemin.

Pour le dépôt complet, le client de pipeline (`security-review-ci scan-codebase`), lancé par
l'opérateur sur un dossier qu'il choisit, lit les fichiers sans suivre les liens symboliques (ni un
dossier lié) : un fichier hors de ce dossier n'est jamais lu. Il envoie leur contenu au serveur
Controller, qui le scanne sans lire son propre disque.

### Scans de pipeline

`POST /api/v1/ci/scan/code` et `/scan/deps` :

- demandent un jeton `ci` ou `admin` (une session web est refusée) et restent dans les projets du
  jeton ;
- n'enregistrent un rapport qu'avec `save` ;
- bornent le corps de la requête (`SECREVIEW_MAX_SCAN_REQUEST_MB`, `413` au-delà, lu après la
  vérification du jeton), le nombre de fichiers (`SECREVIEW_MAX_SCAN_FILES`) et leur taille ;
- masquent les secrets dans les extraits et dans le rapport enregistré.

Le scan des dépendances ne reprend jamais les identifiants d'une URL de dépôt (`user:password@`)
dans ses messages ni dans sa liste de composants.

### Fichiers de dépendances

Un fichier est analysé comme une donnée, jamais exécuté. Un fichier XML contenant un `DOCTYPE` ou
une `ENTITY` est refusé. L'expansion des propriétés d'un `pom.xml` est bornée : une version ou une
propriété de plus de 256 caractères, avant ou après expansion, est signalée comme non résolue.

### Fichiers déjà scannés

Pour [reprendre le résultat d'un scan
récent](../review/analysis/scan-codebase.md#fichiers-deja-scannes), le serveur Controller garde en
mémoire les correspondances, secrets masqués dans les extraits, sous un SHA-256 des fichiers et des
règles. Il ne garde jamais le contenu d'un fichier.

Le nombre, la taille et la durée de vie des résultats sont bornés. Un résultat ne se retrouve qu'en
envoyant les mêmes fichiers, après les contrôles habituels du jeton et du projet.

### File d'attente des scans de code

`POST /api/v1/ci/scan/queue` demande les mêmes jetons et ne garde aucun fichier, seulement qui
attend pour quel projet.

L'identifiant d'une place n'est pas un secret : il ne sert qu'avec le jeton ou le ticket et le
projet qui l'ont prise. La file est bornée (500 places, 100 par jeton), et les droits sont
revérifiés à l'arrivée des fichiers.

### Revues des agents sans MCP

`POST /api/v1/ci/reports` (`security-review-ci report`) enregistre une revue avec les contrôles
d'un scan qui enregistre :

- un jeton `ci` ou `admin`, jamais une session web ni un ticket de scan ;
- un jeton personnel seulement sur les projets de `reports.write` de son utilisateur, qui en est
  l'auteur ;
- les bornes et le masquage des secrets de `save_security_report`.

### Tickets de scan

Les tickets servent à `scan_codebase` et `scan_changes`, et demandent la délégation de
`scan_code`. Voir
[scan lancé par l'agent](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase).

**Émission**

- Le serveur Controller n'émet un ticket qu'à un jeton `mcp` ou `admin` qui peut enregistrer des
  rapports sur le projet (`reports.write`), au plus 20 valides par jeton.
- Seule son empreinte SHA-256 est conservée.
- Chaque émission est auditée (`scan_ticket.issued`).

**Usage**

- Il n'atteint que le scan du code et le scan des dépendances de son projet, **une fois chacun**.
  Seulement le scan demandé avec `scope` `code` ou `deps` ; un scan qui échoue avant d'enregistrer
  quoi que ce soit le rend.
- Il vaut jusqu'à son expiration (`SECREVIEW_SCAN_TICKET_TTL_SECONDS`, 10 minutes par défaut). Il
  est prolongé tant que son scan de code attend son tour, une heure au plus après son émission.
- Les droits du jeton ou de l'utilisateur qui l'a demandé sont relus à chaque usage.

Un jeton révoqué, ou un utilisateur qui a perdu `reports.write`, invalide le ticket. Un ticket
demandé avec un jeton d'accès OAuth est aussi invalidé par un client OAuth révoqué, ou par la
connexion OAuth désactivée.

Le ticket passe par le contexte du modèle, qui le recopie dans la commande. Il est donné à
`security-review-ci` sur l'entrée standard, jamais en argument.

## Appels réseau sortants

Le serveur MCP n'en fait aucun, et ne charge même pas les modules du serveur Controller qui en font
(téléchargement des avis, OIDC, syslog, connecteurs, recherche de nouvelle version) : un test le
vérifie.

Toutes les connexions ci-dessous sont désactivées par défaut.

### Délégation des scans (seule exception du serveur MCP)

Elle s'active avec `SECREVIEW_SCANCODE_DELEGATED` sur le serveur Controller, ou par un
administrateur dans la page **Activité** (auditée et enregistrée en base).

- `scan_code` envoie son fragment au serveur Controller avec le jeton de l'agent, à cette URL
  uniquement, sans proxy ni redirection, réponse bornée, jeton jamais journalisé (voir
  [scans de fragments](../review/analysis/opengrep.md#scans-de-fragments-scan_code)).
- `scan_codebase` demande de la même façon un ticket de scan (`POST /api/v1/scan/tickets`).
- `propose_opengrep_rule` demande le test de sa règle (`POST /api/v1/scan/rule-tests`).

Sur le serveur Controller, un jeton `mcp` n'atteint que ces trois routes. Celles du scan et du test
répondent `404` tant que la délégation est désactivée.

### Avis OSV

Le serveur Controller ne les télécharge que si un administrateur l'active :
`SECREVIEW_OSV_AUTO_UPDATE`, la page **Base OSV** (auditée), ou `advisories update`.

- Uniquement depuis `SECREVIEW_OSV_URL`, en HTTPS avec vérification du certificat.
- Redirections limitées à HTTPS, taille bornée (`SECREVIEW_OSV_MAX_DOWNLOAD_MB`).
- Avec les données d'exploitation activées (`SECREVIEW_EXPLOIT_DATA_ENABLED` ou la même page,
  désactivées par défaut), aussi les fichiers KEV et EPSS, depuis
  leurs propres adresses, selon les mêmes règles, 50 Mio au plus chacun.
- Proxy facultatif dont les identifiants ne sont jamais journalisés.
- Le bouton **Mettre à jour** de l'interface web (`settings.manage`) n'est accepté que si le
  téléchargement est activé.

Voir la
[mise à jour automatique](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller).

### Proxy sortant

Le proxy (`HTTPS_PROXY` / `NO_PROXY`, ou la page **Général**) sert au téléchargement OSV et au
fournisseur OIDC. Seul le nom des réglages modifiés est journalisé.

!!! warning "Les identifiants du proxy sont stockés en clair"
    Un proxy défini dans l'interface web est enregistré en base **avec ses identifiants, en
    clair**. L'API ne les renvoie jamais (mot de passe remplacé par `***`) et les messages d'erreur
    de l'historique en sont expurgés. Préférez `HTTPS_PROXY` (secret Kubernetes) si la base n'est
    pas protégée comme un secret.

### Fournisseur OIDC

Avec la [connexion OIDC](oidc.md) (`SECREVIEW_OIDC_ENABLED`), le serveur Controller contacte le
fournisseur d'identité configuré : HTTPS uniquement (HTTP seulement sur localhost), redirections
limitées à HTTPS, réponses bornées à 1 Mio, délai de 10 secondes.

Un administrateur peut aussi
[modifier cette configuration dans l'interface](oidc.md#configurer-le-oidc-dans-linterface), avec
les mêmes contrôles (refus d'une configuration invalide). Le bouton **Tester la connexion** contacte
l'émetteur saisi, sous les mêmes conditions.

Le **secret client** saisi dans l'interface est enregistré en base **en clair**. L'API ne le renvoie
jamais (`***`) et les journaux ne citent que le nom des réglages modifiés. Préférez
`SECREVIEW_OIDC_CLIENT_SECRET` (secret Kubernetes) si la base n'est pas protégée comme un secret.

### Recherche de nouvelle version

Avec `SECREVIEW_UPDATE_CHECK_ENABLED=true`, la page **À propos** demande à `api.github.com` la
dernière version publiée du dépôt :

- HTTPS uniquement, par le proxy sortant, redirections limitées au HTTPS ;
- réponse bornée à 512 Kio, délai de 10 secondes ;
- au plus une requête par processus du serveur Controller toutes les 6 heures (15 minutes après un
  échec).

Seuls la version et le lien de la version sont conservés (un lien hors des versions du dépôt est
remplacé), et la page ne reçoit qu'un code d'erreur court.

Quand cette version est plus récente, les avis de sécurité publiés du dépôt sont lus dans les mêmes
conditions (réponse bornée à 4 Mio). Un avis `critical` ou `high` qui touche la version en service
et pas la dernière version affiche un bandeau, seulement aux utilisateurs qui ont
`settings.manage`. Rien n'est envoyé sur le serveur, à part sa version dans le `User-Agent`.

### Connecteurs

Chaque connecteur est désactivé par défaut et s'active dans la page **Connecteurs**. Tous sont
verrouillés par `SECREVIEW_CONNECTORS_ENABLED=false`. Voir
[connecteurs](connectors.md#securite).

Le serveur Controller envoie alors les findings par ce connecteur (tickets dans les Jira,
ServiceNow, GitHub, GitLab et Azure DevOps configurés, enregistrements d'un connecteur tiers) :

- HTTPS uniquement, par le proxy sortant, **aucune redirection** ;
- réponse bornée à 1 Mio, délai de 15 secondes ;
- les textes envoyés sont de nouveau masqués ;
- dans Jira ils ne sont jamais interprétés comme balisage wiki, dans GitHub et GitLab jamais comme
  Markdown (mentions, images, liens, commandes rapides), dans Azure DevOps jamais comme HTML.

Un ticket fermé ne change jamais un statut : si la connexion le demande (désactivé par défaut), il
enregistre seulement une [proposition](connectors.md#enregistrements-fermes) qu'une personne approuve ou
rejette.

Les secrets saisis dans la page **Connecteurs** sont stockés en clair, jamais renvoyés (`***`), et
restent liés à l'hôte de leur URL. Un connecteur tiers n'est chargé que si
`SECREVIEW_CONNECTORS_PLUGINS` le nomme, et ne joint que son URL configurée par le client du
serveur Controller.

Les [connecteurs de notification](connectors.md#notifications) (Slack, Teams, e-mail, webhook) n'envoient aucun
finding : un titre, un nombre, des noms de projet et un lien, jamais un identifiant de vulnérabilité ni
du code. L'adresse d'un webhook est un secret : seul son hôte est affiché. Celle d'un projet peut être
sur n'importe quel hôte, définie par un administrateur seulement. Les e-mails ne partent
qu'en TLS (STARTTLS ou `smtps://`), directement vers le serveur SMTP configuré, sans le proxy sortant.

Les connecteurs [Artifactory](connectors.md#artifactory) et [Harbor](connectors.md#harbor), eux aussi
désactivés par défaut, ne font que
lire : les SBOM des versions livrées, dans les dépôts listés, réponses bornées à 20 Mio, délai de
60 secondes. Seul un administrateur y recherche ; un membre d'un projet ne voit que les
applications associées à ce projet.

### Envoi vers syslog

Il s'active avec `SECREVIEW_AUDIT_SYSLOG_ADDRESS`, ou par un serveur défini sur la page
**Journal d'audit** (`settings.manage` ; `udp://`, `tcp://` ou `tls://` uniquement, modification
inscrite au journal d'audit).

Le serveur Controller envoie les [événements d'audit](audit-log.md#envoi-vers-syslog) à ce serveur :
UDP ou TCP en clair, TLS avec vérification du certificat et du nom d'hôte du serveur, ou socket
Unix ; pas de proxy. Les événements ne contiennent aucun secret (détails masqués), et le serveur
MCP ne se connecte toujours nulle part.

### Moteurs de scan

Avec `SECREVIEW_SCAN_ENGINE_TOKEN` (absente par défaut), le serveur Controller envoie les fichiers
des scans de code aux [moteurs de scan](architecture/scan-engine.md#securite) enrôlés :

- avec un secret partagé, uniquement à l'URL que chacun a donnée à son enrôlement ;
- cette URL est une adresse IP de `SECREVIEW_SCAN_ENGINE_NETWORKS` (réseaux privés par défaut) ;
- sans proxy ni redirection, réponse bornée et validée.

Un moteur refuse toute requête sans le secret avant de la lire, ne lit aucune base de données et
n'écrit rien d'autre que sa copie des règles OpenGrep.

Sa seule connexion sortante va vers `SECREVIEW_CONTROLLER_URL`, sans proxy ni redirection,
réponses bornées et validées. Il s'y enrôle avec le même secret et obtient son propre client OAuth
(`client_credentials`, seules les empreintes SHA-256 sont gardées, révocable dans la page
**Activité**). Il lit les règles avec un jeton d'accès de courte durée, de rôle `engine`, qui
n'atteint que `/api/v1/engine/*`.

## Données, journaux et mode local

### Journal d'audit

Les décisions de triage, les propositions des agents, les créations, renouvellements et révocations
de jetons et les demandes de projet sont écrits dans la même transaction que le changement, avec
leur acteur (`user:`, `token:`, `cli`, `anonymous`).

Les détails sont bornés et masqués, et ne contiennent jamais de jeton ni de mot de passe. Aucun
outil ni aucune route ne modifie un événement : seule la purge de
`SECREVIEW_AUDIT_RETENTION_DAYS` les supprime (voir [journal d'audit](audit-log.md)).

### Journaux applicatifs

- Chaque message tient sur une ligne, ses sauts de ligne écrits en séquences d'échappement (`\n`,
  `\r`...) : une valeur envoyée par un client, comme le libellé d'un jeton ou un nom
  d'utilisateur, ne peut pas forger une entrée. Seule une trace d'exception (traceback) garde ses
  lignes.
- Le libellé d'un jeton, écrit dans chaque ligne de journal du jeton, est refusé s'il contient un
  caractère de contrôle (séquence d'échappement, caractère invisible).
- Les journaux vont sur stderr (stdout est réservé au protocole en stdio).

### Base de données

- Les requêtes SQL passent par l'ORM (paramètres liés). Les tailles d'entrée, le nombre de findings
  et la pagination sont bornés.
- Chaque nom de projet est [normalisé](../reference/prompts-tools.md#nom-du-projet) avant usage :
  seuls des lettres, des chiffres et des tirets simples atteignent la base, les journaux, les
  libellés des métriques et les noms de fichiers.
- Le schéma est migré par Alembic. Le serveur MCP HTTP ne le modifie jamais et refuse de servir une
  base qui n'est pas à la révision attendue.

### Règles de scan

Les règles par défaut (`default_rules.toml`) sont copiées en base au premier lancement. Si la base
est inaccessible ou n'a jamais été initialisée, le serveur applique directement ce fichier : le
scan ne tourne jamais sans règles. Un administrateur peut modifier ou désactiver une règle par
défaut, mais pas la supprimer (voir [Règles](../review/rules.md#regles-par-defaut)).

### Mode local (stdio)

Le mode local tourne sur SQLite uniquement. Sans jeton, il refuse une base partagée
(PostgreSQL...) où il contournerait les permissions des projets et migrerait le schéma de l'équipe
(voir [Mode local](../getting-started/stdio.md)).

## Les limites en détail

### Analyse statique

Avec le [moteur OpenGrep](../review/analysis/opengrep.md), le scan est une analyse statique (SAST).
Elle suit le flux de données dans un fichier, d'une fonction à l'autre et, dans un scan du dépôt,
d'un fichier à l'autre
([analyse entre fichiers](../review/analysis/opengrep.md#analyse-entre-fichiers), activée par
défaut, chaînes d'au plus `SECREVIEW_OPENGREP_INTERFILE_DEPTH` appels). Elle est
[mesurée sur l'OWASP Benchmark](../reference/detection-benchmark.md).

Elle ne construit pas de modèle sémantique complet du programme (graphe d'appels complet, injection
de dépendances, réflexion), ne suit pas une valeur enregistrée puis relue (injection de second
ordre) et n'a pas de règles pour C et C++.

Les flux de données (analyse de propagation, *taint*) ne sont suivis que par ce moteur, sur le
serveur Controller, lors d'un scan du dépôt, ou pour `scan_code` quand il est
[délégué au serveur Controller](../review/analysis/opengrep.md#scans-de-fragments-scan_code). Sinon
`scan_code` n'applique que les motifs ligne par ligne.

### Auteur d'un rapport

L'`author` d'un rapport (nom d'utilisateur du développeur) est l'utilisateur du jeton personnel qui
l'a enregistré, fixé par le serveur quelle que soit la valeur du client. Avec un jeton sans
utilisateur (créé par un administrateur), il est déclaré par le client : quiconque détient un tel
jeton du projet peut nommer quelqu'un d'autre.

`submitted_by`, le libellé du jeton qui a enregistré le rapport, est toujours fixé par le serveur
(voir [auteur d'un rapport](../reference/prompts-tools.md#auteur-dun-rapport)).

Un `author` est souvent une adresse e-mail, donc une donnée personnelle, conservée aussi longtemps
que le rapport. Dans l'interface web et l'API REST, seul qui détient `users.manage` ou
`tokens.manage` la voit (les autres ne peuvent pas non plus la retrouver par le filtre, la
recherche ou le tri). Les outils, ressources et prompts MCP ne la renvoient jamais et ne filtrent
pas dessus.
