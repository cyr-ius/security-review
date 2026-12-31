# Sécurité et limites

## Sécurité du serveur lui-même

- **Deux processus** : le serveur MCP (exposé aux agents) et le serveur Controller (API REST, interface
  web, administration) tournent séparément et ne partagent que la base (voir
  [Architecture](../advanced/architecture/index.md)). Le serveur MCP n'accepte que les
  jetons `mcp` et `admin`, le serveur Controller que les sessions web et les jetons `admin` et `api`, plus `ci` sur ses
  routes de pipeline (`/api/v1/ci/` : gate, SARIF et tendance en lecture seule, scans qui
  enregistrent des rapports de ses projets) et nulle part ailleurs. Le serveur Controller
  n'expose aucune route d'écriture sans jeton, et la
  compromission du serveur MCP exposé ne donne pas accès à l'interface d'administration.
- **Transport HTTP** : authentification par jeton Bearer et TLS intégrés (voir
  [Jetons Bearer](../advanced/bearer-tokens.md) et [TLS](../advanced/tls.md)). Les jetons sont stockés en
  base et seules leurs empreintes SHA-256 sont conservées. Chaque requête recherche l'empreinte
  du jeton présenté, ce qui ne révèle rien d'exploitable sans préimage, puis la vérifie en temps
  constant : une révocation est donc immédiate sur toutes les instances. Un jeton créé avec
  `--project` est limité à ce projet dans les outils MCP et les routes de pipeline : tout autre projet,
  rapport ou finding est traité comme inexistant (voir
  [jetons restreints à un projet](../advanced/bearer-tokens.md#jetons-restreints-a-un-projet)). Tant
  qu'aucun jeton n'existe, le serveur MCP reste fermé (seul le serveur d'enrôlement, sans aucun
  outil, est accessible), sauf
  s'il écoute sur localhost ou avec `SECREVIEW_ALLOW_UNAUTHENTICATED=true` et que la
  [connexion OAuth](../advanced/mcp-oauth.md) est désactivée. Si l'écoute n'est pas sur
  localhost, un avertissement est journalisé quand l'authentification ou le TLS manque. Le
  serveur ne génère jamais de certificat TLS : le HTTPS utilise le certificat fourni par
  l'opérateur, signé par une
  [autorité de certification](../advanced/tls.md#autorite-de-certification). Il n'y a
  pas de limitation de débit. Chaque jeton porte un [rôle](../usage/tokens.md)
  (`mcp`, `api`, `admin`, `ci`, `metrics`). Le rôle `ide` n'est jamais stocké : il marque le
  jeton d'accès OAuth d'un éditeur ([portée `ide`](../advanced/mcp-oauth.md#editeurs-portee-ide),
  désactivée par défaut), qui n'atteint que `/api/v1/ide/*` (lecture des findings ouverts et du
  gate des projets que lit son utilisateur, flux qui signale qu'un projet a changé et dont le jeton
  est revérifié au plus 5 minutes après, scan d'un fichier sans l'enregistrer), jamais le
  serveur MCP ni une autre route ; un jeton `mcp` ou `ci` n'atteint jamais `/api/v1/ide/*`. Un jeton `api` ne porte que des droits du contrôle
  d'accès, lus à chaque requête : ceux de son utilisateur (jeton personnel, supprimé avec
  l'utilisateur, jamais renouvelé par un tiers, dont le nouveau secret porterait les droits de
  l'utilisateur) ou ceux de son rôle et ses droits par projet sur ses projets (jeton de rôle,
  dont le créateur doit détenir chaque permission). Un jeton ne crée jamais un autre jeton personnel. Un jeton `mcp` sans projet
  accède à tous les outils MCP et à tous les projets ; un jeton `mcp` personnel atteint les
  projets que son utilisateur peut lire à l'instant, aucun quand l'utilisateur n'en a pas (jamais
  tous les projets par défaut), n'enregistre de rapport ni ne propose de statut que sur ceux de
  `reports.write` (lire un projet ne permet jamais à un agent d'y écrire), et s'arrête quand l'utilisateur est supprimé ou doit changer un mot
  de passe défini par un administrateur. Un utilisateur web
  détient au plus `SECREVIEW_PERSONAL_TOKENS_PER_USER` jetons personnels de chaque rôle (1 par
  défaut).
- **Expiration et renouvellement des jetons** : un jeton expiré n'authentifie plus rien (`401`), et `SECREVIEW_TOKEN_MAX_DAYS` borne la validité de tout jeton créé ou renouvelé. Les jetons
  expirés comptent toujours comme configurés : un serveur dont tous les jetons ont expiré reste
  fermé. Un renouvellement n'enregistre que l'empreinte du nouveau secret ; l'empreinte
  précédente est conservée pendant le délai de grâce (168 heures au plus), comparée en temps
  constant comme l'actuelle, et l'ancien secret d'un jeton expiré ne revient jamais (voir
  [expiration et renouvellement](../advanced/bearer-tokens.md#expiration-et-renouvellement-des-jetons)).
- **Jetons refusés sur `/mcp`** : un jeton inconnu, révoqué ou expiré reçoit un `401` dont la
  description invite l'utilisateur à se connecter à l'interface web pour créer un nouveau jeton
  MCP personnel (voir [jeton refusé](../advanced/architecture/mcp-server.md#jeton-refuse-se-reconnecter)) ; il
  n'atteint jamais le serveur d'enrôlement. Chaque refus est aussi journalisé en avertissement
  par le serveur MCP (`Rejected unauthenticated request` / `Rejected expired token`, avec
  l'adresse du client) ; la [métrique](metrics.md)
  `secreview_auth_rejections_total` ne compte que les refus du serveur Controller. L'adresse
  de l'interface web donnée dans cette description (`SECREVIEW_PUBLIC_URL` + `/ui`) est une
  URL publique : elle ne contient aucun identifiant
  (refusé au démarrage et dans l'interface web, où chaque modification est auditée).
- **Connexion OAuth des clients MCP** (`SECREVIEW_MCP_OAUTH_ENABLED`, désactivée par défaut) :
  le serveur Controller est le serveur d'autorisation, le serveur MCP ne fait que vérifier les jetons en
  base. Tout client est public (PKCE `S256`, aucun secret client conservé), ses URI de
  redirection visent l'interface loopback, sauf hôte https ou schéma listé par l'opérateur
  (aucun autre site ne reçoit de code) ; au plus 10 000 demandes sont en attente à la fois ; les
  codes sont à usage
  unique (60 secondes), seules les empreintes SHA-256 des jetons sont conservées, un
  rafraîchissement remplace les deux jetons et un jeton de rafraîchissement réutilisé révoque
  l'autorisation (portée `ide` : seulement refusé, sans révocation, dans les 10 secondes qui
  suivent un rafraîchissement, car les fenêtres d'un éditeur partagent l'autorisation). Autoriser un client exige une session web et est refusé, comme toute
  autorisation et tout jeton `mcp` ou `ci` personnel, avec `SECREVIEW_PERSONAL_TOKENS_ENABLED=false` ; un jeton
  agit comme un jeton `mcp` personnel de son utilisateur, sur le serveur MCP seulement, et est
  supprimé avec l'utilisateur ; une autorisation ne vaut que pour l'URL du point d'accès MCP
  pour laquelle elle a été émise (ressource RFC 8707) : après un changement de cette URL, ses
  jetons sont refusés et le client se reconnecte ; tant que la connexion est désactivée, les autorisations sont
  conservées mais leurs jetons sont refusés (voir [Connexion OAuth des clients MCP](../advanced/mcp-oauth.md)).
- **Journal d'audit** : les décisions de triage, les propositions des agents, les créations,
  renouvellements et révocations de jetons et les demandes de projet sont écrits
  dans la même transaction que le changement, avec leur acteur (`user:`, `token:`, `cli`,
  `anonymous`). Les détails sont bornés et masqués, et ne contiennent jamais de jeton ni de mot
  de passe ; aucun outil ni aucune route ne modifie un événement, seule la purge de
  `SECREVIEW_AUDIT_RETENTION_DAYS` les supprime (voir
  [journal d'audit](../advanced/audit-log.md)).
- **Journaux applicatifs** : chaque message tient sur une ligne, ses sauts de ligne écrits en
  séquences d'échappement (`\n`, `\r`...) : une valeur envoyée par un client, comme le libellé
  d'un jeton ou un nom d'utilisateur, ne peut pas forger une entrée. Seule une trace d'exception
  (traceback) garde ses lignes. Le libellé d'un jeton, écrit dans chaque ligne de journal du
  jeton, est refusé s'il contient un caractère de contrôle (séquence d'échappement, caractère
  invisible).
- **Métriques** : `/metrics` n'existe que sur le serveur Controller (le serveur MCP garde `/mcp`
  et `/healthz`), derrière un jeton `metrics` ou `admin` ; un jeton `metrics`
  n'atteint rien d'autre. La réponse contient des nombres et des noms de projets, jamais un
  finding, un label de jeton ou un secret, et chaque valeur de label est échappée (voir
  [métriques Prometheus](metrics.md)).
- **Jetons de pipeline** (`ci`) : toujours restreints à des projets (un jeton `ci` sans projet
  ne peut pas être créé, et un jeton trouvé sans projet n'en atteint aucun) ; un jeton `ci`
  personnel atteint les projets que son utilisateur peut lire à l'instant et n'enregistre de scan
  que sur ceux de `reports.write`, comme un jeton `mcp` personnel, qui n'atteint jamais les routes de pipeline (un usage par jeton). Il ne lit que le
  gate, le journal SARIF et la tendance de ses projets ; les autres routes du serveur Controller, `/mcp`
  et l'interface web répondent `403`, les autres projets `404`. Le client de pipeline
  ([`security-review-ci`](../advanced/architecture/ci.md)) n'ouvre
  aucune base, ne lit le jeton que dans l'environnement ou sur stdin, refuse le HTTP en clair
  hors localhost, les identifiants dans l'URL et les redirections, et borne les réponses.
- **Enrôlement** (tant que l'URL publique du serveur Controller est connue ; sinon `401`) : un
  client sans jeton atteint un serveur MCP restreint **sans aucun outil**, dont les prompts invitent l'utilisateur à créer un
  jeton MCP personnel dans l'interface web, après s'être connecté : rien n'est écrit sans jeton,
  et le serveur MCP ne sert aucune autre route publique que `/healthz`. Aucun jeton n'est jamais
  créé pour un client. Avec un jeton, `request_project` ne crée un nouveau projet que pour un
  utilisateur portant `projects.create` (jamais un projet existant) ; sinon la demande reste
  **en attente** jusqu'à ce qu'un utilisateur portant `projects.create` la valide sur le
  serveur Controller, ce qui donne à l'utilisateur demandeur (authentifié par le jeton, jamais déclaré)
  la lecture et l'écriture du projet, créé s'il est nouveau. Pour un projet existant, la demande est une
  demande d'accès, jamais accordée immédiatement, et validée seulement par un utilisateur qui
  porte aussi `users.manage`, sauf pour un utilisateur portant `projects.autojoin`, qui le
  rejoint aussitôt (lecture et écriture) si son adhésion automatique n'est pas bloquée et qu'il
  ne le lit pas déjà (cet utilisateur
  apprend quels projets existent). Pour les autres, la réponse est la même que le projet existe ou
  non. Les demandes sont bornées (20 demandes en attente, une par utilisateur et par projet, 5
  par utilisateur ou jeton et par heure), et
  une demande que personne n'a validée sous `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` est
  supprimée : vérifiez le demandeur avant de valider. Chaque demande est auditée. Voir
  [l'enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet).
- **Appels réseau sortants** : le serveur MCP n'en fait aucun, et ne charge même pas les
  modules du serveur Controller qui en font (téléchargement des avis, OIDC, syslog, connecteurs, recherche
  de nouvelle version) : un test le vérifie. Seule exception, désactivée par défaut : avec
  `SECREVIEW_SCANCODE_DELEGATED` défini sur le serveur Controller (ou la délégation activée par un
  administrateur dans la page **Activité**), auditée et enregistrée en base, `scan_code` envoie son fragment au serveur Controller avec le
  jeton de l'agent, à cette URL uniquement, sans proxy ni redirection, réponse bornée, jeton jamais
  journalisé (voir [scans de fragments](../review/analysis/opengrep.md#scans-de-fragments-scan_code)) ;
  `scan_codebase` demande de la même façon un ticket de scan (`POST /api/v1/scan/tickets`),
  et `propose_opengrep_rule` le test de sa règle (`POST /api/v1/scan/rule-tests`).
  Un jeton `mcp` n'atteint que ces trois routes, et celles du scan et du test répondent `404` tant
  que la délégation est désactivée. Le serveur Controller ne télécharge les avis OSV que si un administrateur l'active
  (`SECREVIEW_OSV_AUTO_UPDATE`, la page **Base OSV**, auditée, ou `advisories update`) : uniquement depuis `SECREVIEW_OSV_URL`
  en HTTPS avec vérification du certificat, redirections limitées à HTTPS, taille bornée
  (`SECREVIEW_OSV_MAX_DOWNLOAD_MB`), proxy facultatif dont les identifiants ne sont jamais
  journalisés. Le bouton **Mettre à jour** de l'interface web (permission `settings.manage`) n'est
  accepté que si le téléchargement est activé. Le proxy sortant (`HTTPS_PROXY` / `NO_PROXY`, ou
  la page **Général**) sert au téléchargement OSV et au fournisseur OIDC ; seul le nom des
  réglages modifiés est journalisé. Un proxy défini dans l'interface web est
  enregistré en base **avec ses identifiants, en clair** : l'API ne les renvoie jamais (mot de
  passe remplacé par `***`) et les messages d'erreur de l'historique en sont expurgés, mais
  préférez `HTTPS_PROXY` (secret Kubernetes) si la base n'est pas protégée comme un
  secret. Voir la
  [mise à jour automatique](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller).
  Avec la [connexion OIDC](../advanced/oidc.md)
  (`SECREVIEW_OIDC_ENABLED`, désactivée par défaut), le serveur Controller contacte aussi le fournisseur
  d'identité configuré : HTTPS uniquement (HTTP seulement sur localhost), redirections limitées
  à HTTPS, réponses bornées à 1 Mio, délai de 10 secondes. Cette configuration peut aussi être
  [modifiée dans l'interface](../advanced/oidc.md#configurer-le-oidc-dans-linterface)
  par un administrateur, avec les mêmes contrôles (refus d'une configuration invalide) ; le
  bouton **Tester la connexion** contacte l'émetteur saisi, sous les mêmes conditions. Le
  **secret client** saisi dans l'interface est enregistré en base **en clair** : l'API ne le
  renvoie jamais (`***`) et les journaux ne citent que le nom des réglages modifiés ; préférez
  `SECREVIEW_OIDC_CLIENT_SECRET` (secret Kubernetes) si la base n'est pas protégée comme un
  secret. Avec `SECREVIEW_UPDATE_CHECK_ENABLED=true` (désactivé par défaut), la page **À
  propos** demande à `api.github.com` la dernière version publiée du dépôt : HTTPS uniquement,
  par le proxy sortant, redirections limitées au HTTPS, réponse bornée à 512 Kio, délai de
  10 secondes, au plus une requête par processus du serveur Controller toutes les 6 heures (15 minutes
  après un échec) ; seuls la version et le lien de la version sont conservés (un lien hors des
  versions du dépôt est remplacé), et la page ne reçoit qu'un code d'erreur court. Quand cette
  version est plus récente, les avis de sécurité publiés du dépôt sont lus dans les mêmes
  conditions (réponse bornée à 4 Mio) : un avis `critical` ou `high` qui touche la version en
  service et pas la dernière version affiche un bandeau, seulement aux utilisateurs qui ont
  `settings.manage`. Rien n'est envoyé sur le serveur, à part sa version dans le `User-Agent`. Une fois
  un connecteur activé dans la page **Connecteurs** (tous désactivés par défaut, tous verrouillés
  par `SECREVIEW_CONNECTORS_ENABLED=false`), le serveur Controller envoie les findings par ce connecteur
  (tickets dans les Jira, ServiceNow, GitHub et GitLab configurés, enregistrements d'un connecteur tiers) :
  HTTPS uniquement, par le proxy sortant, **aucune redirection**, réponse bornée à 1 Mio, délai de 15 secondes ; les textes envoyés sont de
  nouveau masqués et, dans Jira, jamais interprétés comme balisage wiki, dans GitHub et GitLab
  jamais interprétés comme Markdown (mentions, images, liens, commandes rapides) ; les secrets saisis
  dans la page **Connecteurs** sont stockés en clair, jamais renvoyés (`***`) et liés à l'hôte de
  leur URL ; un connecteur tiers n'est chargé que si `SECREVIEW_CONNECTORS_PLUGINS` le nomme et
  ne joint que son URL configurée par le client du serveur Controller, voir
  [connecteurs](../advanced/connectors.md#securite). Le connecteur
  [Artifactory](../advanced/connectors.md#artifactory), lui aussi désactivé par défaut, ne fait que lire :
  les SBOM des versions livrées, dans les dépôts listés, réponses bornées à 20 Mio, délai de
  60 secondes ; seul un administrateur y recherche, un membre d'un projet ne voit que les applications
  associées à ce projet. Avec
  `SECREVIEW_AUDIT_SYSLOG_ADDRESS` ou un serveur défini sur la page **Journal d'audit**
  (désactivé par défaut ; permission `settings.manage`, `udp://`, `tcp://` ou `tls://`
  uniquement, modification inscrite au journal d'audit), le serveur Controller envoie les
  [événements d'audit](../advanced/audit-log.md#envoi-vers-syslog) à ce serveur syslog (UDP
  ou TCP en clair, TLS avec vérification du certificat et du nom d'hôte du serveur, ou socket
  Unix ; pas de proxy) ; les événements ne contiennent aucun secret (détails masqués), et le
  serveur MCP ne se connecte toujours nulle part. Avec `SECREVIEW_SCAN_ENGINE_TOKEN` (absente par
  défaut), le serveur Controller envoie les fichiers des scans de code aux
  [moteurs de scan](../advanced/architecture/scan-engine.md#securite) enrôlés avec un secret
  partagé, uniquement à l'URL que chacun a donnée à son enrôlement, une adresse IP de
  `SECREVIEW_SCAN_ENGINE_NETWORKS` (réseaux privés par défaut), sans proxy ni redirection, réponse bornée et validée ; un moteur refuse
  toute requête sans le secret avant de la lire et n'écrit rien d'autre que sa copie des règles
  OpenGrep. Un moteur ne lit aucune base de données : il s'enrôle auprès du serveur Controller à
  `SECREVIEW_CONTROLLER_URL` avec le même secret, obtient son propre client OAuth
  (`client_credentials`, seules les empreintes SHA-256 sont gardées, révocable dans la page
  **Activité**) et lit les règles avec un jeton d'accès de courte durée, de rôle `engine`,
  qui n'atteint que `/api/v1/engine/*` ; vers cette URL uniquement, sans proxy ni redirection,
  réponses bornées et validées : c'est sa seule connexion sortante.
- **Administrateur initial** : créé par le serveur Controller à son premier démarrage avec un mot de
  passe aléatoire que personne ne connaît, jamais journalisé ni passé par une variable ; le seul
  moyen d'obtenir un mot de passe est `security-review-controller user reset-password`, lancé par
  un opérateur, qui l'affiche une fois. Avec `SECREVIEW_OIDC_ONLY=true` et le OIDC activé, la connexion par mot
  de passe des comptes locaux est refusée (`403`) ; une configuration OIDC désactivée ou invalide
  ne bloque jamais les comptes locaux.
- **Interface web** (serveur Controller) : l'API REST exige toujours une session ou un jeton `admin` ou
  `api` ;
  sans utilisateur ni jeton, elle répond `503` au lieu d'accorder les droits anonymes. Seuls une
  session ou un jeton `api` qui ont la permission `findings.triage`, ou un jeton `admin`, changent le statut d'un
  finding (action journalisée avec l'utilisateur ou le label du jeton), et seule une personne
  connectée à l'interface (session) accepte un risque ou marque un faux positif : un jeton Bearer
  est refusé (`403`), même `admin`. Une acceptation exige un motif et une date d'expiration (au
  plus `SECREVIEW_MAX_DISMISSAL_DAYS` jours) ; l'approbateur est l'utilisateur connecté, et le
  finding est de nouveau compté comme ouvert une fois la date passée. Un faux positif n'exige ni
  l'un ni l'autre (son motif est facultatif) et enregistre aussi l'utilisateur connecté comme
  approbateur. Une acceptation peut être sans date d'expiration, sauf si
  `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false` : réglez-le
  ainsi pour imposer une revue périodique de chaque risque accepté. Un risque moins grave que
  `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` (`medium` par défaut) est accepté sans motif ni date,
  toujours par une personne connectée, enregistrée comme approbateur ; laissez la variable vide
  pour les exiger à chaque acceptation. Les commentaires d'un finding
  suivent la même règle (session avec `findings.triage`) et sont en ajout seul : aucune route ne
  les modifie ni ne les supprime. De même pour relever la criticité d'un finding : avec une
  justification, journalisé, jamais sous la criticité du rapport (baisser un finding passe par
  une acceptation de risque).
- **Permissions protégées** : `users.manage` (qui détient quelle permission) et `settings.manage`
  (entre autres, l'adresse du serveur Controller à laquelle les serveurs MCP envoient les jetons
  des agents et depuis laquelle `scan_codebase` installe `security-review-ci`) ne sont
  données et retirées que par un administrateur. Un détenteur de `users.manage` qui n'est pas
  administrateur ne peut modifier ni un rôle ou une correspondance OIDC qui en donne une, ni les
  réglages OIDC, ni le compte ou le mot de passe d'un détenteur de l'une d'elles : `403` et un
  événement d'audit `access.denied` (voir
  [Permissions protégées](../usage/access-control.md#permissions-protegees)).
- **Carte d'identité d'un projet** : ce qu'un agent signale ne réduit jamais une exposition et ne remplace jamais ce
  qu'une personne a confirmé (session de l'interface web avec `findings.triage`, jamais un jeton Bearer). Les
  URL ne sont ni contactées ni résolues ; les identifiants, les paramètres et le texte libre y sont refusés, car
  elles parviennent à d'autres agents. La description, texte libre, n'est jamais donnée à un agent. Une recommandation WAF ne change jamais un statut, une sévérité ni le gate.
- **Les agents n'installent jamais une règle de scan** : `propose_opengrep_rule` enregistre
  seulement une proposition (une règle, préfixe réservé `secreview.` refusé, ni secret ni
  caractère invisible, motif masqué, propositions en attente bornées par
  `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS`). Une personne connectée avec `rules.manage`
  l'approuve, ce qui la valide avec OpenGrep et ne remplace jamais une règle installée ; un jeton
  Bearer ne peut pas décider. Le serveur Controller peut d'abord exécuter la règle sur son code de
  test, avant que quiconque l'ait lue : modes `search` et `taint` uniquement, sans alias YAML, une à
  la fois, dans les limites de temps et de mémoire d'un scan de fragment ([règles proposées par les
  agents](../review/analysis/opengrep.md#regles-proposees-par-les-agents)).
- **Les agents ne ferment jamais un finding** : le serveur MCP n'offre que
  `propose_finding_status`, qui enregistre une proposition (motif masqué et borné, auteur tiré du
  jeton) sans changer le statut ni la gate. Un commentaire `secreview:ignore` motivé fait de même à
  l'enregistrement d'un scan : il masque la correspondance du scan, mais ne fait que proposer un
  statut. Le code relu est non fiable : une injection de prompt
  ne peut pas neutraliser un finding. Seule exception, en mode local (stdio, sans interface
  web) : `decide_finding_status` applique une décision énoncée par le développeur, une fois que
  celui-ci l'a confirmée par l'hôte (elicitation MCP), à laquelle le modèle ne peut pas
  répondre ; l'outil n'existe pas en HTTP ([décision du développeur en mode
  local](prompts-tools.md#decision-du-developpeur-en-mode-local)). Une décision reprise sur le même problème signalé par un
  rapport ultérieur (mêmes projet, règle, fichier et titre : [finding signalé de
  nouveau](../usage/triage.md#finding-signale-de-nouveau)) garde son approbateur et sa
  date d'expiration : un nouveau rapport ne la prolonge jamais. Une revue ne baisse pas non plus
  la sévérité d'un problème signalé de nouveau : seuls les scans du serveur Controller le font.
  Pages servies avec une CSP
  stricte et les en-têtes anti-clickjacking, et chaque réponse du serveur Controller (API, refus
  compris) porte `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `X-Frame-Options: DENY`, une CSP fermée quand la route n'en définit pas et, en HTTPS (TLS du
  serveur Controller, ou `X-Forwarded-Proto` d'un proxy listé dans `SECREVIEW_FORWARDED_ALLOW_IPS`),
  `Strict-Transport-Security: max-age=31536000` ; jeton gardé dans le `sessionStorage` de l'onglet.
  La documentation Swagger et son schéma OpenAPI sont désactivés par défaut
  (`SECREVIEW_SWAGGER_ENABLED`) ; une fois activés, ils sont publics, servis depuis des fichiers
  locaux uniquement avec une CSP stricte, et les routes de données
  restent protégées. Le téléchargement du client de pipeline (`/api/ci-client/`,
  `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED`) est activé par défaut (`false` le désactive) :
  il est public et en lecture seule, ne sert que le wheel construit depuis le code du
  serveur Controller, avec son SHA-256, et indique la version du serveur Controller. Le contrôle est fait deux fois : par le middleware Bearer, puis par
  chaque route de l'API, qui refuse (`401`) toute requête sans identité authentifiée. Ainsi,
  l'API ne donne jamais de droits par défaut, même si elle est servie sans le middleware.
  Chaque réponse JSON passe par son modèle de réponse déclaré : un champ qu'un service ajouterait
  par erreur (une empreinte, un secret) est retiré au lieu d'être renvoyé. Les réponses qui
  contiennent un secret (session, jeton créé ou renouvelé, mot de passe généré) sont envoyées
  avec `Cache-Control: no-store`.
- **Injection de prompt par le code relu** : le contenu que le serveur renvoie à un modèle est
  balisé comme une donnée. Le code des prompts et les preuves enregistrées d'un finding sont
  entourés d'une clôture de code plus longue que toute suite d'accents graves qu'ils contiennent :
  ils ne peuvent pas fermer leur bloc. Les caractères invisibles (largeur nulle, contrôles
  bidirectionnels, Unicode tags et sélecteurs de variante supplémentaires) sont remplacés par un
  marqueur visible `<U+XXXX>` dans ces blocs, dans les extraits de `scan_code` et dans le
  résumé, la description, la preuve et la recommandation enregistrés dans un rapport (puis coupés
  de nouveau à `SECREVIEW_MAX_CONTENT_CHARS`) : rien n'est supprimé, le texte caché devient
  lisible. Les
  [règles `AI-*`](../review/rules.md#regles-par-defaut-par-plateforme) signalent les caractères
  cachés et le texte adressé à un assistant IA, pour que la gate puisse les bloquer. Le serveur
  ne voit que ce que l'agent lui envoie : il ne peut pas filtrer les fichiers que l'hôte lit avec
  ses propres outils ; la [garde de lecture](../review/analysis/read-guard.md), un hook côté hôte, les
  vérifie avant que l'assistant ne les lise.
- **Comptes utilisateurs** ([identifiant et mot de passe](../usage/user-accounts.md)) :
  seule une empreinte **scrypt** salée (N=2¹⁴, r=8, p=5, sel aléatoire de 16 octets) est
  stockée ; une empreinte stockée aux paramètres hors bornes est refusée au lieu d'épuiser la
  mémoire. Mots de passe de 12 à 256 caractères, avec une
  minuscule, une majuscule, un chiffre et un caractère qui n'est ni l'un ni l'autre (contrôlés par
  le serveur Controller, mots de passe générés compris) ; un mot de passe défini par quelqu'un d'autre
  (premier administrateur, création ou réinitialisation par un administrateur) doit être changé
  à la première connexion : jusque-là, la session n'atteint que **Mon compte** (`403` ailleurs), identifiants limités à `[A-Za-z0-9._@-]`. La
  vérification coûte le même temps que l'identifiant existe ou non (empreinte factice), et
  l'échec renvoie toujours le même `401`. Les échecs sont limités en base, partagés par toutes
  les réplicas (5 par identifiant et adresse, 20 par adresse, sur 15 minutes, puis `429`), comme
  les requêtes d'une adresse vers l'API REST (`SECREVIEW_RATE_LIMIT_*`, comptées avant le
  contrôle du jeton, pour limiter aussi les essais de jetons ; sur les routes des moteurs de
  scan, `/api/v1/engine/`, que seul leur jeton d'accès atteint, seules les requêtes refusées
  comptent, contre `SECREVIEW_RATE_LIMIT_AUTH_MAX_REQUESTS`, pour qu'un moteur authentifié ne
  soit jamais limité (chaque requête prend une place avant d'être servie et la rend si elle
  n'est pas refusée : des requêtes envoyées en même temps ne contournent pas la limite) ; les
  compteurs enregistrent des
  empreintes SHA-256, jamais les adresses) ; derrière un reverse proxy,
  l'adresse du client n'est lue dans `X-Forwarded-For` que pour les proxies listés dans
  `SECREVIEW_FORWARDED_ALLOW_IPS` (`*` laisse tout client choisir son adresse et contourner les
  limites). Seuls les identifiants valides sont
  journalisés, jamais les mots de passe. La session est un jeton signé avec
  `SECREVIEW_SECRET_KEY`, comme celle du OIDC, mais le compte est **relu en base à chaque
  requête** : suppression, nouveau rôle ou nouveaux projets s'appliquent immédiatement, et un
  changement de mot de passe tire une nouvelle version de session aléatoire qui invalide toutes
  les sessions précédentes. La session doit aussi porter l'identifiant du compte : elle n'ouvre
  jamais un compte recréé sous le même numéro interne. Le dernier administrateur, local ou OIDC (par ses rôles ou une correspondance OIDC), ne peut être ni supprimé ni rétrogradé, pas même par une connexion OIDC qui ne nomme plus son groupe. Le mot de passe
  du compte `admin` initial apparaît une fois dans les journaux du serveur Controller : protégez-les et
  changez-le dès la première connexion.
- **Connexion OIDC (OpenID Connect)**, facultative : flux *authorization code* avec PKCE `S256`,
  state lié au navigateur par un cookie signé `HttpOnly` / `SameSite=Lax` de 10 minutes, nonce,
  ID token vérifié (signature par les clés JWKS du fournisseur, algorithmes asymétriques
  uniquement, jamais `none` ni HMAC ; émetteur, audience, `azp`, expiration). Les permissions
  viennent des [rôles](../usage/access-control.md#roles) du compte : ceux donnés par un
  administrateur et ceux des correspondances OIDC dont la valeur est exactement une valeur du claim
  des rôles (les autres valeurs sont ignorées ; les permissions par projet des rôles ne
  s'appliquent qu'aux projets du compte, un projet d'une correspondance doit exister et n'est jamais
  créé) ; une session OIDC n'ouvre jamais `/mcp`. Le compte est identifié par l'émetteur et le `sub` de
  sa première connexion (uniques en base), jamais par un nom : un nom changé chez le fournisseur
  garde le compte. Il est nommé à sa création par l'identifiant exact du claim
  `SECREVIEW_OIDC_USERNAME_CLAIM` (sans repli sur `email` ou `sub`, valeur refusée si ce n'est pas
  un identifiant valide), qui lie aussi un compte créé à l'avance par un administrateur :
  choisissez un claim que l'utilisateur ne peut pas modifier chez le fournisseur. Par défaut (`SECREVIEW_OIDC_AUTO_CREATE_USERS=false`), seul un compte OIDC créé par
  un administrateur peut se connecter. Une connexion OIDC n'ouvre jamais un compte local du même
  nom, et le compte est lié à l'émetteur et au `sub` de sa première connexion : un autre `sub`
  ou un autre émetteur est refusé. Un
  compte OIDC supprimé est révoqué, par son nom et par son émetteur et son `sub` : la création automatique ne le recrée pas, tant qu'un
  administrateur ne l'a pas recréé ou autorisé à nouveau.
  La validation d'un projet demandé en donne la lecture à son demandeur : vérifiez qui l'a
  demandé avant de valider. Une session restreinte à des projets l'est comme un jeton `--project`. La session est
  un jeton signé (HMAC-SHA256, clé dérivée de `SECREVIEW_SECRET_KEY`) qui désigne le compte,
  relu à chaque requête : la suppression du compte la coupe aussitôt. Elle est acceptée par le
  serveur Controller seulement, jamais par le serveur MCP. L'URL de retour après connexion est limitée aux chemins locaux. Codes,
  jetons et secrets ne sont jamais journalisés par le serveur Controller ; le code d'autorisation
  apparaît toutefois dans les journaux d'accès d'un reverse proxy ou d'uvicorn, ce qui est
  sans danger : il est à usage unique et inutilisable sans le vérificateur PKCE du cookie. Les
  réglages secrets (`SECREVIEW_SECRET_KEY`, `SECREVIEW_OIDC_CLIENT_SECRET`,
  `SECREVIEW_TLS_KEYFILE_PASSWORD`, `SECREVIEW_DATABASE_URL`) sont typés comme secrets : ils
  n'apparaissent jamais dans un affichage des réglages. Sans `SECREVIEW_SECRET_KEY`, le
  serveur Controller tire un secret de session aléatoire à chaque démarrage, gardé en mémoire
  seulement (un avertissement est journalisé) : les sessions se terminent au redémarrage.
- **Pas d'accès disque côté MCP** : `scan_code` travaille uniquement sur le contenu fourni ; le
  serveur ne lit aucun fichier du disque, ce qui évite les traversées de chemin. Pour le scan du
  dépôt complet, le client de pipeline (`security-review-ci scan-codebase`), lancé par l'opérateur
  sur un dossier qu'il choisit, lit les fichiers sans suivre les liens symboliques (ni un dossier lié : un fichier hors
  de ce dossier n'est jamais lu) et envoie
  leur contenu au serveur Controller, qui le scanne sans lire son propre disque.
- **Scans de pipeline** : `POST /api/v1/ci/scan/code` et `/scan/deps` demandent un jeton `ci` ou
  `admin` (une session web est refusée) et restent dans les
  projets du jeton ; ils n'enregistrent un rapport qu'avec `save`. Le corps de la requête est
  borné (`SECREVIEW_MAX_SCAN_REQUEST_MB`, `413` au-delà, lu après la vérification du jeton),
  comme le nombre de fichiers (`SECREVIEW_MAX_SCAN_FILES`) et leur taille ; les secrets sont
  masqués dans les extraits et dans le rapport enregistré, et le scan des dépendances ne reprend
  jamais les identifiants d'une URL de dépôt (`user:password@`) dans ses messages ni dans sa liste de composants.
- **Fichiers déjà scannés** : pour [reprendre le résultat d'un scan
  récent](../review/analysis/scan-codebase.md#fichiers-deja-scannes), le serveur Controller garde en
  mémoire les correspondances, secrets masqués dans les extraits, sous un SHA-256 des fichiers et des
  règles, jamais le contenu d'un fichier. Le nombre, la taille et la durée de vie des résultats sont
  bornés. Un résultat ne se retrouve qu'en envoyant les mêmes fichiers, après les contrôles habituels du
  jeton et du projet.
- **File d'attente des scans de code** : `POST /api/v1/ci/scan/queue` demande les mêmes jetons et ne
  garde aucun fichier, seulement qui attend pour quel projet. L'identifiant d'une place n'est pas un
  secret : il ne sert qu'avec le jeton ou le ticket et le projet qui l'ont prise. La file est bornée
  (500 places, 100 par jeton), et les droits sont revérifiés à l'arrivée des fichiers.
- **Revues des agents sans MCP** : `POST /api/v1/ci/reports` (`security-review-ci report`)
  enregistre une revue avec les contrôles d'un scan qui enregistre : un jeton `ci` ou `admin`,
  jamais une session web ni un ticket de scan, un jeton personnel seulement sur les projets de
  `reports.write` de son utilisateur (qui en est l'auteur), et les bornes et le masquage des
  secrets de `save_security_report`.
- **Tickets de scan** (`scan_codebase` et `scan_changes`, demande la délégation de `scan_code`) : le serveur
  Controller n'émet un ticket qu'à un jeton `mcp` ou `admin` qui peut enregistrer des rapports
  sur le projet (`reports.write`), au plus 20 valides par jeton. Seule son empreinte SHA-256 est
  conservée ; il n'atteint que le scan du code et le scan des dépendances de son projet, **une
  fois chacun** (seulement le scan demandé avec `scope` `code` ou `deps` ; un scan qui échoue
  avant d'enregistrer quoi que ce soit le rend), jusqu'à son
  expiration (`SECREVIEW_SCAN_TICKET_TTL_SECONDS`, 10 minutes par défaut, prolongée tant que son scan de code
  attend son tour, une heure au plus après son émission), avec les droits du
  jeton ou de l'utilisateur qui l'a demandé, relus à chaque usage (un jeton révoqué, un client OAuth révoqué ou la connexion OAuth
  désactivée pour un ticket demandé avec un jeton d'accès OAuth, ou un utilisateur qui a perdu
  `reports.write`, l'invalide). Le ticket passe par le contexte du
  modèle, qui le recopie dans la commande, et le donne à `security-review-ci` sur l'entrée
  standard, jamais en argument. Chaque émission est auditée (`scan_ticket.issued`). Voir
  [scan lancé par l'agent](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase).
- **Corps des requêtes du serveur Controller** : chaque corps est borné avant d'être analysé, `413`
  au-delà : 512 Kio pour les routes JSON, publiques comprises (connexion, SSO), 8 Mio pour les
  imports de packs et `SECREVIEW_MAX_SCAN_REQUEST_MB` pour les scans de pipeline. Le
  `Content-Length` déclaré est vérifié d'abord, un corps fragmenté (chunked) au fil de la
  lecture.
- **Fichiers de dépendances** : un fichier est analysé comme une donnée, jamais exécuté. Un fichier
  XML contenant un `DOCTYPE` ou une `ENTITY` est refusé, et l'expansion des propriétés d'un
  `pom.xml` est bornée : une version ou une propriété de plus de 256 caractères, avant ou après
  expansion, est signalée comme non résolue.
- **Corps des requêtes du serveur MCP** : un corps sur `/mcp` n'est lu qu'après la
  vérification du jeton et il est borné (`413` au-delà) : `SECREVIEW_MAX_MCP_REQUEST_MB` pour un
  client authentifié, 64 Kio pour un client sans jeton servi par le serveur d'enrôlement. Un
  jeton refusé reçoit son `401` avant que son corps soit lu.
- **Base de données** : les requêtes SQL passent par l'ORM (paramètres liés) ; les tailles
  d'entrée, le nombre de findings et la pagination sont bornés. Chaque nom de projet est
  [normalisé](prompts-tools.md#nom-du-projet) avant usage : seuls des lettres, des
  chiffres et des tirets simples atteignent la base, les journaux, les libellés des métriques et
  les noms de fichiers. Le schéma est migré par
  Alembic ; le serveur MCP HTTP ne le modifie jamais et refuse de servir une base qui n'est pas
  à la révision attendue.
- **Règles de scan** : les règles par défaut (`default_rules.toml`) sont copiées en base au
  premier lancement. Si la base est inaccessible ou n'a jamais été initialisée, le serveur
  applique directement ce fichier : le scan ne tourne jamais sans règles. Une règle par défaut
  peut être modifiée ou désactivée par un administrateur, mais pas supprimée
  (voir [Règles](../review/rules.md#regles-par-defaut)).
- **Normes de développement** : leur contenu est transmis tel quel à l'assistant IA comme
  consignes ; seuls les administrateurs du serveur Controller les écrivent (champs validés et bornés,
  200 normes de 50 000 caractères au plus). Le serveur MCP les lit seulement, et la tâche
  fournie au prompt `development-standards` est encadrée pour ne pas pouvoir en sortir. Le prompt
  rappelle qu'une norme ne prime jamais sur la sécurité (voir
  [Normes de développement](../review/standards.md)).
- **Agent Skill** : l'export de la revue pour les agents sans MCP exige `rules.manage`, est
  construit en mémoire et ne contient ni URL ni secret (son script les lit dans l'environnement
  de l'agent) ; voir [Agent Skill](../advanced/agent-skill.md#securite).
- **Journaux** sur stderr (stdout est réservé au protocole en stdio).
- **Mode local (stdio) sur SQLite uniquement** : sans jeton, il refuse une base partagée
  (PostgreSQL...) où il contournerait les permissions des projets et migrerait le schéma de
  l'équipe (voir [Mode local](../getting-started/stdio.md)).

!!! warning "Protégez la base"
    Les rapports contiennent des informations sensibles sur vos vulnérabilités : protégez la base
    (droits fichier, compte PostgreSQL dédié, sauvegardes chiffrées).

## Limites connues

- Le scan par motifs produit des pistes et des faux positifs. Avec le
  [moteur OpenGrep](../review/analysis/opengrep.md), le scan est une analyse statique (SAST) qui
  suit le flux de données dans un fichier, d'une fonction à l'autre et, dans un scan du dépôt,
  d'un fichier à l'autre ([analyse entre fichiers](../review/analysis/opengrep.md#analyse-entre-fichiers),
  activée par défaut, chaînes d'au plus `SECREVIEW_OPENGREP_INTERFILE_DEPTH` appels)
  ([mesurée sur l'OWASP Benchmark](detection-benchmark.md)). Elle ne construit pas de modèle
  sémantique complet du programme (graphe d'appels complet, injection de dépendances,
  réflexion), ne suit pas une valeur enregistrée puis relue (injection de second ordre) et n'a
  pas de règles pour C et C++. Aucun des deux ne remplace une analyse SCA complète (pas de
  résolution transitive des manifestes, base à tenir à jour) ni une relecture humaine.
- Les règles intégrées sont des motifs ligne par ligne : elles ne voient ni le flux de données
  ni les contrôles absents (autorisation manquante, par exemple). Les contrôles absents et la
  logique métier restent le travail de l'agent, guidé par les checklists, et d'une relecture
  humaine.
- Les flux de données (analyse de propagation, *taint*) ne sont suivis que par le
  [moteur OpenGrep](../review/analysis/opengrep.md), sur le serveur Controller, lors d'un scan du
  dépôt, ou pour `scan_code` quand il est
  [délégué au serveur Controller](../review/analysis/opengrep.md#scans-de-fragments-scan_code) ;
  sinon l'outil `scan_code` n'applique que les motifs ligne par ligne.
- La [couverture d'une revue](prompts-tools.md#couverture-de-la-revue) (résultats de
  checklist, règles des pistes du scan) est déclarée par l'agent : le serveur ne garde que les
  identifiants qu'il connaît et marque `not_covered` les points sautés, il ne peut pas vérifier
  que l'agent a réellement lu le code.
- L'`author` d'un rapport (nom d'utilisateur du développeur) est l'utilisateur du jeton
  personnel qui l'a enregistré, fixé par le serveur quelle que soit la valeur du client. Avec un
  jeton sans utilisateur (jeton créé par un administrateur), il est déclaré
  par le client : quiconque détient un tel jeton du projet peut nommer quelqu'un d'autre.
  `submitted_by`, le libellé du jeton qui a enregistré le rapport, est toujours fixé par le
  serveur (voir
  [auteur d'un rapport](prompts-tools.md#auteur-dun-rapport)). Un `author` est souvent
  une adresse e-mail, donc une donnée personnelle, conservée aussi longtemps que le rapport :
  dans l'interface web et l'API REST, seul qui détient `users.manage` ou `tokens.manage` la voit
  (les autres ne peuvent pas non plus la retrouver par le filtre, la recherche ou le tri) ; les
  outils, ressources et prompts MCP ne la renvoient jamais et ne filtrent pas dessus.
