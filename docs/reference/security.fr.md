# Sécurité et limites

Cette page dit ce que Security Review protège, ce que vous devez protéger, et ce qu'il ne détecte
pas. Chaque garantie est détaillée dans
[Garanties de sécurité en détail](../advanced/security.md).

## Sécurité du serveur lui-même

### Qui accède à quoi

Le serveur MCP (pour les agents) et le serveur Controller (interface web, API REST,
administration) sont deux processus séparés. Compromettre le serveur MCP n'ouvre pas l'interface
d'administration.

| Qui | Atteint |
|---|---|
| Agent avec un jeton `mcp` | Le serveur MCP, pour ses projets |
| Pipeline avec un jeton `ci` | Les scans, le gate, le SARIF et la tendance de ses projets |
| Script avec un jeton `api` | L'API REST, dans la limite de ses droits |
| Personne connectée | L'interface web, dans la limite de ses permissions |
| Prometheus avec un jeton `metrics` | `/metrics` : des nombres et des noms de projets seulement |
| Client sans jeton | Aucun outil : on lui dit seulement comment obtenir un jeton |

- Un jeton `admin` atteint aussi le serveur MCP, l'API REST et `/metrics`.
- Un jeton personnel ne voit jamais plus que son utilisateur, et n'écrit que là où il le peut.
- Un jeton est stocké sous forme d'empreinte. Sa révocation prend effet aussitôt.
- Les mots de passe sont stockés sous forme d'empreintes salées, et les échecs répétés sont bloqués
  un temps.
- La connexion par votre fournisseur d'identité (OIDC) et la connexion OAuth des clients MCP sont
  facultatives.

### Où vont vos données

- Le serveur enregistre les rapports dans votre base. Les secrets sont masqués avant d'être
  stockés.
- `scan_code` ne travaille que sur le contenu qu'il reçoit : le serveur MCP ne lit aucun fichier de
  votre disque.
- Par défaut, rien ne sort de votre réseau : chaque connexion sortante est désactivée tant que vous
  ne l'activez pas.

Les connexions que vous pouvez activer : délégation des scans au serveur Controller, avis OSV,
OIDC, recherche de nouvelle version, connecteurs, syslog et moteurs de scan. Chacune est
[décrite ici](../advanced/security.md#appels-reseau-sortants).

### Ce qu'un agent ne peut jamais faire

- **Fermer un finding.** Il propose seulement un statut, qu'une personne approuve. Une injection de
  prompt dans le code relu ne peut pas neutraliser un finding.
- **Accepter un risque.** Seule une personne connectée à l'interface web le peut.
- **Installer une règle de scan.** Il ne fait qu'en proposer une.
- **Réduire l'exposition** d'un projet, ou écraser ce qu'une personne a confirmé.

La seule exception est le mode local : vous énoncez une décision, puis la confirmez vous-même dans
votre outil IA ([comment](prompts-tools.md#decision-du-developpeur-en-mode-local)).

### Ce que vous devez faire

- Activez le TLS dès que le serveur est joignable depuis d'autres machines.
- Gardez privés les journaux du serveur Controller, et changez le mot de passe `admin` à la
  première connexion.
- Définissez `SECREVIEW_SECRET_KEY`, sinon les sessions se terminent à chaque redémarrage.
- Vérifiez qui demande avant de valider une demande de projet.
- Ne listez dans `SECREVIEW_FORWARDED_ALLOW_IPS` que vos propres proxies, jamais `*`.
- Les secrets saisis dans l'interface web (proxy, client OIDC, connecteurs) sont stockés en clair
  dans la base : protégez-la, ou utilisez des variables d'environnement quand c'est possible.

!!! warning "Protégez la base"
    Les rapports contiennent des informations sensibles sur vos vulnérabilités : protégez la base
    (droits fichier, compte PostgreSQL dédié, sauvegardes chiffrées).

## Limites connues

- Le scan donne des **pistes**, avec des faux positifs. Une relecture par l'agent et par une
  personne reste nécessaire.
- Les règles intégrées lisent ligne par ligne : elles ne voient ni le flux de données ni un
  contrôle absent, comme une autorisation manquante.
- Seul le [moteur OpenGrep](../review/analysis/opengrep.md) suit le flux de données, et pas en
  entier : pas d'injection de second ordre, pas de C ni de C++
  ([détails](../advanced/security.md#analyse-statique), [mesures](detection-benchmark.md)).
- L'analyse des dépendances ne remplace pas un outil SCA complet : pas de résolution transitive des
  manifestes, et une base à tenir à jour.
- La [couverture d'une revue](prompts-tools.md#couverture-de-la-revue) est déclarée par l'agent :
  le serveur ne peut pas vérifier qu'il a réellement lu le code.
- Avec un jeton sans utilisateur, l'`author` d'un rapport est déclaré par le client
  ([détails](../advanced/security.md#auteur-dun-rapport)).
