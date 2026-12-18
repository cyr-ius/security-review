# Jetons

Les **jetons** sont destinés aux machines : agents MCP, pipelines CI/CD, Prometheus et scripts
d'administration. Les **personnes** se connectent avec un [compte utilisateur](user-accounts.md),
seul moyen d'ouvrir l'interface web, avec les droits de ses rôles
([Rôles et permissions](access-control.md)). Il n'existe pas de jeton de
lecture ou de triage : pour qu'une personne lise ou trie, donnez un rôle à son compte.

La ligne de commande, l'API REST et les limites sont dans [Jetons Bearer](../advanced/bearer-tokens.md).

## Rôles d'un jeton

Chaque jeton porte un rôle fixe, qui détermine ce qu'il atteint.

| Rôle | Pour | Créé |
|---|---|---|
| `mcp` | Un agent MCP (Claude Code, Copilot, Codex...) | Page **Jetons**, ou jeton personnel |
| `ci` | Le client de pipeline [`security-review-ci`](../advanced/architecture/ci.md) : gate, SARIF, tendance, scans | Page **Jetons**, toujours pour certains projets |
| `api` | Les scripts et la documentation Swagger ([jetons API](#jetons-api)) | Page **Jetons**, ou jeton personnel |
| `admin` | Les scripts d'administration : toute l'API REST | Ligne de commande uniquement |
| `metrics` | [Prometheus](../reference/metrics.md) | Ligne de commande uniquement |
| `ide` | Un éditeur (serveur LSP de `security-review-ci`) : findings ouverts, gate, scan d'un fichier jamais enregistré (`/api/v1/ide/*` uniquement) | Jamais stocké : délivré par la [connexion OAuth des éditeurs](../advanced/mcp-oauth.md#editeurs-portee-ide) |

Aucun jeton ne passe un finding en **Risque accepté** ou **Faux positif** : seule une personne
connectée à l'interface le fait ([triage](triage.md)). Les agents ne font que proposer un statut.

## Créer un jeton dans l'interface

Dans la page **Jetons**, un administrateur choisit :

- l'**Usage** : **MCP**, **Pipeline CI/CD** ou **API REST** (avec le **Rôle** qu'il porte) ;
- les **Projets autorisés**, cochés dans une liste déroulante avec recherche : **Tous les
  projets** (y compris ceux revus plus tard, jamais pour un jeton CI/CD) ou certains projets ;
- la **Validité** : de 30 jours à 1 an, ou **Défaut du serveur**, suivi de sa durée entre
  parenthèses : `SECREVIEW_TOKEN_MAX_DAYS`, ou sans expiration quand il vaut `0`.

Un jeton ne donne jamais plus que ce que détient son créateur : un jeton **MCP** ou **Pipeline
CI/CD** enregistre des rapports sur ses projets, son créateur doit donc y avoir **Écrire les
rapports** (`reports.write`). La page ne liste que les jetons des projets que vous lisez. **Projets** change les projets d'un jeton sans changer son secret ;
**Renouveler** remplace son secret.

![Un jeton tout juste créé, affiché une seule fois](../assets/screenshots/tokens-created.png)

## Jetons API

Un jeton `api` appelle l'API REST, depuis un script ou depuis la documentation Swagger (bouton
**Authorize**). Il n'atteint jamais le serveur MCP et n'ouvre jamais l'interface. Il en existe
deux sortes :

- **Jeton personnel** : créé par un utilisateur pour lui-même (voir
  [jetons personnels](#jetons-personnels)). Il porte les droits actuels du compte : il n'atteint
  plus rien dès que le compte les perd.
- **Jeton de rôle** : créé par un administrateur dans la page **Jetons**, avec un **Rôle** et des
  **Droits par projet**. Il porte les droits de ce rôle sur tout le serveur Controller et ces
  droits par projet sur ses projets. Un rôle utilisé par un jeton ne peut pas être supprimé.

## Jetons personnels

Un utilisateur crée ses propres jetons dans **Mon compte** > **Jetons personnels** :

| Usage | Pour |
|---|---|
| **API REST — Swagger et scripts** | L'API REST, avec les droits du compte |
| **MCP — votre agent MCP** | Votre agent MCP, sur les projets que votre compte peut lire ; il enregistre des rapports et propose des statuts sur ceux où il peut écrire |
| **CI — security-review-ci sur votre poste** | `security-review-ci` (scans, gate, hooks de commit), sur les projets que votre compte peut lire ; il enregistre les scans sur ceux où il peut écrire |

Chaque jeton a un seul usage : un jeton MCP n'atteint pas les routes de pipeline, un jeton CI
n'atteint pas le serveur MCP.

Un jeton personnel suit le compte : ses droits sont ceux du compte, lus à chaque requête ; il
s'arrête tant que le compte doit changer un mot de passe défini par un administrateur, et il est
supprimé avec le compte. Un seul jeton par usage est permis par défaut : révoquez-le pour en
créer un autre. Il ne se renouvelle pas : révoquez-le et créez-en un nouveau.

### Clients MCP (connexion par le navigateur)

Avec la [connexion OAuth des clients MCP](../advanced/mcp-oauth.md), l'agent MCP n'a besoin
d'aucun jeton personnel. L'agent (Claude Code, VS Code…) ouvre le navigateur. Vous vous
authentifiez et approuvez la demande.

- **Vos clients** : **Mon compte** > **Clients MCP connectés** liste les clients que vous avez
  autorisés. Révoquez-en un pour le couper.
- **Tous les clients** : un administrateur les voit sur la page **Clients MCP**, avec les accès
  approuvés par chaque utilisateur.
    - **Révoquer** coupe un utilisateur.
    - **Supprimer** coupe tous les utilisateurs d'un client. Le client devra se réenregistrer.
- **Réglages** : l'administrateur active ou désactive la connexion et saisit son point d'accès MCP
  sur la même page. Les autres réglages sont des [variables du serveur Controller](../reference/configuration.md).

### Jetons MCP et CI personnels

Le jeton personnel **MCP** connecte votre agent MCP, le jeton personnel **CI**
`security-review-ci`. Tout compte peut les créer, sauf si un administrateur les a désactivés
(`SECREVIEW_PERSONAL_TOKENS_ENABLED=false`, voir plus bas). Il atteint les
projets que votre compte peut lire, affichés dans la colonne **Projets**, et n'enregistre de
rapport ni ne propose de statut que sur ceux où votre compte a **Écrire les rapports**
(`reports.write`).

Pour un projet qu'il n'atteint pas encore : un administrateur vous en donne l'accès, vous le
créez depuis **Projets** s'il est nouveau et que vous le pouvez, ou votre agent le demande
lui-même avant une revue ; la demande attend alors une validation
([enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)).
Quand le jeton est refusé (révoqué ou expiré), l'agent vous invite à vous reconnecter pour en
créer un nouveau.

Le jeton personnel **CI** sert à [`security-review-ci`](../advanced/architecture/ci.md) sur votre
poste, par exemple dans les [hooks de commit](../advanced/commit-hooks.md), par
`SECREVIEW_CI_TOKEN`. Un rapport qu'il enregistre vous désigne comme auteur.

Quand le serveur utilise la [connexion OAuth des clients MCP](../advanced/mcp-oauth.md), un
administrateur peut désactiver les jetons MCP personnels (`SECREVIEW_PERSONAL_MCP_TOKENS=false`) :
l'usage **MCP** n'est alors plus proposé, et le serveur Controller révoque les jetons MCP restants à son
prochain démarrage. Les jetons CI et API REST restent.

Un administrateur peut aussi désactiver, pour toute l'application, les jetons MCP et CI
personnels et la connexion OAuth (`SECREVIEW_PERSONAL_TOKENS_ENABLED=false`) : les usages **MCP**
et **CI** ne sont plus proposés, et les jetons déjà créés, comme les clients MCP déjà connectés
par OAuth, sont refusés. Ils sont conservés et fonctionnent de nouveau une fois la variable à
`true`. Les jetons API REST restent.

## Points d'attention

- **Le secret n'est affiché qu'une fois**, à la création : copiez-le tout de suite. Seule son
  empreinte est conservée.
- **Après une fuite**, révoquez le jeton, ou renouvelez-le sans délai de grâce : le secret
  divulgué cesse aussitôt de fonctionner.
- **Un jeton expire** : passé sa validité, il n'atteint plus rien. Prévoyez son renouvellement.
- **Une révocation ou un changement de projets s'applique dès la requête suivante.**
- **Un jeton n'ouvre jamais l'interface web**, même un jeton `admin`.
