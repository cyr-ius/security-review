# Notifications (Slack, Teams, webhook)

Un **connecteur de notification** envoie les [notifications de la cloche](../index.md#notifications)
vers un canal de vos équipes : mise à jour OSV échouée, nouvelle vulnérabilité critique... Il
n'envoie jamais de finding.

| Connecteur | Reçoit |
|---|---|
| **Slack / Mattermost** | Un message dans le canal d'un webhook entrant |
| **Microsoft Teams** | Une carte dans le canal d'un workflow |
| **Webhook** | Un document JSON, pour votre propre outil |

## Connexion

1. Créez le webhook du canal et copiez son adresse :
    - Slack ou Mattermost : un **webhook entrant** ;
    - Teams : dans l'application **Workflows**, un workflow qui publie dans un canal **à la réception
      d'une requête de webhook**, ouvert à toute personne qui a son adresse.
2. Dans la page **Connecteurs**, ouvrez les paramètres du connecteur et collez-la dans **URL**.
3. Choisissez le **Niveau minimal envoyé** : **Urgent** (par défaut), **Avertissements et
   au-dessus** ou **Tout**.
4. Cliquez sur **Envoyer un message de test**, enregistrez, puis activez le connecteur.

L'adresse d'un webhook est un **secret** : quiconque la possède peut écrire dans le canal. Elle n'est
jamais réaffichée (`***`).

| Niveau | Exemples |
|---|---|
| **Urgent** | Nouvelles vulnérabilités critiques, mise à jour de sécurité de Security Review, mise à jour OSV échouée |
| **Avertissements et au-dessus** | Jetons bientôt expirés, findings qu'un connecteur n'a pas pu envoyer |
| **Tout** | Nouvelle version, propositions des agents en attente de décision |

## Un canal pour un projet

Par défaut, chaque message va au webhook de la connexion. Dans l'onglet **Projets**, donnez à un
projet son propre webhook : ses nouvelles vulnérabilités critiques vont dans ce canal à la place.

## Ce que dit un message

```text
🚨 New critical vulnerabilities in shop-api: 2
Open Security Review
```

Un message contient ce qui s'est passé, un nombre, les noms des projets et un lien. Il ne nomme
jamais une vulnérabilité et ne cite jamais de code : connectez-vous pour lire les détails. Les
messages sont en anglais.

Chaque notification est envoyée **une seule fois**, en quelques minutes. Elle n'est renvoyée que si
le problème revient après avoir été réglé.

## Si un message ne part pas

La carte du connecteur affiche la raison, et la cloche prévient les administrateurs. Le serveur
Controller réessaie quelques fois ; enregistrer la connexion ou une destination relance l'envoi
aussitôt.

La signature du document JSON, les variables et les limites sont dans
[Connecteurs en détail](../../advanced/connectors.md#notifications).
