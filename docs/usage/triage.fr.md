# Triage des findings

Trier un finding, c'est décider de son sort. La décision est toujours prise par une
**personne** connectée à l'interface web : un agent peut seulement proposer un statut, jamais
l'appliquer.

Pour utiliser l'API REST, voir [Triage par l'API REST](../advanced/reports/triage-api.md).

| Statut | Signification | Ce qui est demandé | Expire |
|---|---|---|---|
| **Ouvert** | À traiter | Rien | — |
| **Corrigé** | Le code a été corrigé | Rien | — |
| **Risque accepté** | Le problème est connu et toléré | Un **Motif** et une **Date d'expiration** (90 jours par défaut), ou **Sans expiration** | Oui, à sa date |
| **Faux positif** | Le code n'est pas vulnérable | Un **Motif** facultatif | Jamais |

À savoir :

- **Un agent peut faire une proposition** : elle s'affiche sur le finding dans un encadré
  distinct, avec son auteur, sa date et son motif. La proposition vient d'un agent qui a lu le
  code : vérifiez-la avant de l'appliquer.
    - Un [commentaire `secreview:ignore`](../review/rules.md#effet-sur-un-finding-deja-enregistre)
      motivé crée aussi une proposition, signée `secreview:ignore`.
    - **Appliquer** reprend la proposition (le formulaire s'ouvre pour une acceptation ou un faux
      positif).
    - **Rejeter** supprime la proposition.
    - Sur la page **Findings**, la vue **Propositions** liste les findings qui attendent cette
      vérification.
- **Les findings peu graves** (`low` par défaut) s'acceptent par une simple
  validation, sans motif ni date.
- **Un finding `info` est une observation, pas un risque** : il ne peut pas être accepté.
  Marquez-le **Lu** (`acknowledged`, sans motif ni date, conservé dans les rapports suivants
  tant qu'il reste `info`), **Corrigé** ou **Faux positif**, ou relevez d'abord sa sévérité (il
  s'accepte ensuite comme tout risque ; une observation lue relevée en risque redevient
  ouverte). Seul un finding `info` peut être marqué **Lu** ; d'ici là, un finding `info` ouvert s'affiche
  **Non lu**, et les listes de findings ne l'affichent pas par défaut : choisissez **Non lu**
  dans le filtre de statut pour le voir. Les compteurs des projets, la posture, le badge **Findings** et
  les métriques comptent à part les findings `info` ouverts, comme des observations : ce ne
  sont pas des findings ouverts.
- **Une acceptation expirée compte de nouveau comme ouverte** partout : listes, posture,
  [gate](../review/gate.md), SARIF, tendance. La carte indique que la décision a expiré.
- La personne qui décide est enregistrée comme **approbateur**, et chaque décision est inscrite
  au [journal d'audit](audit-metrics.md). Toute décision supprime la proposition en
  attente.
- Un trieur peut aussi envoyer un finding vers Jira ou ServiceNow quand son projet a une
  destination ([connecteurs](connectors/index.md#envoi-dun-finding)).

![Un finding avec la proposition d'un agent, à appliquer ou à rejeter](../assets/screenshots/triage-proposal.png)

![Accepter un risque : motif et date d'expiration](../assets/screenshots/triage-acceptance.png)

## Ouvrir un finding directement

Un finding a sa propre adresse, `/ui/findings/<id>` (la page **Finding**, avec les actions de
triage habituelles). Elle exige `reports.read` ; un finding inconnu et un finding hors de vos projets
donnent le même message, l'adresse ne révèle donc rien. Si vous n'êtes pas connecté, vous revenez à
l'adresse après la connexion. Les [éditeurs](../getting-started/ide.md) et les liens des rapports
l'utilisent.

## La page Findings

La page a quatre vues, pour un projet ou pour tous les projets que vous lisez. Chaque onglet
affiche son nombre :

| Vue | Contenu |
|---|---|
| **Code** | Les findings ouverts du code, du plus grave au moins grave, acceptations expirées comprises ; le filtre de statut montre les décisions passées |
| **Dépendances (SCA)** | Les [vulnérabilités des dépendances](#code-et-dependances) ouvertes, que la première vue ne liste pas |
| **Propositions** | Les findings dont un agent, ou un commentaire `secreview:ignore`, propose un statut, quel que soit leur statut actuel ; un filtre garde un type de proposition (**Corrigé**, **Faux positif**...) |
| **Risques acceptés** | Les [acceptations de risque](#acceptations-de-risque), de l'expiration la plus proche à la plus lointaine |

Un finding tient sur une ligne, avec ses détails et les actions de triage dessous. Ils sont
dépliés pour les findings du code et repliés pour les dépendances : cliquez sur la ligne pour les
replier ou les déplier ; le bouton de l'en-tête de la dernière colonne le fait pour tous.
Cliquez sur un en-tête de colonne pour trier toute la liste, y compris les findings pas encore
chargés. Le filtre **Projet** est conservé d'une vue à l'autre. Un lien ouvre une vue avec
`?view=dependencies`, `?view=proposals` ou `?view=acceptances`.

La page s'utilise entièrement au clavier :

| Touche | Effet |
|---|---|
| Haut, Bas | Ligne précédente ou suivante, aussi depuis le champ de recherche pour la première ; Haut, depuis la première ligne, va sur l'onglet ouvert |
| Entrée | Replier ou déplier la ligne |
| Espace | Cocher ou décocher la ligne, pour une décision sur [plusieurs findings](#plusieurs-findings-a-la-fois) ; cocher une ligne la replie et la décocher la déplie, à la souris aussi, et la case de l'en-tête fait de même pour toutes les lignes |
| Droite, Gauche | Sur une ligne, aller à **Relever la criticité** de son finding (déplié si besoin), puis à son statut, et en revenir |
| Droite, Gauche | Sur un onglet, ouvrir la vue suivante ou précédente (pas pendant la rédaction d'un texte) |
| Retour arrière | Revenir au projet |

## Plusieurs findings à la fois

Sur la page **Findings**, un trieur coche les findings à traiter (la case de l'en-tête coche tous
les findings affichés), choisit un **Nouveau statut** puis clique sur
**Appliquer à N finding(s)**. La barre demande ce que demande une décision unique : un
**Motif** et une **Date d'expiration** pour accepter un risque quand l'un des findings les
exige, un **Motif** facultatif pour un faux positif. Elle refuse d'accepter une sélection qui
contient un finding `info`, et de marquer **Lu** une sélection qui contient un risque. La décision est enregistrée pour tous les
findings ou pour aucun : si un finding est refusé, rien ne change et le message le désigne.
Chaque finding a sa propre entrée au journal d'audit.

## Code et dépendances

L'onglet **Dépendances (SCA)** de la page **Findings** ne liste que les vulnérabilités des
dépendances. **Code** ne liste que les findings du code ; quand une recherche ou un filtre
correspond aussi à des findings de l'autre onglet, un lien les ouvre. Dans **Propositions**, le
filtre de type propose les deux, chacun avec le nombre de findings qui répondent aux autres filtres. **Dépendances (SCA)** liste
les findings de catégorie `dependency` (l'[analyse des dépendances](../review/analysis/dependencies.md)
et les revues de dépendances), corrigés en mettant un paquet à jour ; **Code** liste tous les
autres findings, corrigés dans le code. Le gate suit la même séparation pour les
[règles d'une politique](../review/gate.md). Un lien ouvre un onglet avec
`?dimension=code` ou `?dimension=dependencies`.

## Finding signalé de nouveau

Quand un rapport ultérieur signale de nouveau le même problème (même projet, règle, fichier et
titre, quelle que soit la ligne), il n'ajoute pas un second finding à revoir : la nouvelle
occurrence **remplace** la précédente. Le système détecte les doublons. Un finding de dépendance
est reconnu à son avis (ou à sa règle d'hygiène et au nom de son fichier), quel que soit son
titre : une revue et un scan des dépendances signalent une seule fois un paquet vulnérable.

- Une **acceptation** ou un **faux positif** encore valide est repris, avec son motif, son
  approbateur et sa date d'expiration, de même que les commentaires et une criticité relevée.
  Ni la gate ni `scan-codebase` et `scan-deps` ne bloquent de nouveau ; le finding n'est compté ni
  dans le niveau de risque ni dans les totaux du nouveau rapport.
- Un finding **corrigé** qui revient est de nouveau **ouvert**.
- Une revue (agent) qui signale le problème avec une **sévérité plus faible** ne la baisse pas :
  le finding garde la sévérité de son rapport précédent, et la gate continue de bloquer. Seul un
  nouveau scan du serveur Controller (code ou dépendances) suit ses règles, plus bas ou non. Pour
  clore un risque, une personne l'accepte.
- L'occurrence précédente reste dans son ancien rapport, marquée **Signalé de nouveau : voir le
  finding FN**, et ne peut plus être triée.
- Les listes, compteurs, gate et tendance ne comptent que la dernière occurrence ; le délai de
  correction part de la première.
- Un finding qu'un rapport ultérieur ne signale plus n'est **pas** fermé : la revue d'un diff ne
  voit pas tout le code. Marquez-le **Corrigé** vous-même.

## Criticité d'un finding

Un analyste peut **relever** la criticité donnée par un rapport, par exemple quand le code est
exposé à Internet ou manipule des données sensibles.
Le bouton **Relever la criticité**, en haut de la carte, demande la **Nouvelle criticité** et
une **Justification**. La criticité relevée compte partout, et le niveau de risque du rapport
monte avec elle.

Une criticité ne descend jamais sous celle du rapport : l'analyste peut seulement y revenir pour
annuler la hausse. Pour clore un finding jugé moins grave, acceptez le risque.

## Acceptations de risque

La vue **Risques acceptés** de la page **Findings** liste les risques acceptés, y compris expirés,
de l'expiration la plus proche à la plus lointaine : c'est là qu'on les renouvelle, avant ou après
leur fin. Une acceptation qui expire dans les 14 jours affiche **Expire bientôt**. L'onglet
compte les acceptations qui ont une date d'expiration, dans la couleur de la plus proche : gris
au-delà de 14 jours, jaune dans les 14 jours, rouge une fois expirée. Un sablier, dans la barre
latérale, compte celles expirées ou bientôt expirées, dans les mêmes couleurs. La liste s'ouvre sur les
acceptations qui ont une date d'expiration ; **Tout afficher**, au-dessus du tableau, ou le filtre
**Date d'expiration** montre les autres. Les filtres de projet, de date d'expiration, d'état et de
sévérité et la recherche portent sur toutes les acceptations.

- **Commentaires** : l'historique de l'acceptation, du plus ancien au plus récent. Le motif est
  le premier commentaire. Un commentaire **ne peut être ni modifié ni supprimé**, et reste
  attaché au finding même quand l'acceptation est supprimée.
- **Changer la date d'expiration** renouvelle l'acceptation avec le même motif ; vous en devenez
  l'approbateur.
- **Supprimer l'acceptation** rouvre le finding.

## Ce qui expire et ce qui est supprimé

| Quoi | Comportement |
|---|---|
| Acceptation de risque | Prend fin à sa date d'expiration (un an au plus) : le finding compte de nouveau comme ouvert, jusqu'à son renouvellement |
| Faux positif, acceptation **Sans expiration** | N'expirent jamais : ils durent jusqu'à ce que quelqu'un rouvre le finding |
| Proposition d'un agent ou d'un commentaire | Supprimée par toute décision sur le finding, ou par **Rejeter** |
| Occurrence précédente d'un finding signalé de nouveau | Conservée dans son rapport, mais plus comptée |
| Rapport sans findings | Supprimé après 90 jours par défaut, sauf le dernier rapport de chaque projet ([conservation](../advanced/database.md#conservation-des-rapports-sans-findings)) |
| Rapport avec findings, commentaires | Jamais supprimés automatiquement, quel que soit le statut des findings |
| Journal d'audit | Événements conservés un an par défaut ([conservation](audit-metrics.md#conservation)) |

Les durées ci-dessus sont celles par défaut : un administrateur peut les changer
([configuration](../reference/configuration.md)).
