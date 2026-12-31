# Projets

Un **projet** regroupe tout ce qui concerne une application, en général un dépôt : ses
rapports, ses findings, sa tendance, sa gate, et qui peut le lire ou le trier. Chaque revue est
enregistrée dans un projet.

Cette page montre les tâches du quotidien. Les règles détaillées sont dans
[Projets en détail](../advanced/projects.md), l'API REST dans
[Contrôle d'accès par l'API REST](../advanced/access-control-api.md#projets).

## Nom d'un projet

Le nom est **normalisé** : `Mobile App`, `mobile_app` et
`git@github.com:acme/mobile-app.git` donnent tous `mobile-app`. Les membres d'une équipe
atteignent ainsi le même projet quelle que soit leur saisie
([règles](../advanced/projects.md#normalisation-du-nom)).

## Comment un projet apparaît

| Moyen | Qui | Résultat |
|---|---|---|
| Bouton **Nouveau projet** de la page **Projets** | Une personne qui a `projects.create` | Créé aussitôt ([création d'un projet](#creation-dun-projet)) |
| L'agent d'un développeur le demande avant une revue | Un développeur avec un [jeton MCP personnel](tokens.md#jetons-mcp-et-ci-personnels) | Créé aussitôt, ou en attente dans **Projets en attente** |
| Premier rapport enregistré pour lui | Un jeton qui l'atteint (pipeline, jeton pour **Tous les projets**) | Le projet apparaît avec ce rapport |

La demande de l'agent crée le projet aussitôt quand le développeur peut créer des projets. Le
développeur le lit alors. Sinon, un administrateur la valide
([enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)).

Un projet sans rapport affiche **Aucun rapport** jusqu'à sa première revue.

Quand des demandes attendent une décision, l'entrée **Projets** du menu affiche leur nombre,
pour les utilisateurs qui peuvent les valider (`projects.create`).

![La page Projets avec un projet demandé par l'agent d'un développeur](../assets/screenshots/projects-pending.png)

## Membres

Les **membres** d'un projet sont les comptes qui peuvent l'utiliser. Chacun y a ses propres
droits : lecture, écriture, triage.

Pour les gérer (permission `users.manage`) :

1. Ouvrez le projet et dépliez la section **Membres** en bas de la page. Le bouton en forme de
   personnes de sa ligne sur la page **Projets** l'ouvre aussi.
2. Tapez un nom et choisissez le compte dans la liste. Il est ajouté avec la lecture.
3. Choisissez ses droits. Cochez **Écrire les rapports** si son agent enregistre des revues.

Chaque changement est enregistré aussitôt. Retirez un membre depuis la même liste.

Vous pouvez aussi donner un projet depuis **Utilisateurs**
([rôles et projets d'un compte](access-control.md#roles-et-projets-dun-compte)), ou valider la
**Demande d'accès** déposée par un agent dans **Projets**.

Le créateur d'un projet, ou le développeur dont la demande a été validée, en reçoit la lecture
et l'écriture, jamais le tri.

Les comptes qui ont tous les projets sont listés à part, sous **Hérite de "Tous les projets"**.
Cette liste est en lecture seule : modifiez leurs droits dans **Utilisateurs** ou dans la
[correspondance OIDC](sso.md#correspondances-oidc).

![Les membres d'un projet](../assets/screenshots/project-members.png)

## Gate d'un projet

La [gate](../review/gate.md) indique si le projet laisse passer ou bloque un pipeline.

- Sur la page **Projets**, la colonne **Gate** montre l'état et le nombre de findings
  bloquants. Elle se trie et se filtre.
- Sur la page d'un projet, la carte **Gate de sécurité** nomme la politique qui la juge et
  liste chaque règle enfreinte par les findings ouverts.
- Un point vert (réussie) ou rouge (bloquée) à côté du nom du projet rappelle l'état.

C'est la gate qu'obtient le pipeline sans `--fail-on`.

Une règle peut être : un seuil de sévérité, trop de findings ouverts, un délai de correction
dépassé, ou une catégorie, CWE ou règle bloquée. Le seuil de sévérité correspond aux
[findings à corriger](../review/policies.md#findings-a-corriger) de la politique, quel que soit
leur âge. Sans politique, réglez-le dans la carte **Findings à corriger sans politique** de la
page **Politiques de sécurité**.

## Référentiels de sécurité

Le bouton **Référentiels de sécurité** d'une page de projet montre où en est sa
[branche par défaut](#branche-par-defaut), un onglet par référentiel :

- **OWASP Top 10:2025** : les dix catégories ;
- **CRA (annexe I, partie I)** : les exigences du Cyber Resilience Act sur le produit, points
  2 a) à m).

Chaque exigence affiche ses findings ouverts, la pire sévérité, les CWE fréquentes, les risques
acceptés et un état. Cliquez sur une CWE pour lister ses findings, sur toutes les branches.

| État | Signification |
|---|---|
| **Findings ouverts** | Au moins un finding ouvert enfreint l'exigence |
| **Contrôlé, rien d'ouvert** | Aucun finding ouvert, et la dernière revue complète a jugé tous les points de checklist liés |
| **Contrôlé en partie** | Aucun finding ouvert, mais certains points n'ont pas été couverts ou vérifiés |
| **Non contrôlé** | Rien ne l'a contrôlée : lancez une [revue complète du code](#revue-complete-du-code) |
| **À évaluer à la main** | Une revue de code ne peut pas la juger (mises à jour de sécurité, suppression des données par l'utilisateur...) |

Classement des findings et scans comptant comme contrôles :
[Référentiels de sécurité en détail](../advanced/projects.md#referentiels-de-securite-classement).

!!! warning "Pas une preuve de conformité"
    La page guide les revues. Elle ne certifie rien : une exigence sans finding ouvert n'est pas
    forcément respectée. Le CRA porte aussi sur l'analyse de risques, la documentation et la
    gestion des vulnérabilités.

### Risque estimé

Le haut de la page note l'application de **Faible** à **Critique** :

- **risque brut** : son exposition, multipliée par ce que coûterait une compromission ;
- **risque résiduel** : le même, réduit seulement par ce qui est démontré.

Pour réduire le risque résiduel :

1. Gardez une revue complète du code et un scan des dépendances récents.
2. Corrigez les findings critiques et élevés.
3. Confirmez l'authentification et le WAF sur la [carte d'identité](#carte-didentite).

Accepter un finding ne réduit pas le risque. **Non évaluable** signifie qu'une valeur reste à
confirmer sur la carte : la page indique laquelle.

L'estimation ne change ni la gate ni les findings, et ne remplace pas une analyse de risques.
Conditions exactes : [calcul du risque](../advanced/projects.md#calcul-du-risque).

### Rapport PDF pour un auditeur externe

Pour remettre un rapport daté à un auditeur :

1. Cliquez sur **Rapport PDF** en haut de la page **Référentiels de sécurité**.
2. Saisissez, si vous le souhaitez, le destinataire et l'auteur.
3. Ne cochez la liste des findings et des risques acceptés, ou les URL de l'application, qu'au
   besoin.

Le rapport est rédigé dans la langue de l'interface. Votre navigateur le construit : rien n'est
envoyé ailleurs ni conservé par le serveur Controller.

!!! warning "Relisez avant d'envoyer"
    Lisez d'abord les titres des findings : ils peuvent décrire une faille encore ouverte. Le
    fichier n'est ni signé ni chiffré : envoyez-le par un canal qui le protège.

Contenu du rapport : [rapport PDF en détail](../advanced/projects.md#contenu-du-rapport-pdf).

## Politique de sécurité

Pour choisir la [politique de sécurité](../review/policies.md) d'un projet (permission
`policies.manage`) :

1. Ouvrez la page du projet et dépliez la carte **Politique de sécurité**.
2. Choisissez la politique dans la liste. La gate l'applique alors.

Sans politique affectée, le projet suit la politique par défaut, s'il y en a une. La carte liste
les règles, dont les **Findings à corriger**, qui bloquent aussi la gate.

Pour changer des règles sur ce seul projet, cliquez sur **Surcharger pour ce projet**. Les
règles modifiées affichent **Surchargée** ; la politique et ses autres projets gardent les
leurs. **Revenir à la politique** supprime les changements, comme le choix d'une autre
politique.

## Création d'un projet

Avec `projects.create`, cliquez sur **Nouveau projet** sur la page **Projets**. Le projet est
ajouté à vos projets avec sa lecture et son écriture, pour que votre agent y enregistre ses
revues.

## Renommage d'un projet

Avec `projects.delete`, cliquez sur le crayon de sa ligne sur la page **Projets**. Le nouveau
nom ne doit pas être déjà utilisé.

Rapports, findings et leur triage, membres, correspondances OIDC, jetons et destinations des
connecteurs suivent le nouveau nom.

!!! warning "Mettez à jour vos pipelines et agents"
    Ils doivent utiliser le nouveau nom : les jetons n'atteignent plus l'ancien.

Détails : [renommage](../advanced/projects.md#renommage-et-suppression).

## Suppression d'un projet

Avec `projects.delete`, cliquez sur la corbeille de sa ligne sur la page **Projets** et
confirmez.

La suppression est **irréversible**. Elle retire :

- ses rapports, findings et commentaires ;
- le projet des utilisateurs et des correspondances OIDC ;
- le projet des jetons.

Un jeton qui n'atteignait que ce projet est **révoqué** : le pipeline qui l'utilisait s'arrête.
Le journal d'audit conserve les événements du projet.

## Rejoindre un projet

L'agent d'un développeur peut demander à rejoindre un projet existant. La demande attend dans
**Projets en attente** sur la page **Projets**.

Pour la valider, il faut `projects.create` et `users.manage`. Avec `users.manage` seule, vous
pouvez aussi donner le projet depuis les [membres](#membres).

Avec `projects.autojoin`, un développeur **rejoint aussitôt le projet**, sans demande, avec la
lecture et l'écriture mais jamais le tri.
[Quand une demande reste nécessaire](../advanced/projects.md#adhesion-et-adhesion-automatique).

## Blocage de l'adhésion automatique

Pour un projet sensible, cliquez sur le cadenas de sa ligne sur la page **Projets** (permission
`users.manage`). Les développeurs déposent alors une demande qui attend une validation.

Le projet affiche **Adhésion automatique bloquée**. Le cadenas ouvert l'autorise de nouveau. Les
personnes déjà arrivées gardent leur accès : retirez-les des [membres](#membres) au besoin.

## Carte d'identité

La **Carte d’identité** dit ce qu'est l'application et comment on y accède : description, type,
**exposition**, URL, authentification, données sensibles et protections (WAF, CDN, passerelle
d'API).

**L'agent la remplit, vous la confirmez.** Pour confirmer (permission `findings.triage`) :

1. Ouvrez la page du projet et dépliez la carte. Elle est déjà dépliée quand quelque chose
   attend.
2. Corrigez ce qui est faux. Ajoutez la **référence interne** et la **criticité métier**, que
   seule une personne peut donner.
3. Cliquez sur **Confirmer la carte**.

Une valeur confirmée l'emporte : l'agent ne la modifie jamais. Un champ laissé vide n'est pas
confirmé. **Aucune** signifie que vous avez vérifié et qu'il n'y en a pas.

**À confirmer** marque les valeurs qui ne viennent encore que de l'agent. La page **Projets**
les signale par une icône de carte.

Un projet **exposé sur Internet** reçoit un badge et un filtre sur la page **Projets**, et la
carte donne des recommandations WAF. Règles des champs et garde-fous :
[règles de la carte d'identité](../advanced/projects.md#regles-de-la-carte-didentite).

### Recommandations WAF

Pour une API ou une application web exposée sur Internet, la carte liste ce qu'il faut placer
devant : WAF, limites de trafic, protection des routes d'administration... Elle nomme aussi les
familles de l'[OWASP Core Rule Set](https://coreruleset.org/) qui filtrent les **findings
ouverts**.

Sans **WAF** coché, la carte en recommande fortement un. **Un WAF ne corrige rien** : findings et
gate ne changent pas. Les dépendances vulnérables sont à mettre à jour.

## Revue complète du code

La page du projet affiche la **Dernière revue complète**, l'**Intervalle appliqué** avec la
prochaine date, et la [branche par défaut](#branche-par-defaut).

Pour demander une revue de tout le dépôt (après un incident ou une nouvelle règle, par
exemple) :

1. Cliquez sur le **drapeau** à côté de ces valeurs, ou à côté d'**Actualiser** (permission
   `findings.triage`).
2. L'agent est prévenu à sa prochaine revue et la propose au développeur.
3. Pour annuler, cliquez de nouveau sur le drapeau.

**Attendue** s'affiche quand la revue périodique est en retard, et la page **Projets** montre une
horloge. La périodicité vient de la
[politique de sécurité](../review/policies.md#revue-complete-periodique) ;
[surchargez la politique](#politique-de-securite) pour la changer sur un projet.

La demande est un rappel : la [gate](../review/gate.md) n'en dépend pas. Ce qui compte comme
revue complète : [revue complète en détail](../advanced/projects.md#regles-de-la-revue-complete).

### Branche par défaut

La branche par défaut est celle du dépôt. L'agent MCP la signale au début de chaque revue ; la
[carte d'identité](#carte-didentite) l'affiche.

Pour fixer une autre branche (permission `findings.triage`), saisissez-la sur la carte et
cliquez sur **Fixer**. L'agent ne la modifie alors plus. Libérez-la d'abord pour en fixer une
autre.

Sur un projet qu'aucun agent ne relit, par exemple seulement scanné en CI/CD, fixez-la
vous-même. [Fonctionnement](../advanced/projects.md#regles-de-la-branche-par-defaut).

## Points d'attention

- **Une demande en attente expire** après 7 jours par défaut : l'agent doit la refaire.
- **Valider une demande d'accès** à un projet existant demande aussi `users.manage`.
- **Supprimer un projet révoque ses jetons dédiés** : prévenez les équipes qui les utilisent.
- **`projects.autojoin` ouvre tous les projets non bloqués** et révèle quels projets existent :
  bloquez les projets sensibles.
- **Un nom est normalisé** : `My.App` et `my-app` sont le même projet.
