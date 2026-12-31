# Projets

Un **projet** regroupe tout ce qui concerne une application, en général un dépôt : ses rapports,
ses findings, sa tendance et sa gate, et qui peut le lire ou le trier. Chaque revue est
enregistrée dans un projet.

L'API REST et les règles détaillées sont dans
[Contrôle d'accès par l'API REST](../advanced/access-control-api.md#projets).

## Nom d'un projet

Le nom est **normalisé** : minuscules, dernier segment d'une URL de dépôt, et un seul `-` entre
les mots. `Mobile App`, `mobile_app` et `git@github.com:acme/mobile-app.git` donnent tous le
projet `mobile-app`, pour que les membres d'une équipe atteignent le même projet quelle que soit
leur saisie (voir [nom du projet](../reference/prompts-tools.md#nom-du-projet)).

## Comment un projet apparaît

| Moyen | Qui | Résultat |
|---|---|---|
| Bouton **Nouveau projet** de la page **Projets** | Une personne qui a `projects.create` | Créé aussitôt ([création d'un projet](#creation-dun-projet)) |
| L'agent d'un développeur le demande avant une revue | Un développeur avec un [jeton MCP personnel](tokens.md#jetons-mcp-et-ci-personnels) | Créé aussitôt, lu par le développeur, s'il peut créer des projets (même si son jeton atteint déjà tous les projets) ; sinon listé dans **Projets en attente**, à valider ([enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)) |
| Premier rapport enregistré pour lui | Un jeton qui l'atteint (pipeline, jeton pour **Tous les projets**) | Le projet apparaît avec son premier rapport |

Un projet créé sans rapport affiche **Aucun rapport** jusqu'à sa première revue.

Tant que des demandes attendent une décision, l'entrée **Projets** du menu affiche leur nombre
dans un badge, pour les utilisateurs qui peuvent les valider (`projects.create`).

![La page Projets avec un projet demandé par l'agent d'un développeur](../assets/screenshots/projects-pending.png)

## Membres

Les **membres** d'un projet sont les comptes qui l'ont dans leurs projets, chacun avec ses droits
par projet ici (lecture, écriture, triage). Son créateur, ou le développeur dont la demande a été
validée, en reçoit la lecture et l'écriture (`reports.read` et `reports.write`), jamais le tri.

Une personne dotée de `users.manage` voit la section **Membres** en bas de la page du projet (repliée : cliquez sur son en-tête pour la déplier),
qu'ouvre aussi le bouton en forme de personnes de sa ligne sur la page **Projets** :
tapez un nom et choisissez le compte dans la liste proposée pour l'ajouter (avec la lecture), choisissez les droits de
chaque membre (**Écrire les rapports** pour ceux dont l'agent enregistre des revues) ou retirez-le : chaque changement est enregistré aussitôt. Les mêmes projets se donnent dans
**Utilisateurs** ([rôles et projets d'un compte](access-control.md#roles-et-projets-dun-compte)),
ou en validant la **Demande d'accès** déposée par un agent dans **Projets**. Les comptes qui ont
tous les projets, eux-mêmes ou par une [correspondance OIDC](sso.md#correspondances-oidc), sont
listés à part, sous **Hérite de "Tous les projets"**, en lecture seule : modifiez leurs
droits dans **Utilisateurs** ou dans la correspondance.

![Les membres d'un projet](../assets/screenshots/project-members.png)

## Gate d'un projet

La colonne **Gate** de la page **Projets** indique si la [gate](../review/gate.md) de chaque
projet est réussie ou bloquée, avec le nombre de findings bloquants ; elle se trie et se filtre.
Sur la page d'un projet, la carte **Gate de sécurité** montre l'état, nomme la politique qui la juge (sans politique : la
sévérité à partir de laquelle elle bloque, choisie dans la carte **Findings à corriger sans
politique** de la page **Politiques de sécurité**) et liste
chaque règle enfreinte par ses findings ouverts (seuil de sévérité, fixé par les
[findings à corriger](../review/policies.md#findings-a-corriger) de la politique quel que soit leur âge, trop de findings ouverts, délai de correction
dépassé, catégorie, CWE ou règle bloquée) ;
un point vert (réussie) ou rouge (bloquée) à côté du nom du projet le rappelle. C'est la gate
qu'obtient le pipeline sans `--fail-on`.

## Référentiels de sécurité

Le bouton **Référentiels de sécurité** de la page d'un projet ouvre une page qui résume sa
[branche par défaut](#branche-par-defaut) face à un référentiel, un par onglet :

- **OWASP Top 10:2025** : les dix catégories, avec les CWE que l'OWASP rattache à chacune ;
- **CRA (annexe I, partie I)** : les exigences essentielles du Cyber Resilience Act (règlement (UE)
  2024/2847) sur les propriétés du produit, points 2 a) à m). Le règlement ne rattache aucune CWE :
  la correspondance est une interprétation de Security Review. La partie II (gestion des
  vulnérabilités : SBOM, politique de divulgation...) concerne l'organisation et n'est pas affichée.

Chaque exigence affiche ses findings ouverts (sans les observations `info`), avec la pire sévérité et
les CWE les plus fréquentes (un clic liste les findings de cette CWE, sur toutes les branches), les
risques acceptés, et son état :

| État | Signification |
|---|---|
| **Findings ouverts** | Au moins un finding ouvert enfreint l'exigence |
| **Contrôlé, rien d'ouvert** | Aucun finding ouvert, et la dernière revue complète a jugé tous les points de checklist liés à l'exigence |
| **Contrôlé en partie** | Aucun finding ouvert, mais certains de ces points n'ont pas été couverts ou n'ont pas pu être vérifiés |
| **Non contrôlé** | Aucun finding ouvert, mais rien n'a contrôlé l'exigence : lancez une [revue complète du code](#revue-complete-du-code) |
| **À évaluer à la main** | Une revue de code ne peut pas la juger (mises à jour de sécurité, suppression des données par l'utilisateur...) |

Classement d'un finding :

- sa CWE décide ; sans CWE connue du référentiel, c'est son étiquette OWASP (`A03:2021` compte dans
  la catégorie correspondante de 2025) ;
- une dépendance vulnérable compte dans **A03** et dans l'exigence **a** du CRA, quelle que soit sa CWE ;
- tout finding ouvert compte dans l'exigence **a** du CRA (aucune vulnérabilité exploitable
  connue), et un finding peut compter dans plusieurs exigences ;
- les findings ouverts qui ne correspondent à aucune catégorie, comme un déni de service (CWE-400)
  pour l'OWASP Top 10, sont comptés sous le tableau.

Seuls la dernière [revue complète](#revue-complete-du-code) de la branche par défaut liée à son scan de
code, et les scans de dépendances, comptent comme contrôles : la revue d'un diff ne dit rien du reste du
code. Tant que la branche par défaut est inconnue, toutes les branches comptent.

!!! warning "Pas une preuve de conformité"
    La page guide les revues. Elle ne certifie rien : une exigence sans finding ouvert n'est pas
    forcément respectée, et le CRA porte aussi sur l'analyse de risques, la documentation et la
    gestion des vulnérabilités.

### Risque estimé

Le haut de la page estime deux risques de l'application, de **Faible** à **Critique** :

- le **risque brut** : l'exposition de l'application multipliée par l'impact d'une compromission, sans tenir
  compte de ce qui la protège. L'impact est le pire entre les données sensibles et la criticité métier de la
  [carte d'identité](#carte-didentite) ;
- le **risque résiduel** : le risque brut, réduit seulement par ce qui est démontré.

| Réduction | Quand tout ceci est démontré |
|---|---|
| Un niveau | Une revue complète du code de moins de 180 jours qui a jugé au moins 80 % de ses points de checklist, un scan des dépendances de moins de 180 jours qui a comparé tous les fichiers aux avis, et aucun finding critique ou élevé |
| Un niveau de plus | En plus, une authentification et, sur Internet, un WAF, confirmés par une personne sur la carte d'identité |

Sans ces preuves, le risque résiduel est égal au risque brut. Un risque accepté compte toujours : accepter un
finding ne le supprime pas.

**Un agent ne fait jamais paraître une application plus sûre.** Une valeur qu'il est seul à signaler ne compte
que si c'est la pire, comme une exposition sur Internet. La page affiche **Non évaluable** et nomme les champs
à confirmer sur la carte tant que l'exposition, les données sensibles ou la criticité métier est inconnue.

L'estimation ne change ni la gate ni les findings. Elle ne remplace pas une analyse de risques.

### Rapport PDF pour un auditeur externe

**Rapport PDF**, en haut de la page, crée un rapport daté sur les deux référentiels, dans la langue de
l'interface : identité du code examiné (branche, commit de la dernière revue complète, dates),
synthèse, [carte d'identité](#carte-didentite) de l'application avec l'origine de chaque valeur (confirmée
par une personne, ou signalée par l'agent), [risque estimé](#risque-estime), périmètre, méthode et limites, résultats par exigence, et points de checklist de la
dernière revue complète avec leur résultat. Le destinataire et l'auteur sont facultatifs.

La liste des findings ouverts et des risques acceptés n'est jointe que si vous cochez la case : titre,
sévérité, CWE, dates et exigences (500 findings au plus, les plus graves d'abord ; les décomptes les
couvrent tous). Le rapport ne contient jamais le code, son emplacement, le motif d'une acceptation ni
le nom de son approbateur. Cette liste est accompagnée de celle des **composants vulnérables** : paquet, version,
CVE (ou identifiant de l'avis), score de base CVSS v3, sévérité, version corrective et état. Le score est celui
de la [base de vulnérabilités](../review/analysis/dependencies.md) : un tiret signifie que l'avis n'a pas de vecteur
CVSS v3, ou qu'il a été importé avant que les scores soient conservés (réimportez-le). Relisez les titres des findings avant d'envoyer le fichier : ils sont
écrits par le relecteur et peuvent décrire une faille encore ouverte. Les URL de la carte d'identité
sont omises elles aussi, sauf si vous cochez **Afficher les URL de l’application**.

Le navigateur crée le fichier à partir de ce que vous pouvez lire : rien n'est envoyé à un autre
service ni conservé par le serveur Controller. Le fichier n'est ni signé ni chiffré : envoyez-le par
un canal qui le protège.

## Politique de sécurité

Une personne avec `policies.manage` affecte une [politique de sécurité](../review/policies.md) au
projet dans la carte **Politique de sécurité** de sa page (repliée par défaut) : sa gate
l'applique alors. La carte liste ses règles, dont les **Findings à corriger**, qui bloquent aussi la gate.
Sans politique affectée, le projet suit la politique par défaut, s'il y en a une.

**Surcharger pour ce projet**, à côté de la liste, ouvre la fenêtre de la politique sur les règles
qui jugent le projet : ce qui y est enregistré juge ce projet seul, la politique et ses autres
projets gardent leurs règles. La carte montre alors les règles surchargées, marquées
**Surchargée** ; **Revenir à la politique** les supprime, comme le choix d'une autre politique
pour le projet.

## Création d'un projet

Si vous avez la permission `projects.create`, le bouton **Nouveau projet** apparaît sur la page
**Projets**. Créer un projet l'ajoute à vos projets avec sa lecture et son écriture : vous le
lisez aussitôt, et votre agent peut y enregistrer ses revues.

## Renommage d'un projet

Avec la permission `projects.delete`, un bouton crayon apparaît sur chaque ligne de la page
**Projets**. Le nouveau nom est normalisé comme tout nom de projet et ne doit pas être déjà
connu, ni donné par une correspondance OIDC. Tout ce qui se rapporte au projet suit le nouveau nom : ses rapports, ses findings **et
leur triage** (un rapport suivant sous le nouveau nom garde les décisions prises), ses membres,
les correspondances OIDC, les jetons et les destinations des connecteurs.

Les pipelines et les agents qui envoient des rapports sous l'ancien nom doivent utiliser le
nouveau : les jetons n'atteignent plus l'ancien nom. Le journal d'audit garde les événements de
l'ancien nom et enregistre `project.renamed`. Un opérateur peut aussi renommer un projet avec
[`security-review-controller project rename`](../reference/cli.md#security-review-controller).

## Suppression d'un projet

Avec la permission `projects.delete`, un bouton corbeille apparaît sur chaque ligne de la page
**Projets**. La suppression est **irréversible** et retire tout ce qui se rapporte au projet :

- ses rapports, findings et commentaires ;
- le projet dans les projets des utilisateurs et des correspondances OIDC (une correspondance qui
  n'a plus de projet est supprimée) ;
- le projet dans les jetons : un jeton qui n'atteignait que ce projet est **révoqué**, et un
  pipeline qui l'utilisait s'arrête.

Le journal d'audit conserve les événements du projet. Une confirmation est demandée au moment
de l'action.

## Rejoindre un projet

L'agent d'un développeur peut demander à rejoindre un projet existant. Sa demande apparaît,
en attente de validation, dans **Projets en attente** sur la page **Projets**.

Une personne dotée des permissions `projects.create` et `users.manage` peut valider cette
demande ; une personne dotée de `users.manage` peut aussi donner le projet à l'utilisateur
([membres](#membres)).

Avec la permission `projects.autojoin`, le développeur **rejoint aussitôt le projet**, sans
demande : la requête de son agent ajoute le projet aux siens avec sa lecture et son écriture, pour
que son agent enregistre sa revue (jamais plus : pas de tri). Un développeur qui lit déjà le
projet sans **Écrire les rapports** dépose une demande à la place : l'adhésion automatique
n'élargit jamais ce qu'un administrateur a donné. Cette permission ne crée pas de nouveau projet : il
faut pour cela `projects.create`.

## Blocage de l'adhésion automatique

Avec la permission `users.manage`, un bouton cadenas apparaît sur chaque ligne de la page
**Projets**, pour les projets que vous lisez : `projects.create` seule ne bloque ni n'autorise
l'adhésion automatique. Il **bloque l'adhésion automatique** au projet : les
titulaires de `projects.autojoin` déposent alors une demande qui attend une validation, comme les
autres. Le projet affiche le badge **Adhésion automatique bloquée** ; le bouton cadenas ouvert
autorise de nouveau l'adhésion automatique. Les utilisateurs qui ont déjà rejoint le projet
gardent leur accès : retirez-les de ses [membres](#membres) si nécessaire.

## Carte d'identité

La **Carte d’identité** d'un projet dit ce qu'est son application et comment on y accède : description, type (API,
application web, bibliothèque...), **exposition** (Internet, partenaires ou VPN, réseau interne, non déployé), URL
ou noms de domaine, authentification, données sensibles et protections en amont (WAF, CDN, passerelle d'API).

**L'agent la remplit, vous la confirmez.** `request_project` la demande dès la première revue, aussitôt le
projet créé ou rejoint. Pendant qu'il relit le code, l'agent MCP lit les manifestes, les routes et
les fichiers de déploiement, et signale ce qu'ils montrent, avec le fichier comme preuve. Il pose au
développeur une question au plus : l'application est-elle accessible depuis Internet, quand rien ne le
montre. La demande est refaite après 180 jours, seulement pour ce que personne n'a confirmé ; l'exposition
est demandée à chaque revue tant qu'elle n'a pas été signalée, même comme inconnue.

La **référence interne** est l'identifiant de l'application dans le référentiel logiciel de votre entreprise
(CMDB, portefeuille applicatif...), par exemple `APP-01234`. Seule une personne la saisit : l'agent ne la
signale pas, on ne la lui demande pas et il ne la reçoit pas. Le rapport PDF l'affiche.

La **criticité métier** (faible, modérée, élevée, critique) dit ce que coûterait à votre entreprise la compromission
ou l'arrêt de l'application. Aucun code ne le montre : seule une personne la saisit, et l'agent ne la reçoit
jamais. Elle sert à [estimer le risque](#risque-estime).

La **description** dit ce que fait l'application et pour qui, en un paragraphe de 500 caractères au plus. L'agent
la propose, vous la corrigez et la confirmez. Comme c'est du texte libre, aucun agent ne la reçoit : elle ne peut
pas transmettre d'instructions d'un agent à un autre. Elle s'affiche sous le nom du projet, en haut de la page, avec
une icône de robot tant que personne ne l'a confirmée, et dans le rapport PDF.

Avec `findings.triage` sur le projet, depuis une session de l'interface web uniquement, dépliez la carte, corrigez
ce qui est faux et choisissez **Confirmer la carte**. Le bouton apparaît dès que vous modifiez un champ, ou
tant que des valeurs de l'agent sont à confirmer. Une valeur confirmée l'emporte : l'agent ne la
modifie jamais, et la carte affiche ce que l'agent signale quand il y a un écart. Un champ laissé vide
n'est pas confirmé. Quand un dépôt contient plusieurs applications, donnez l'exposition la plus large.

La carte contient aussi la [branche par défaut](#branche-par-defaut) du projet, enregistrée à part.

Tant qu'une valeur signalée par l'agent n'est pas confirmée, la carte affiche **À confirmer**, le
champ l'indique en jaune, et la page
**Projets** affiche une icône de carte à côté du nom du projet. Pour une personne avec `findings.triage`, la
carte est déjà dépliée sur la page du projet quand elle a des valeurs à confirmer ou quand la branche par
défaut est inconnue.

**Aucune** indique qu'une personne a vérifié et qu'il n'y en a pas ; elle décoche les autres valeurs. Si rien
n'est coché, la carte affiche **Non renseigné** : le champ n'est pas confirmé, et l'agent est invité à le signaler.

L'en-tête de la carte affiche l'exposition avec son icône, la même que dans la liste, puis une icône par type de **données sensibles** (personnelles,
paiement, santé), que son infobulle nomme.

Un projet **exposé sur Internet** a un badge et un filtre sur la page **Projets**, et son exposition est mise en
évidence dans l'en-tête de la carte. L'agent parcourt alors aussi
la [checklist `internet-exposed`](../review/checklists.md), et la carte donne les recommandations WAF.

- **Un agent ne réduit jamais l'exposition** qu'il a signalée : le code qu'il lit peut être hostile. Seule une
  personne le fait.
- **Les URL ne sont jamais contactées** ni résolues. Elles ne sont visibles que des lecteurs du projet,
  sauf si l'un d'eux les ajoute au [rapport PDF](#rapport-pdf-pour-un-auditeur-externe), et le journal
  d'audit nomme les champs modifiés sans les URL.

### Recommandations WAF

Pour une API ou une application web exposée sur Internet, la carte liste les mesures à prendre devant elle
(WAF, serveur d'origine qui n'accepte que son trafic, limites de débit, routes d'administration...) et les
familles de règles de l'[OWASP Core Rule Set](https://coreruleset.org/) qui filtrent les attaques sur les
**findings ouverts** du code, sur la branche par défaut. L'agent obtient la même chose avec `get_waf_recommendations`.

Tant que **WAF** n'est pas coché dans les protections en amont, la carte recommande fortement d'en mettre un en
œuvre. Une fois coché, la première mesure devient la vérification de son réglage.

**Un WAF ne corrige rien** : il ne change ni le statut ni la sévérité d'un finding, ni le gate. La carte compte
les findings ouverts qu'aucune règle ne filtre, comme un contrôle d'accès manquant. Les dépendances
vulnérables ne sont pas comptées : mettez-les à jour.

## Revue complète du code

Sous le nom d'un projet, sa page affiche la **Dernière revue complète** du dépôt, l'**Intervalle
appliqué** avec la date de la prochaine revue, et la [branche par défaut](#branche-par-defaut).
Le **drapeau** placé devant demande à l'agent MCP une revue de tout le dépôt, pas seulement d'un diff,
par exemple après un incident ou une nouvelle règle. Il est plein tant que la demande est en attente,
avec sa date dans l'infobulle ; cliquez de nouveau dessus pour annuler la demande.
Le même bouton est placé à côté d'**Actualiser**, en haut de la page.

La revue périodique se règle dans la
[politique de sécurité](../review/policies.md#revue-complete-periodique) du projet ;
[surchargez la politique](#politique-de-securite) pour la changer sur ce seul projet. Un intervalle
réglé sur le projet lui-même, par une version antérieure ou par l'[API](../advanced/access-control-api.md#revue-complete-du-code-dun-projet),
s'applique encore quand il est plus court : l'infobulle de l'intervalle indique son origine, et la carte
**Politique de sécurité** a un bouton pour le retirer.

Avec `findings.triage` sur le projet, depuis une session de l'interface web uniquement : un agent
ne se la demande jamais lui-même et ne la retire pas. **Attendue** s'affiche à côté de la dernière revue
dès que la revue périodique est en retard. Un lecteur sans cette permission ne voit le drapeau que
si une demande est en attente. La page **Projets** affiche une icône d'horloge à côté du projet ; son infobulle l'explique.

Au début de sa revue suivante, `request_project` prévient l'agent (`save_security_report` aussi, pour un agent qui n'a pas appelé `request_project`), qui propose au développeur le
prompt `codebase-review` une fois sa tâche terminée, sur la [branche par défaut](#branche-par-defaut). Seule une revue complète passée par le
serveur Controller satisfait la demande : un rapport `codebase-review` lié (`review_group`) au
scan de code de [`scan_codebase`](../review/analysis/scan-codebase.md), lancé après la demande (un rapport qui réutilise le `review_group` d'une revue plus ancienne ne compte pas). C'est un rappel : le
[gate](../review/gate.md) n'en dépend pas. Il n'est pas envoyé quand les postes
[ne peuvent pas exécuter `security-review-ci`](../review/analysis/scan-codebase.md#postes-sans-security-review-ci).

### Branche par défaut

Un projet a une branche par défaut : celle de son dépôt, que l'agent MCP donne à
`request_project` (et non la branche en cours de revue). Elle est enregistrée au premier appel sur
un projet que le jeton atteint, puis mise à jour quand le dépôt la change ; tant que le projet est
seulement demandé, rien n'est enregistré, et le premier appel après la validation l'enregistre. Une
fois connue, seule une revue dont le scan de code (`scan_codebase`, ou
`security-review-ci scan-codebase --branch`) porte sur cette branche satisfait la demande ; d'ici
là, toute branche compte.

La [carte d'identité](#carte-didentite) affiche la branche et indique si l'agent l'a signalée ou si une
personne l'a fixée ; le haut de la page la rappelle. Avec `findings.triage` sur le projet, depuis une session de l'interface web
uniquement, vous pouvez fixer une autre branche, que l'agent ne modifie alors plus, ou la libérer :
la branche est gardée jusqu'à ce que l'agent en signale une autre. La branche s'enregistre
à part avec **Fixer**, et non avec **Confirmer la carte**. Une branche fixée est en lecture seule :
libérez-la d'abord pour en fixer une autre.

## Points d'attention

- **Une demande en attente expire** après 7 jours par défaut : l'agent doit la refaire.
- **Valider une demande d'accès** à un projet existant demande aussi `users.manage` : créer des
  projets ne donne jamais accès aux autres.
- **Supprimer un projet révoque ses jetons dédiés** : prévenez les équipes qui les utilisent.
- **`projects.autojoin` ouvre tous les projets** dont l'adhésion automatique n'est pas bloquée,
  et indique à son titulaire quels projets existent : bloquez l'adhésion automatique des projets
  sensibles.
- **Un nom est normalisé** : `My.App` et `my-app` sont le même projet.
- **Une branche par défaut connue s'applique aussi aux revues passées** : une fois enregistrée,
  une revue complète antérieure d'une autre branche ne compte plus, et une demande qu'elle avait
  satisfaite, ou la revue périodique, peut redevenir due. Jusque-là, les projets existants
  continuent de compter toutes les branches.
- **Seul un agent MCP signale la branche par défaut** (à chaque revue qu'il lance) : fixez-la
  vous-même sur un projet qu'aucun agent ne relit, par exemple un projet seulement scanné en CI/CD.
