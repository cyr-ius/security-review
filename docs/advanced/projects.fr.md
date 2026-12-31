# Projets en détail

Cette page donne les règles des pages [Projets](../usage/projects.md) et
[Activité](../usage/activity.md) : noms, risques, carte d'identité, revues complètes et diagramme
d'activité. Les appels d'API sont dans
[Contrôle d'accès par l'API REST](access-control-api.md#projets).

## Normalisation du nom

Chaque nom est en minuscules, garde le dernier segment d'une URL de dépôt et utilise un seul `-`
entre les mots. Cela s'applique à toute saisie
([nom du projet](../reference/prompts-tools.md#nom-du-projet)).

## Adhésion et adhésion automatique

Le créateur d'un projet, ou le développeur dont la demande a été validée, reçoit
`reports.read` et `reports.write`, jamais plus.

Avec `projects.autojoin`, la demande de l'agent ajoute le projet aux siens avec ces deux mêmes
permissions. Elle ne crée pas de nouveau projet : il faut pour cela `projects.create`.

Un développeur qui lit déjà le projet sans `reports.write` (**Écrire les rapports**) dépose une
demande à la place. L'adhésion automatique n'élargit jamais ce qu'un administrateur a donné.

Bloquer l'adhésion automatique exige `users.manage` et la lecture du projet :
`projects.create` seule ne la bloque ni ne l'autorise.

La demande du développeur crée un projet aussitôt quand il peut créer des projets, même si son
jeton atteint déjà tous les projets.

## Renommage et suppression

Un renommage est refusé quand le nouveau nom est déjà connu, ou donné par une correspondance
OIDC. Les rapports suivants sous le nouveau nom retrouvent les mêmes problèmes et gardent leur
triage.

Le journal d'audit garde les événements de l'ancien nom et enregistre `project.renamed`. Un
opérateur peut aussi renommer avec
[`security-review-controller project rename`](../reference/cli.md#security-review-controller).

À la suppression, une correspondance OIDC qui n'a plus de projet est supprimée. Un jeton qui
n'atteint aucun autre projet est révoqué.

## Référentiels de sécurité : classement

- La CWE d'un finding décide. Sans CWE connue du référentiel, c'est son étiquette OWASP
  (`A03:2021` compte dans la catégorie correspondante de 2025).
- Une dépendance vulnérable compte dans **A03** et dans l'exigence **a** du CRA, quelle que
  soit sa CWE.
- Tout finding ouvert compte dans l'exigence **a** du CRA (aucune vulnérabilité exploitable
  connue). Un finding peut compter dans plusieurs exigences.
- Les findings ouverts qui ne correspondent à aucune catégorie, comme un déni de service
  (CWE-400) pour l'OWASP Top 10, sont comptés sous le tableau.
- Les observations `info` sont exclues.

Le CRA est le règlement (UE) 2024/2847. Il ne rattache aucune CWE : la correspondance est une
interprétation de Security Review. La partie II (gestion des vulnérabilités : SBOM, politique de
divulgation...) concerne l'organisation et n'est pas affichée.

Seules deux choses comptent comme contrôles : la dernière
[revue complète](#regles-de-la-revue-complete) de la branche par défaut liée à son scan de code,
et les scans de dépendances. La revue d'un diff ne dit rien du reste du code. Tant que la
branche par défaut est inconnue, toutes les branches comptent.

## Calcul du risque

Le **risque brut** est l'exposition de l'application multipliée par l'impact d'une
compromission, sans tenir compte de ce qui la protège. L'impact est le pire entre les données
sensibles et la criticité métier de la [carte d'identité](#regles-de-la-carte-didentite).

Le **risque résiduel** est le risque brut, réduit seulement par ce qui est démontré.

| Réduction | Quand tout ceci est démontré |
|---|---|
| Un niveau | Une revue complète et un scan des dépendances récents, et aucun finding critique ou élevé |
| Un niveau de plus | En plus, une authentification et, sur Internet, un WAF, confirmés par une personne sur la carte |

Pour le premier niveau :

- la revue complète du code a moins de 180 jours et a jugé au moins 80 % de ses points de
  checklist ;
- le scan des dépendances a moins de 180 jours et a comparé tous les fichiers aux avis.

Sans ces preuves, le risque résiduel est égal au risque brut. Un risque accepté compte toujours.

**Un agent ne fait jamais paraître une application plus sûre.** Une valeur qu'il est seul à
signaler ne compte que si c'est la pire, comme une exposition sur Internet. La page affiche
**Non évaluable** et nomme les champs à confirmer tant que l'exposition, les données sensibles
ou la criticité métier est inconnue.

## Contenu du rapport PDF

Le rapport contient :

- l'identité du code examiné (branche, commit de la dernière revue complète, dates) et une
  synthèse ;
- la [carte d'identité](#regles-de-la-carte-didentite), chaque valeur marquée comme confirmée
  par une personne ou signalée par l'agent ;
- le [risque estimé](#calcul-du-risque), le périmètre, la méthode et les limites ;
- les résultats par exigence, et les points de checklist de la dernière revue complète avec leur
  résultat.

La liste des findings ouverts et des risques acceptés n'est jointe que si vous cochez la case :
titre, sévérité, CWE, dates et exigences. Elle contient 500 findings au plus, les plus graves
d'abord ; les décomptes les couvrent tous.

Elle est accompagnée de la liste des **composants vulnérables** : paquet, version, CVE (ou
identifiant de l'avis), score de base CVSS v3, sévérité, version corrective et état. Le score
vient de la [base de vulnérabilités](../review/analysis/dependencies.md). Un tiret signifie que
l'avis n'a pas de vecteur CVSS v3, ou qu'il a été importé avant que les scores soient conservés
(réimportez-le).

Le rapport ne contient jamais le code, son emplacement, le motif d'une acceptation ni le nom de
son approbateur. Les URL de la carte d'identité sont omises sauf si vous cochez **Afficher les
URL de l’application**. Le navigateur crée le fichier à partir de ce que vous pouvez lire.

## Règles de la carte d'identité

### Comment l'agent la remplit

`request_project` demande la carte dès la première revue, aussitôt le projet créé ou rejoint.
Pendant sa revue, l'agent MCP lit les manifestes, les routes et les fichiers de déploiement, et
signale ce qu'ils montrent, avec le fichier comme preuve.

Il pose au développeur une question au plus : l'application est-elle accessible depuis
Internet, quand rien ne le montre. La demande est refaite après 180 jours, seulement pour ce que
personne n'a confirmé. L'exposition est demandée à chaque revue tant qu'elle n'a pas été
signalée, même comme inconnue.

### Champs

- **Type** : API, application web, bibliothèque...
- **Exposition** : Internet, partenaires ou VPN, réseau interne, non déployé. Quand un dépôt
  contient plusieurs applications, donnez la plus large.
- **Référence interne** : l'identifiant dans votre référentiel logiciel (CMDB, portefeuille
  applicatif...), par exemple `APP-01234`. Seule une personne la saisit : l'agent ne la signale
  pas, on ne la lui demande pas et il ne la reçoit pas. Le rapport PDF l'affiche.
- **Criticité métier** (faible, modérée, élevée, critique) : ce que coûterait à votre entreprise
  la compromission ou l'arrêt. Seule une personne la saisit, et l'agent ne la reçoit jamais.
- **Description** : ce que fait l'application et pour qui, en un paragraphe de 500 caractères au
  plus.

L'agent propose la description et vous la confirmez. Comme c'est du texte libre, aucun agent ne
la reçoit : elle ne peut pas transmettre d'instructions d'un agent à un autre. Elle s'affiche
sous le nom du projet, avec une icône de robot tant que personne ne l'a confirmée, et dans le
rapport PDF.

### Confirmation et affichage

- Confirmer exige `findings.triage` et une session de l'interface web.
- **Confirmer la carte** apparaît dès que vous modifiez un champ, ou tant que des valeurs de
  l'agent sont à confirmer.
- La carte affiche ce que l'agent signale quand il diffère d'une valeur confirmée.
- Si rien n'est coché, la carte affiche **Non renseigné**. **Aucune** décoche les autres
  valeurs.
- Pour une personne avec `findings.triage`, la carte est dépliée quand elle a des valeurs à
  confirmer ou quand la branche par défaut est inconnue.
- L'en-tête affiche l'icône de l'exposition et une icône par type de données sensibles
  (personnelles, paiement, santé).
- Sur un projet exposé sur Internet, l'agent parcourt aussi la
  [checklist `internet-exposed`](../review/checklists.md).

### Garde-fous

- **Un agent ne réduit jamais l'exposition** qu'il a signalée : le code qu'il lit peut être
  hostile. Seule une personne le fait.
- **Les URL ne sont jamais contactées** ni résolues. Seuls les lecteurs du projet les voient,
  sauf si l'un d'eux les ajoute au rapport PDF. Le journal d'audit nomme les champs modifiés
  sans les URL.

Les recommandations WAF reposent sur les findings ouverts de la branche par défaut. L'agent
obtient la même chose avec `get_waf_recommendations`. La carte compte les findings ouverts
qu'aucune règle ne filtre, comme un contrôle d'accès manquant ; les dépendances vulnérables ne
sont pas comptées.

## Règles de la revue complète

Demander ou annuler exige `findings.triage` et une session de l'interface web : un agent ne se
la demande jamais lui-même et ne la retire pas. Le drapeau est plein tant que la demande est en
attente, avec sa date dans l'infobulle. Un lecteur sans cette permission ne le voit que si une
demande est en attente.

Au début de sa revue suivante, `request_project` prévient l'agent (`save_security_report`
aussi, pour un agent qui n'a pas appelé `request_project`). L'agent propose le prompt
`codebase-review` une fois sa tâche terminée, sur la branche par défaut.

Seule une revue complète passée par le serveur Controller satisfait la demande :

- un rapport `codebase-review` lié (`review_group`) au scan de code de
  [`scan_codebase`](../review/analysis/scan-codebase.md) ;
- lancé après la demande : un rapport qui réutilise le `review_group` d'une revue plus ancienne
  ne compte pas.

La demande n'est pas envoyée quand les postes
[ne peuvent pas exécuter `security-review-ci`](../review/analysis/scan-codebase.md#postes-sans-security-review-ci).

Un intervalle réglé sur le projet lui-même, par une version antérieure ou par
l'[API](access-control-api.md#revue-complete-du-code-dun-projet), s'applique encore quand il est
plus court que celui de la politique. L'infobulle de l'intervalle indique son origine, et la
carte **Politique de sécurité** a un bouton pour le retirer.

## Règles de la branche par défaut

L'agent donne à `request_project` la branche par défaut du dépôt, et non la branche en cours de
revue.

- Elle est enregistrée au premier appel sur un projet que le jeton atteint, puis mise à jour
  quand le dépôt la change.
- Tant que le projet est seulement demandé, rien n'est enregistré ; le premier appel après la
  validation l'enregistre.
- Une fois connue, seule une revue dont le scan de code (`scan_codebase`, ou
  `security-review-ci scan-codebase --branch`) porte sur elle satisfait une demande de revue
  complète. D'ici là, toute branche compte.
- Une branche fixée n'est jamais modifiée par l'agent. Libérée, elle est gardée jusqu'à ce que
  l'agent en signale une autre.
- La branche s'enregistre avec **Fixer**, et non avec **Confirmer la carte**. Fixée, elle est en
  lecture seule.

!!! warning "Elle s'applique aussi aux revues passées"
    Une fois enregistrée, une revue complète antérieure d'une autre branche ne compte plus. Une
    demande qu'elle avait satisfaite, ou la revue périodique, peut redevenir due.

## Diagramme d'activité en détail

La page [Activité](../usage/activity.md) se recharge toutes les 2 secondes tant qu'elle est
visible. Le diagramme s'affiche même sans aucun moteur : seulement les agents, les serveurs MCP
et le serveur Controller, qui indique **Scanne lui-même (moteurs désactivés)** quand les moteurs
sont désactivés.

### Pipelines et agents

À gauche sont les pipelines (`security-review-ci`, revues du dépôt) et les agents (fragments de
`scan_code`). Leurs **créneaux** sont les créneaux occupés sur ceux des moteurs actifs, ou sans
moteur sur les créneaux OpenGrep du serveur Controller.

Les pipelines donnent aussi les **envois** : les scans que `security-review-ci` a envoyés au
serveur Controller depuis son battement de cœur précédent, avec ou sans moteurs.

Sous les pipelines, un cercle par agent qui a envoyé une requête à un serveur MCP dans les
5 dernières minutes :

- il est relié à ce serveur et compte ses requêtes en cours (outils, prompts, ressources)
  depuis le battement de cœur précédent ;
- son anneau est partagé par famille de requêtes ;
- il porte le nom de son client MCP (par exemple `claude-code`), jamais celui d'une personne ni
  d'un jeton ;
- les 6 plus récents sont empilés dans l'ordre de leurs serveurs MCP, pour que les liens ne se
  croisent pas ; un cercle **+N** regroupe les autres ;
- sans aucun agent connu (serveurs MCP d'une version précédente), un seul cercle **Agents** les
  représente.

### Serveurs MCP

Un cercle jaune par serveur MCP en marche (transport HTTP), plus grand que ceux des agents.

- Son centre donne le plus grand nombre de **requêtes** simultanées depuis son battement de cœur
  précédent, et le nombre d'agents reliés. Une requête courte y reste jusqu'au battement
  suivant, environ 5 secondes.
- Son anneau est partagé par famille de requêtes ; le cercle d'un agent donne ses propres
  requêtes de la même façon.
- Les agents passent par lui pour atteindre le serveur Controller. Tant que la délégation de
  `scan_code` est désactivée, le lien est en pointillés avec **Scan local** : les fragments
  n'atteignent jamais les moteurs.
- Les pipelines vont directement au serveur Controller.
- Les serveurs MCP en mode local (stdio) ont leur propre base et n'apparaissent jamais.
- Sans aucun serveur MCP en marche, les agents sont reliés directement au serveur Controller.

### Processus du serveur Controller

Un cercle par processus en marche, au centre. Chacun entretient un battement de cœur en base
toutes les 5 secondes et disparaît après 30 secondes sans battement.

Les réplicas partagent la base, leurs cercles montrent donc les mêmes nombres : moteurs actifs,
fichiers en cours de traitement, et un anneau avec les scans de pipeline et les fragments en
cours.

Un anneau intérieur montre les scans que reçoit ce processus, par famille : les fichiers envoyés
par `security-review-ci`, et les scans de code et de dépendances relayés par les serveurs MCP.

Sans moteur, chaque processus donne les scans qu'il exécute lui-même :

- ses **créneaux** OpenGrep occupés sur son total
  (`SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` plus
  `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`), et les fichiers qu'il scanne en ce
  moment ;
- sans OpenGrep, pas de limite de créneaux : il ne donne que ses **fichiers en cours**.

Les processus et les moteurs avec OpenGrep activé affichent une icône bleue.

### Moteurs de scan

Un cercle par moteur à droite, en colonnes de 4, reliées par la gauche au serveur Controller le
plus proche.

- Il est intitulé **Moteur de scan** avec son nom dessous, ou **Sans battement de cœur** quand
  il est arrêté.
- Il donne ses créneaux OpenGrep occupés, les fichiers qu'il scanne en ce moment et, avec un
  signe d'alerte, ses scans en échec depuis son démarrage.
- Son anneau est partagé sur sa capacité : bleu pour les scans du dépôt, orange pour les
  fragments de `scan_code`, gris pour les créneaux libres. Un anneau plein signale un moteur
  occupé, qui refuse les scans suivants.

### Liens et compteurs

Des traits fins portent un point en mouvement pendant les scans :

- chaque famille de requêtes en cours d'un agent a son point, jusqu'à son serveur MCP ;
- un scan de code continue jusqu'au serveur Controller quand `scan_code` est délégué ;
- un point bleu part des pipelines pendant que `security-review-ci` envoie des fichiers ;
- chaque battement de cœur d'un moteur envoie une impulsion verte au serveur Controller.

Un moteur sans battement de cœur récent est grisé. Les fragments actifs comptent les requêtes
`scan_code` simultanées, pas les agents distincts. Le survol d'un cercle affiche son détail,
dont les compteurs depuis le démarrage du moteur (ils repartent de zéro quand il redémarre et
s'enrôle de nouveau).
