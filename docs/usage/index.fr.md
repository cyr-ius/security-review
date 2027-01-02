# Interface web

L'interface web permet de suivre la sécurité de vos projets : consulter les rapports enregistrés
par les agents et les pipelines, voir les findings ouverts et décider de leur sort (le
[triage](triage.md)). Elle est facultative et fournie par le serveur Controller
(`security-review-controller`).

## Se connecter

Ouvrez l'adresse du serveur Controller suivie de `/ui/` (par exemple
`https://secreview.example.com/ui/`) et connectez-vous avec votre
[compte utilisateur](user-accounts.md) : identifiant et mot de passe, ou la connexion de votre
entreprise (OIDC) quand elle est configurée. Un jeton n'ouvre jamais l'interface : les jetons
sont destinés aux agents et aux pipelines.

Une page manque ? Vous n'avez pas sa permission : demandez-la à un administrateur (voir
[permissions](access-control.md#permissions)).

## Que voulez-vous faire ?

| Pour... | Allez dans |
|---|---|
| Voir l'état d'un projet | **Projets**, puis cliquez sur le projet |
| Décider du sort d'un finding | **Findings** ([triage](triage.md)) |
| Valider un projet demandé par un agent | **Projets en attente** sur **Projets** |
| Savoir quels paquets mettre à jour, ou quels projets une CVE touche | **Vulnérabilités** ([vulnérabilités](vulnerabilities.md)) |
| Créer un jeton pour un pipeline | **Jetons** ([jetons](tokens.md)) |
| Donner un accès à quelqu'un | **Utilisateurs** ([comptes utilisateurs](user-accounts.md)) |

## Se repérer

### Menu

La **barre latérale** regroupe les pages en quatre sections. Vous ne voyez que les pages permises
par vos permissions.

- **Supervision** : les projets.
- **Revue**

**Findings** et **Vulnérabilités** exigent `reports.read`. **Rapports** est ouvert à tout
utilisateur. Chacune ne montre que les projets que vous lisez. Ouvrez **Rapports** depuis le champ
de recherche (`report:*`) ou avec **Tous les rapports** sur **Findings**.

**Findings** affiche le nombre de findings ouverts de vos projets. Un sablier compte les
acceptations de risque expirées ou bientôt expirées.

Appuyez sur **Retour arrière** pour remonter d'un niveau : finding, projet, puis projets. La
touche ne fait rien pendant une saisie.

### Rechercher

Le **champ de recherche** de la barre du haut s'adapte à la page.

- Sur une page qui a une liste, faites **Ctrl+K** (⌘K sur Mac) : le texte filtre la liste.
- Faites **Ctrl+Maj+K** (⌘⇧K) pour chercher sur tout le site. Si votre navigateur garde ce
  raccourci, refaites Ctrl+K, ou cliquez sur **Page** dans le champ, qui affiche alors
  **Tout le site**.
- Sur une page sans liste, le champ cherche toujours sur tout le site.

La loupe au-dessus d'une liste mène aussi au champ, et se colore tant qu'un filtre s'applique.
Avec plusieurs listes, chaque loupe cherche dans la sienne. Le champ revient à la page quand
vous le quittez.

La recherche sur tout le site porte sur les findings et les rapports de vos projets, et propose
les projets dont le nom contient le texte. Elle affiche les 5 premiers findings ouverts et les
3 derniers rapports. **Entrée** ouvre la première suggestion.

| Saisie | Pour |
|---|---|
| `sql injection` | Trouver les deux mots, dans n'importe quel ordre, dans les findings, rapports, règles, checklists et normes |
| `"sql injection"` | Trouver ce texte exact |
| `xss OR csrf` | Trouver l'un des mots, ou les deux (`OR` en majuscules) |
| `R12`, `report:12` | Ouvrir le rapport 12 |
| `xss R12`, `xss report:12` | Ouvrir le rapport 12 en cherchant « xss » dans ses findings |
| `F34`, `finding:34` | Ouvrir le finding 34 parmi ceux de son projet, quel que soit son statut |
| `5` | Proposer le finding F5 et le rapport R5, puis chercher le texte |
| `PY-004`, `PY-01` | Ouvrir la règle ou l'élément de checklist de cet identifiant, ou chercher le texte |
| `rule:PY-004` | Proposer seulement la règle, l'élément de checklist et les findings de cet identifiant |
| `scan code rule:GEN-007`, `xss finding:12`, `report:12 rule:PY-004` | Chercher ces mots dans les findings de cette règle, ce numéro ou ce rapport |
| `F1*`, `R2*`, `rule:AI*` | Trouver les numéros ou identifiants commençant par `1`, `2` ou `AI` |
| `report:texte`, `xss F*` | Chercher uniquement dans les rapports, ou dans les findings |
| `R*`, `F*`, `*` (ou `report:*`, `finding:*`) | Lister tous les rapports, tous les findings, ou proposer les deux |
| `sql project:shop` | Chercher uniquement dans le projet `shop` |
| `date:2026-11`, `date:>=2026-11-01`, `date:<2026` | Filtrer par jour, mois ou année (UTC), après (`>`, `>=`) ou avant (`<`, `<=`) |
| `author:alice`, `xss author:ali*` | Filtrer par auteur, ou auteurs commençant par `ali` |
| `severity:high,critical` (ou `sev:`) | Garder ces sévérités (niveau de risque pour les rapports) |
| `status:accepted` | Garder les findings de ce statut |
| `CVE-2021-44228`, `lodash@4.17.20`, `vuln:lodash` | Trouver un avis ou un paquet, avec les [projets impactés](vulnerabilities.md) |
| `cwe:89` | Chercher cela comme du texte |

À savoir :

- La recherche de texte porte sur le titre, la règle, la CWE, le fichier, la description, le
  projet, la branche et le jeton du rapport. Qui gère les utilisateurs ou les jetons cherche
  aussi l'auteur ; pour les autres, `author:` est du simple texte.
- Règles, checklists et normes sont cherchées sans filtre, selon vos droits. Les règles et
  checklists exigent `rules.read`, les findings `reports.read`.
- Majuscules et minuscules sont équivalentes.
- Chaque mot ou filtre ajouté restreint la recherche. `OR` ne relie que les deux mots qui
  l'entourent : `xss OR csrf login` trouve « login » avec « xss » ou « csrf ».
- Les guillemets doubles désignent toujours du texte : `"F5"` n'ouvre pas le finding 5. Ils
  fonctionnent aussi dans la recherche d'une liste.
- Les rapports sont numérotés `R12` et les findings `F34`, comme dans les pages. Un tel mot peut
  aussi être du texte (`F5`, `R2`) : les deux sont cherchés. Saisissez `finding:5` ou `report:2`
  pour le numéro seul.
- `rule:` trouve l'identifiant exact, ceux qui commencent par le texte (`rule:AI*`) ou, sans
  chiffre, ceux qui le contiennent (`rule:sql`).
- Les liens enregistrés avec l'ancienne syntaxe `#` (`#F34`) fonctionnent encore jusqu'à la
  prochaine version majeure.
- Les statuts sont `open`, `unread`, `fixed`, `accepted`, `false_positive`, `acknowledged`. Sans
  `status:`, tous les statuts sont trouvés. Deux filtres `date:` font un intervalle.
- Filtres et texte se combinent dans n'importe quel ordre : `sql project:shop sev:high F*`.
  Un seul `report:` ou `finding:` par recherche.
- Une valeur de filtre inconnue (`sev:urgent`) est cherchée comme du texte. Un nom de projet
  saisi en entier passe en premier.

### Notifications

La **cloche** de la barre du haut liste ce qui demande votre attention ; son nombre est rouge
quand quelque chose est urgent. Cliquez sur une ligne pour ouvrir la page qui la règle : la ligne
disparaît une fois la chose faite.

Vous ne voyez que ce que vos permissions vous laissent régler :

| Notification | Permission |
|---|---|
| Vulnérabilités critiques qu'une mise à jour de la base OSV révèle dans vos projets | `reports.read` |
| Vulnérabilités dont l'exploitation est connue ([à activer](vulnerabilities.md#lesquelles-corriger-dabord)) qu'une mise à jour révèle dans vos projets | `reports.read` |
| Nouvelle version de Security Review (exige [`SECREVIEW_UPDATE_CHECK_ENABLED=true`](../reference/configuration.md)) | `settings.manage` |
| Mise à jour de la base OSV échouée ou incomplète, ou base de plus de 30 jours | `settings.manage` |
| Aucun moteur de scan en ligne, alors qu'ils sont utilisés | `settings.manage` |
| Findings qu'un connecteur n'a pas pu envoyer ces 7 derniers jours, notifications non envoyées | `settings.manage` |
| Applications livrées demandées | `settings.manage` |
| Jetons qui expirent dans les 14 jours | `tokens.manage` |
| Projets demandés par les agents | `projects.create` |
| Règles de scan proposées par les agents | `rules.manage` |
| Statuts proposés par les agents, acceptations de risque expirées ou à renouveler | `findings.triage` |

Les nouvelles vulnérabilités critiques restent jusqu'à ce que vous cliquiez sur **Marquer comme
lu** (pour vous seulement) ou qu'elles n'affectent plus le projet
([détails](vulnerabilities.md#etre-prevenu-dune-nouvelle-vulnerabilite-critique)).

Un administrateur peut aussi envoyer ces notifications vers
[Slack, Mattermost, Teams, une adresse e-mail ou un webhook](connectors/notifications.md).

### Votre compte et l'affichage

Votre nom, à droite de la barre du haut, ouvre **Mon compte** et **Déconnexion**. **Mon compte**
regroupe votre mot de passe, vos jetons personnels et la carte **Affichage** :

- langue : anglais, français, espagnol ;
- identité visuelle : **Cobalt** (par défaut) ou **Classique** ;
- thème : automatique, clair, sombre.

La langue ne change que l'interface : celle des rapports se règle dans **Activité**. Votre compte
garde le thème partout ; le navigateur retient la langue et l'identité, proposées aussi à la
connexion.

**À propos**, en pied de menu, montre la version, les liens et l'état du serveur Controller. La
documentation s'ouvre en français pour une interface en français, sinon en anglais.

Le point d'interrogation à côté d'un titre ouvre la documentation de la page.

### Tableaux, actualisation et pannes

- Cliquez sur l'en-tête d'une colonne pour trier ; le navigateur retient le tri.
- Une longue liste défile dans son tableau : titre, filtres, en-têtes et **Afficher plus**
  restent visibles. Dans une petite fenêtre, c'est la page entière qui défile.
- **Projets**, **Findings**, **Rapports** et **Journal d'audit** se rechargent quand vous revenez
  sur l'onglet. Pas après **Afficher plus**, ni sur **Findings** après un triage : utilisez
  **Actualiser** (flèche circulaire). Les pages de réglages et de référentiel n'ont pas
  d'**Actualiser**.
- La cloche, les nombres du menu et des onglets de **Findings** sont relus quand vous changez de page ou
  d'onglet, ou revenez sur l'onglet du navigateur ; **Findings** relit aussi ceux de ses onglets à
  chaque chargement de sa liste.
- Si le serveur Controller ne répond plus, **Backend indisponible** s'ouvre. La page réessaie après
  5 s, puis jusqu'à toutes les 60 s (en pause si masquée), ou quand vous cliquez sur
  **Réessayer**, et vous ramène à votre page.

Un bandeau jaune demande aux administrateurs (`settings.manage`) de mettre à jour quand une
nouvelle version corrige une vulnérabilité critique ou haute. Il mène à la version et à l'avis,
et disparaît après la mise à jour. Il exige
[`SECREVIEW_UPDATE_CHECK_ENABLED=true`](../reference/configuration.md).

![La page d'un projet : findings ouverts par criticité, tendance, findings ouverts](../assets/screenshots/project-overview.png)

## Pages

**Supervision**

| Page | À quoi elle sert |
|---|---|
| **Projets** | Tous les projets avec leurs findings ouverts par sévérité. Commencez ici |
| **Projet** | État d'un projet : findings, gate, tendance |

**Projets** : cliquez sur une case de sévérité pour lister ces findings dans tous les projets,
sur un chiffre du tableau pour un projet, sur le nombre de rapports pour ses rapports. Validez
ici les **Projets en attente**. Les flèches haut et bas passent d'un projet à l'autre, aussi
depuis le champ de recherche ; **Entrée** ouvre celui en surbrillance.

**Projet** montre :

- les findings ouverts par sévérité ; une case ouvre ceux du projet ;
- la gate de sécurité, avec l'icône d'[export SARIF](../advanced/reports/sarif.md) en bas à
  droite de sa carte ;
- la tendance, un camembert étiqueté des CWE les plus fréquentes, l'âge des plus anciens
  findings ouverts ;
- les 20 findings les plus graves qui bloquent la gate, dans une carte repliée quand aucun ne la
  bloque (les
  [avis d'une même dépendance vulnérable](../review/analysis/dependencies.md#lire-le-resultat)
  sur une ligne) ;
- **Référentiels de sécurité** ([OWASP Top 10, CRA](projects.md#referentiels-de-securite)), avec
  le [risque estimé](projects.md#risque-estime) et le rapport PDF.

À l'ouverture de la page, **Entrée** mène à **Revoir les findings ouverts**.

**Revue** : **Findings** et **Vulnérabilités** pour les utilisateurs qui ont `reports.read` (sur les projets qu'ils lisent) ; **Rapports** pour tout utilisateur (sur les projets qu'il lit), ouvert depuis le champ de recherche (`report:*`) ou **Tous les rapports** sur la page **Findings**

| Page | À quoi elle sert |
|---|---|
| **Findings** | Le triage, en [quatre vues](triage.md#la-page-findings) |
| **Vulnérabilités** | [Paquets vulnérables](vulnerabilities.md) de vos projets et version vers laquelle monter, et recherche dans la base OSV |
| **Rapports**, **Rapport** | Toutes les revues enregistrées et leur détail |

**Findings** montre chaque finding une seule fois, pour un projet ou tous, dans **Code**,
**Dépendances (SCA)**, **Propositions** et **Risques acceptés**. Cliquez sur une ligne pour la
replier ou la déplier. **Tous les rapports** ouvre les rapports des projets listés.

- Restreignez la liste avec le champ de recherche (même syntaxe que [plus haut](#rechercher))
  et les filtres de projet, statut, sévérité et type de revue, qui acceptent plusieurs valeurs.
- `status:` remplace le filtre de statut.
- Sur cette page, `report:<n°>` liste les findings de ce rapport, `finding:<n°>` affiche un
  finding et `rule:PY-004` les findings d'une règle.
- [Code et dépendances](triage.md#code-et-dependances) sont sur des onglets séparés.
- Les avis d'une même dépendance vulnérable sont repliés sur une ligne, dont la case les
  sélectionne tous. Quand un agent propose le même statut et motif pour tous, appliquez ou
  rejetez en une fois.
- Un finding s'ouvre aussi à [`/ui/findings/<id>`](triage.md#ouvrir-un-finding-directement).

**Rapports** filtre par projet et niveau de risque (sa recherche comprend aussi `R12`, `R1*`,
`project:`, `sev:`, `date:` et `author:`). Un **Rapport** montre :

- le résumé, la [durée](../reference/prompts-tools.md#duree-dun-rapport), la
  [couverture de la revue](../reference/prompts-tools.md#couverture-de-la-revue) et les rapports
  liés d'une revue du code complet ;
- les fichiers scannés par un scan de [code](../review/analysis/scan-codebase.md) ou de
  [dépendances](../review/analysis/dependencies.md) ;
- le résultat New Code de la
  [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff) pour son commit :
  verdict, classification de chaque finding, merge-base d'un repli, fichiers du diff ignorés ;
- les findings, avec recherche et filtres de sévérité et de statut ;
- les téléchargements Markdown et SARIF.

**Référentiel**, modifié par les administrateurs (**Exporter** et **Importer** échangent les règles, checklists et normes en fichiers TOML)

| Page | À quoi elle sert |
|---|---|
| **Politiques de sécurité** | Les [politiques de sécurité](../review/policies.md) que la gate applique (code et dépendances) et les findings que l'agent doit corriger, avec `policies.manage` |
| **Règles** | Les règles du scan de code, un onglet par moteur : **Règles par motifs** ([règles](../review/rules.md)) et **Règles OpenGrep**, avec les règles proposées par les agents ([OpenGrep](../review/analysis/opengrep.md#gestion-des-regles-depuis-linterface-web)) |
| **Checklists** | Les points de contrôle suivis par les agents ([checklists](../review/checklists.md)) |
| **Normes** | Les normes de développement données aux agents IA, et les [consignes](../review/standards.md#consignes-de-lagent) qu'ils reçoivent déjà ([normes](../review/standards.md)) |
| **Base OSV** | État et mise à jour de la base de vulnérabilités, téléchargement automatique (activation, intervalle, données d'exploitation), choix des écosystèmes téléchargés ([dépendances](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller)) (`settings.manage`) |

Dans le formulaire d'édition, les champs de texte long (contenu d'une norme, conseil d'une
règle, point de checklist) ont un bouton plein écran. Il ouvre un grand éditeur avec aperçu
Markdown : **Édition**, **Côte à côte** ou **Aperçu**. Le formulaire enregistre ou annule
toujours les modifications.

**Administration**

| Page | À quoi elle sert |
|---|---|
| **Général** | Adresse du serveur Controller et proxy sortant (téléchargement OSV et connexion OIDC) ; tant que l'adresse est inconnue, un bandeau en haut de chaque page y renvoie |
| **Activité** | Ce qui tourne en ce moment, la délégation de `scan_code` et `scan_codebase` au serveur Controller, les réglages des agents et les moteurs de scan avec leur révocation (`settings.manage`) : voir [Activité](#activite) |
| **Utilisateurs** | Un onglet chacun : **Comptes**, avec leurs rôles et leurs projets ([comptes utilisateurs](user-accounts.md)), **Rôles** ([rôles et permissions](access-control.md)) et **Connexion OIDC**, la connexion d'entreprise ([connexion OIDC](sso.md)) (`users.manage`) |
| **Jetons** | Les jetons des agents et des pipelines ([jetons](tokens.md)) |
| **Clients MCP** | Les clients MCP qui se connectent par le navigateur ([connexion OAuth](../advanced/mcp-oauth.md#administration)) : activation de la connexion, applications enregistrées avec leurs utilisateurs, révocation (`tokens.manage`) |
| **Connecteurs** | Envoi des findings vers Jira, ServiceNow..., import depuis Artifactory ou Harbor ([connecteurs](connectors/index.md)) |
| **Journal d'audit** | Qui a fait quoi : décisions de triage, jetons, demandes de projet ([journal d'audit](audit-metrics.md)) ; ouvert par le bouton **Journal d'audit** d'**Activité**, dans le menu seulement pour les comptes qui ont `audit.read` sans `settings.manage` |

### Activité

La page **Activité** (`settings.manage`) montre ce qui tourne en ce moment : le diagramme
d'activité, la délégation des scans de code, les réglages des agents et les moteurs de scan. Voir [Activité](activity.md).

## Points d'attention

- **Un agent ne ferme jamais un finding.** Une icône de robot clignotante dans la colonne
  **Proposition** signale un statut qu'il propose : une personne ayant la permission de triage
  l'applique ou le rejette.
    - Sur la ligne d'une dépendance vulnérable, l'icône l'ouvre dans **Findings**.
    - Sur la page d'un projet, **Propositions à examiner** les compte et les ouvre ; il est masqué
      quand il n'y en a aucune.
- **Un risque accepté expire.** Passé sa date, le finding compte de nouveau comme ouvert (gate,
  tendances) : consultez régulièrement la vue **Risques acceptés** de **Findings**.
- **Le secret d'un jeton n'est affiché qu'une fois.** Copiez-le tout de suite. S'il est perdu ou
  divulgué, **Renouvelez**-le (l'ancien secret peut rester valable pendant un délai de grâce) ou
  révoquez-le.
- **Supprimer un projet supprime tous ses rapports et findings**, sans retour possible.
- **Un projet en attente expire** : une demande non validée à temps est supprimée.
- **Les règles et points de checklist par défaut** se modifient ou se désactivent, mais ne se
  suppriment pas ; un changement s'applique tout de suite aux revues suivantes.
- **Un champ verrouillé** dans les réglages est défini par une variable d'environnement, toujours
  prioritaire ([réglages enregistrés en base](../advanced/architecture/controller.md#reglages-enregistres-en-base)).
- **Un compte OIDC supprimé** n'est pas recréé à sa prochaine connexion, tant qu'un
  administrateur n'a pas cliqué sur **Autoriser à nouveau** dans **Utilisateurs**.

## Voir aussi

- [Triage des findings](triage.md) : décisions sur les findings, criticité, acceptations de risque ;
- [Jetons](tokens.md) : rôles des jetons, jetons API, jetons MCP et CI personnels ;
- [Comptes utilisateurs](user-accounts.md) : comptes locaux et OIDC, politique de mots de passe.
