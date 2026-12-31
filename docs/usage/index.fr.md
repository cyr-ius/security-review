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

## Se repérer

- La **barre latérale** regroupe les pages en quatre sections : **Supervision** (projets),
  **Revue** (findings, propositions et risques acceptés, vulnérabilités, avec `reports.read`),
  **Référentiel** (règles, checklists, normes, base OSV) et **Administration**. Vous ne voyez que les
  pages permis par vos permissions. **Findings** affiche le nombre de findings ouverts dans les
  projets que vous lisez et, avec un sablier, les acceptations de risque expirées ou bientôt expirées.
- **Retour arrière** remonte le fil d'Ariane : d'un finding aux findings de son projet, puis au
  projet, puis aux projets. La touche ne fait rien pendant une saisie ou dans un formulaire.
- Le **champ de recherche** au milieu de la barre du haut est le seul, et s'adapte à la page. Sur une
  page qui a une liste (findings, rapports, règles, projets, utilisateurs...), Ctrl+K (⌘K sur Mac)
  cherche dans cette page : le texte filtre la liste. La loupe au-dessus de la liste mène aussi au
  champ, et se colore tant qu'un texte filtre la liste ; sur une page à plusieurs listes, chaque loupe cherche
  dans la sienne. Ctrl+Maj+K (⌘⇧K) cherche sur tout le site ; si
  votre navigateur garde ce raccourci pour lui, appuyez une seconde fois sur Ctrl+K ou cliquez sur
  **Page** dans le champ, qui affiche alors **Tout le site**. Le champ revient à la page quand vous
  le quittez. Sur une page sans liste, il cherche toujours sur tout le site.

    La recherche sur tout le site porte sur les findings et les rapports de vos projets, et propose
    les projets dont le nom contient le texte (ouvrir le projet, ses findings ou ses rapports).
    Pendant la saisie, la liste affiche les premiers findings ouverts (5) et les derniers rapports
    (3) trouvés, avec le nombre de findings correspondants ; Entrée ouvre la première suggestion :

    | Saisie | Pour |
    |---|---|
    | `sql injection` | Rechercher le texte dans les findings (titre, règle, CWE, fichier, description, projet, branche, jeton du rapport, et son auteur pour qui gère les utilisateurs ou les jetons), les rapports, les règles, les checklists ou les normes (ces trois dernières sans filtre, selon vos droits) |
    | `#R12`, `#report:12` | Ouvrir le rapport 12 (l'interface numérote les rapports `R12` et les findings `F34`) |
    | `xss #R12`, `xss #report:12` | Ouvrir le rapport 12 en recherchant « xss » dans ses findings |
    | `#F34`, `#finding:34` | Ouvrir le finding 34 parmi les findings de son projet, quel que soit son statut |
    | `#5` | Proposer le finding F5 et le rapport R5 |
    | `#PY-004`, `#PY-01` | Proposer la règle, l'élément de checklist et les findings de cet identifiant (les règles et checklists exigent `rules.read`) |
    | `scan code #GEN-007`, `xss #F12`, `#R12 #PY-004` | Les mots dans les findings de cette règle, de ce numéro ou de ce rapport (un identifiant de règle exige un chiffre ou `*` : `#include` reste du texte) |
    | `#F1*`, `#R2*`, `#AI*` | Les findings ou rapports dont le numéro commence par 1 ou 2, les règles, éléments de checklist et findings dont l'identifiant commence par `AI` (`*` après tout `#`) |
    | `#report:texte`, `xss #F*` | Rechercher uniquement dans les rapports, ou dans les findings |
    | `#R*`, `#F*`, `*` (ou `#report:*`, `#finding:*`) | Lister tous les rapports, tous les findings, ou proposer les deux |
    | `sql project:shop` | Uniquement dans le projet `shop` |
    | `date:2026-11`, `date:>=2026-11-01`, `date:<2026` | Uniquement les rapports et findings de ce jour, ce mois ou cette année (UTC), ou après (`>`, `>=`) ou avant (`<`, `<=`) ; deux d'entre eux donnent un intervalle |
    | `author:alice`, `xss author:ali*` | Uniquement les rapports et findings de cet auteur, ou des auteurs commençant par `ali` (pour qui gère les utilisateurs ou les jetons ; pour les autres, recherché comme du texte) |
    | `severity:high,critical` (ou `sev:`) | Uniquement ces sévérités (niveau de risque des rapports) |
    | `status:accepted` | Les findings de ce statut (`open`, `unread`, `fixed`, `accepted`, `false_positive`, `acknowledged`) au lieu de tous (sans lui, la recherche trouve les findings quel que soit leur statut) |
    | `CVE-2021-44228`, `lodash@4.17.20`, `vuln:lodash` | Un avis ou un paquet dans la base de vulnérabilités, avec les [projets impactés](vulnerabilities.md) |
    | `rule:PY-004`, `cwe:89` | Recherchés comme du texte |

    Filtres et texte se combinent dans n'importe quel ordre : `sql project:shop sev:high #F*`.
    Un seul `#report:` ou `#finding:` (`#R`, `#F`) par recherche ; le reste du texte est recherché. Une valeur
    de filtre inconnue (`sev:urgent`) est recherchée comme du texte. Un nom de projet saisi en
    entier passe en premier. Les findings exigent `reports.read`.
- En pied de menu, toujours visible : **À propos** (version, liens, état du serveur Controller ; la documentation s'ouvre en français pour une interface en français, sinon en anglais). Votre nom, à
  droite de la barre du haut, ouvre **Mon compte** et **Déconnexion**. **Mon compte** regroupe le mot de passe, les jetons personnels et la carte **Affichage** : langue (anglais,
  français, espagnol), identité visuelle (**Cobalt**, par défaut, ou **Classique** : palette,
  polices et logo) et thème (automatique, clair, sombre). La langue ne change que l'interface :
  celle des rapports se règle dans **Activité**. Votre compte garde le thème pour tous vos
  navigateurs ; le navigateur retient la langue et l'identité visuelle, que la page de connexion
  propose aussi.
- Un bandeau jaune en haut de chaque page demande aux administrateurs (`settings.manage`) de mettre
  à jour rapidement quand une nouvelle version corrige une vulnérabilité critique ou haute de la
  version en service, avec des liens vers la version et l'avis de sécurité. Il exige
  [`SECREVIEW_UPDATE_CHECK_ENABLED=true`](../reference/configuration.md) et disparaît une fois le
  serveur mis à jour.
- Cliquez sur l'en-tête d'une colonne pour trier un tableau ; le navigateur mémorise le tri.
- Une longue liste défile dans son tableau : le titre, les filtres, les en-têtes de colonne et
  **Afficher plus** restent visibles. Dans une petite fenêtre, c'est la page entière qui défile.
- **Projets**, **Findings**, **Rapports** et **Journal d'audit** relisent leurs données quand vous
  revenez sur l'onglet du navigateur, pour afficher les revues enregistrées entre-temps (pas après
  **Afficher plus**, ni sur **Findings** une fois un finding trié sur la page : **Actualiser**, la
  flèche circulaire en haut de la page, le fait alors). Les pages de réglages et de référentiel, modifiées seulement sur la page elle-même,
  n'ont pas de bouton **Actualiser**.
- Le point d'interrogation cerclé à côté d'un titre ouvre la page de cette documentation qui
  explique la page (en français pour une interface en français, sinon en anglais).
- Si le serveur Controller ne répond plus, la page **Backend indisponible** s'ouvre : elle vérifie
  de nouveau d'elle-même (après 5 s, puis avec un délai doublé à chaque échec, jusqu'à 60 s, en pause
  tant que l'onglet est masqué) ou quand vous cliquez sur **Réessayer**, et vous ramène à votre page
  dès qu'il répond de nouveau.

![La page d'un projet : findings ouverts par criticité, tendance, findings ouverts](../assets/screenshots/project-overview.png)

## Pages

**Supervision**

| Page | À quoi elle sert |
|---|---|
| **Projets** | Tous les projets avec leurs findings ouverts par sévérité : une case ouvre les findings ouverts de cette sévérité dans tous les projets, un chiffre du tableau ceux du projet, le nombre de rapports ses rapports. Les flèches haut et bas passent d'un projet à l'autre, y compris depuis le champ de recherche, et Entrée ouvre celui qui est en surbrillance. Le point de départ : ouvrir un projet, valider les **Projets en attente** demandés par les agents |
| **Projet** | Findings ouverts par sévérité (une case ouvre ceux du projet), gate de sécurité (l'icône en bas à droite de sa carte télécharge l'[export SARIF](../advanced/reports/sarif.md)), tendance, CWE les plus fréquentes en camembert étiqueté, âge des plus anciens findings ouverts, findings qui bloquent la gate (les 20 plus graves, dans une carte repliée quand aucun ne la bloque ; les [avis d'une même dépendance vulnérable](../review/analysis/dependencies.md#lire-le-resultat) repliés sur une ligne), bouton **Référentiels de sécurité** vers la [synthèse par référentiel](projects.md#referentiels-de-securite) (OWASP Top 10, CRA), au [risque estimé](projects.md#risque-estime) et au rapport PDF. À l'ouverture de la page, Entrée mène à **Revoir les findings ouverts** |

**Revue** : **Findings** et **Vulnérabilités** pour les utilisateurs qui ont `reports.read` (sur les projets qu'ils lisent) ; **Rapports** pour tout utilisateur (sur les projets qu'il lit), ouvert depuis le champ de recherche (`#report:*`) ou **Tous les rapports** sur la page **Findings**

| Page | À quoi elle sert |
|---|---|
| **Findings** | Les findings d'un projet ou de tous les projets, une seule fois chacun, en [quatre vues](triage.md#la-page-findings) : **Code** (les findings ouverts du code, du plus grave au moins grave), **Dépendances (SCA)** (ceux des dépendances), **Propositions** (un statut proposé par un agent) et **Risques acceptés** (avec leur date d'expiration). **Tous les rapports**, à côté du bouton d'actualisation, ouvre les rapports des projets listés. C'est là que se fait le triage : cliquez sur une ligne pour replier ou déplier ses détails (un finding s'ouvre aussi à l'adresse [`/ui/findings/<id>`](triage.md#ouvrir-un-finding-directement)). Le champ de recherche (titre, règle, CWE, chemin du fichier, description, projet, branche, jeton du rapport, et son auteur pour qui gère les utilisateurs ou les jetons, `#report:<n°>` pour les findings d'un rapport, comme dans la recherche générale, `#R<n°>` pour la même chose, `#F<n°>` seul pour un seul finding, `#PY-004` seul pour les findings d'une règle, un `*` final pour les numéros ou identifiants qui commencent ainsi (`#F1*`, `#AI*`), et les filtres `project:`, `sev:`, `status:` (qui remplace le filtre de statut), `date:` et `author:`, comme y mènent les findings listés sur la page d'un projet) restreint la liste ; les onglets [séparent les findings du code des vulnérabilités des dépendances](triage.md#code-et-dependances) ; les filtres de projet, de statut, de sévérité et de type de revue acceptent plusieurs valeurs. Les [avis d'une même dépendance vulnérable](../review/analysis/dependencies.md#lire-le-resultat) sont repliés dans une ligne, dont la case les sélectionne tous pour une décision groupée ; quand un agent propose le même statut avec le même motif pour tous, la ligne dépliée affiche cette proposition, appliquée ou rejetée en une fois pour tout le groupe |
| **Vulnérabilités** | Les vulnérabilités connues qui touchent vos projets, et la recherche d'un paquet ou d'une CVE dans toute la base OSV ([vulnérabilités](vulnerabilities.md)) |
| **Rapports**, **Rapport** | Toutes les revues enregistrées, filtrées par un ou plusieurs projets et niveaux de risque (la recherche comprend aussi `#R12`, `#R1*`, `project:`, `sev:`, `date:` et `author:`), et le détail de chacune : résumé, [durée](../reference/prompts-tools.md#duree-dun-rapport), [couverture de la revue](../reference/prompts-tools.md#couverture-de-la-revue), rapports liés d'une revue du code complet, fichiers scannés d'un scan de [code](../review/analysis/scan-codebase.md) ou de [dépendances](../review/analysis/dependencies.md), évaluation New Code de la [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff) pour le commit du rapport (verdict, classification de chaque finding, merge-base d'un repli, fichiers du diff ignorés par un scan), findings (recherche par texte, filtres de sévérité et de statut, avis d'une même dépendance vulnérable regroupés), téléchargement Markdown et SARIF |

**Référentiel**, modifié par les administrateurs (**Exporter** et **Importer** échangent les règles, checklists et normes en fichiers TOML)

| Page | À quoi elle sert |
|---|---|
| **Politiques de sécurité** | Les [politiques de sécurité](../review/policies.md) que la gate applique (code et dépendances) et les findings que l'agent doit corriger, avec `policies.manage` |
| **Règles** | Les règles du scan de code, un onglet par moteur : **Règles par motifs** ([règles](../review/rules.md)) et **Règles OpenGrep**, avec les règles proposées par les agents ([OpenGrep](../review/analysis/opengrep.md#gestion-des-regles-depuis-linterface-web)) |
| **Checklists** | Les points de contrôle suivis par les agents ([checklists](../review/checklists.md)) |
| **Normes** | Les normes de développement données aux assistants IA, et les [consignes](../review/standards.md#consignes-de-lagent) qu'ils reçoivent déjà ([normes](../review/standards.md)) |
| **Base OSV** | État et mise à jour de la base de vulnérabilités, téléchargement automatique (activation, intervalle), choix des écosystèmes téléchargés ([dépendances](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller)) (`settings.manage`) |

Dans le formulaire d'édition, les champs de texte long (contenu d'une norme, conseil d'une
règle, point de contrôle d'une checklist) ont un bouton plein écran : le texte s'ouvre dans un
grand éditeur, à côté de son aperçu Markdown (**Édition**, **Côte à côte** ou **Aperçu**) ; côte
à côte, les deux volets défilent ensemble. Les modifications sont reportées dans le formulaire,
qui les enregistre ou les annule.

**Administration**

| Page | À quoi elle sert |
|---|---|
| **Général** | Adresse du serveur Controller et proxy sortant (téléchargement OSV et connexion OIDC) ; tant que l'adresse est inconnue, un bandeau en haut de chaque page y renvoie |
| **Activité** | Ce qui tourne en ce moment, la délégation de `scan_code` et `scan_codebase` au serveur Controller, les réglages des agents et les moteurs de scan avec leur révocation (`settings.manage`) : voir [Activité](#activite) |
| **Utilisateurs** | Un onglet chacun : **Comptes**, avec leurs rôles et leurs projets ([comptes utilisateurs](user-accounts.md)), **Rôles** ([rôles et permissions](access-control.md)) et **Connexion OIDC**, la connexion d'entreprise ([connexion OIDC](sso.md)) (`users.manage`) |
| **Jetons** | Les jetons des agents et des pipelines ([jetons](tokens.md)) |
| **Clients MCP** | Les clients MCP qui se connectent par le navigateur ([connexion OAuth](../advanced/mcp-oauth.md#administration)) : activation de la connexion, applications enregistrées avec leurs utilisateurs, révocation (`tokens.manage`) |
| **Connecteurs** | Envoi des findings vers Jira, ServiceNow..., import depuis Artifactory ([connecteurs](connectors/index.md)) |
| **Journal d'audit** | Qui a fait quoi : décisions de triage, jetons, demandes de projet ([journal d'audit](audit-metrics.md)) ; ouvert par le bouton **Journal d'audit** d'**Activité**, dans le menu seulement pour les comptes qui ont `audit.read` sans `settings.manage` |

### Activité

La page **Activité** (`settings.manage`) montre ce qui tourne en ce moment : le diagramme
d'activité, la délégation des scans de code, les réglages des agents et les moteurs de scan. Voir [Activité](activity.md).

## Points d'attention

- **Un agent ne ferme jamais un finding.** Une icône de robot clignotante dans la colonne
  **Proposition** signale un statut proposé par un agent : une personne qui a la permission de
  triage l'applique ou le rejette. Sur la ligne d'une dépendance vulnérable, l'icône l'ouvre
  dans la page **Findings**. En haut de la page d'un projet, le bouton **Propositions à examiner**
  compte toutes ses propositions en attente et les ouvre ; il est masqué quand il n'y en a aucune.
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
