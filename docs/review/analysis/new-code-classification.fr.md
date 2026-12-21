# Classification du nouveau code

Cette page définit la prochaine évolution de l'analyse des pull requests. Elle distingue le
comportement déjà implémenté de la classification fondée sur le diff qui reste à développer.

## Comportement actuel

Un scan complet lit tous les fichiers éligibles transmis par
`security-review-ci scan-codebase`. Le Controller exécute le scanner intégré et, lorsqu'il est
activé, OpenGrep. OpenGrep peut effectuer une analyse taint intra-fichier et inter-fichiers ;
cette dernière nécessite le contexte du dépôt et ne doit pas être remplacée par un scan des seuls
fichiers modifiés.

La commande actuelle `security-review-ci gate --new-only` effectue une **comparaison avec un
référentiel de findings**, pas une analyse du nouveau code ligne par ligne :

- les findings de la branche de la pull request sont comparés à ceux déjà enregistrés sur la
  branche cible ou dans les rapports sans branche ;
- la comparaison utilise le fingerprint du finding, qui ignore volontairement les numéros de
  ligne ;
- un finding absent de la référence de la branche cible est nouveau, même si sa ligne source est
  hors du diff ;
- un finding déjà connu sur la branche cible est considéré comme existant, même si la PR modifie
  du code qui influe sur son exploitabilité.

Ce mécanisme évite qu'une pull request soit bloquée par tous les problèmes historiques. Il ne
prouve pas qu'une PR a introduit une vulnérabilité et ne sait pas identifier la modification d'une
source ou d'une étape intermédiaire d'un chemin taint lorsque le sink reste inchangé.

## Comportement cible

Séparer le **périmètre d'analyse** du **périmètre de la gate** :

1. Analyser le snapshot complet du dépôt au commit de la pull request.
2. Conserver les éléments de preuve des moteurs, notamment les chemins taint lorsqu'ils sont
   disponibles.
3. Calculer les changements Git par rapport à un commit de base explicite.
4. Classifier les findings indépendamment des moteurs SAST.
5. Appliquer la politique du projet à la classification choisie sans supprimer ni masquer les
   findings existants de la vue globale.

Le scan complet reste la référence de précision. Un scan limité aux fichiers modifiés ne doit
jamais remplacer l'analyse du programme entier lorsque le flux de données inter-fichiers est
nécessaire.

## Modèle de classification

Le classificateur doit retourner un résultat explicite et une raison, pas seulement un booléen :

| Classification | Signification | Comportement de la gate |
|---|---|---|
| `new` | Des preuves montrent que la PR a introduit le finding ou modifié une partie pertinente de son chemin d'exploitation | Comptabilisé dans la gate New Code |
| `existing` | Le même problème est présent dans le snapshot de base et la PR n'a pas modifié d'élément pertinent | Non comptabilisé dans la gate New Code |
| `indeterminate` | Les preuves ne suffisent pas à conclure (référence absente, scan incomplet, chemin non pris en charge, etc.) | Ne jamais le considérer silencieusement comme existant |

La première implémentation doit conserver le mécanisme de référence par fingerprint comme solution
de compatibilité. Elle doit indiquer la méthode de classification utilisée. Un futur mode strict
pourra faire échouer la gate sur les cas `indeterminate` ; d'ici là, ces cas doivent apparaître
dans le résultat de la gate et les logs, afin qu'une référence absente ou une analyse incomplète
ne soit pas prise pour un résultat propre.

### Éléments de preuve à conserver

Un finding normalisé doit conserver, lorsque disponibles :

- le moteur et sa version, l'identifiant de règle et l'identité du jeu de règles ;
- le fingerprint stable et l'emplacement courant ;
- les emplacements de la source et du sink pour les findings taint ;
- les appels intermédiaires ou étapes de propagation dans leur ordre ;
- les étapes de sanitization ou de validation lorsque le moteur les fournit ;
- les informations de complétude (par exemple, dépassement d'une limite de profondeur ou de
  temps de l'analyse inter-fichiers).

Ne pas inventer de chemin de propagation lorsqu'un moteur ne renvoie qu'un match sur le sink.
Les preuves propres à chaque moteur doivent rester facultatives et versionnées ; les moteurs sans
support des chemins continuent à produire des findings ordinaires.

### Quand un finding est-il nouveau ?

Un finding est nouveau lorsque son identité est absente du snapshot de base, ou lorsque la
comparaison des preuves entre la base et la tête établit qu'une partie pertinente de son chemin
d'exploitation a été introduite ou modifiée par la PR.

| Modification | Résultat attendu |
|---|---|
| Ajout d'un nouveau sink vulnérable | New |
| Nouvelle connexion entre une source existante et un sink existant | New, si le moteur fournit des preuves suffisantes |
| Modification d'une fonction intermédiaire qui permet à une donnée non fiable d'atteindre le sink | New, si les preuves établissent le changement |
| Modification sans rapport dans un fichier contenant un ancien finding | Existing |
| Déplacement de la ligne du finding sans changement de son identité ni de son chemin | Existing |
| Rapport de base absent ou scan incomplet | Indeterminate, pas automatiquement Existing |

La modification d'un fichier ne suffit pas à classer tous ses findings comme nouveaux. De même,
la ligne du sink n'est pas le seul signal possible : un chemin taint peut devenir exploitable
parce que sa source ou une étape intermédiaire a changé.

## Séquence d'implémentation

### 1. Audit et contrats

- Conserver le scan complet et le comportement actuel de la gate par fingerprint.
- Documenter précisément les éléments retournés par chaque moteur.
- Définir une représentation neutre et versionnée des preuves optionnelles de chemins taint.
- Définir le comportement en cas de référence absente ou de scan incomplet.

### 2. Séparation analyse / classification

- Garder le diff Git et la résolution des commits dans le client CI ou un composant dédié à Git.
- Garder les moteurs SAST indépendants des branches et des politiques de pull request.
- Ajouter un service de classification consommant les findings normalisés, les preuves base/tête
  et les plages modifiées.
- Séparer le résultat de classification de l'identité du finding et de son statut de triage.

### 3. Classification fondée sur le diff

- Calculer le merge-base et les plages modifiées à partir de l'historique Git disponible en CI.
- Comparer les snapshots de scan de base et de tête, pas uniquement la liste actuelle des findings.
- Classer comme nouveau un finding dont l'identité est nouvelle ou dont une étape pertinente du
  chemin de propagation a changé.
- Conserver le mode par fingerprint pour les anciens rapports et les moteurs sans données de
  chemin.
- Ajouter à la réponse de la gate la méthode, la raison et les informations de confiance /
  complétude de la classification.

### 4. Validation

Créer des dépôts fixtures déterministes et tester au minimum :

- ancien finding inchangé ;
- nouveau code vulnérable dans un fichier ajouté ;
- modification sans rapport dans un fichier contenant un ancien finding ;
- nouvelle source reliée à un ancien sink ;
- changement d'une fonction intermédiaire dans un chemin taint ;
- déplacement de ligne et renommage de fichier ;
- rapport de base absent, historique Git superficiel et scan moteur incomplet ;
- limite de profondeur ou de temps inter-fichiers.

Le classificateur ne doit pas déclarer un finding `existing` uniquement parce que son fingerprint
apparaît dans un ancien rapport lorsque la PR a modifié des preuves pertinentes du chemin.

### 5. Performance, après la précision

Uniquement après validation du scan complet et des tests de classification :

- mettre en cache les résultats par commit, version du moteur et empreinte du jeu de règles ;
- invalider les résultats à partir d'un graphe de dépendances explicite ;
- recalculer les unités affectées lorsque le moteur le permet ;
- comparer périodiquement les résultats incrémentaux à un scan complet propre.

La modification d'une fonction partagée peut invalider les appelants dans d'autres fichiers.
L'invalidation du cache doit suivre le graphe de dépendances, pas seulement la liste des fichiers
modifiés. Le scan complet reste le recours lorsque la validité du cache ne peut être établie.

## Compatibilité et déploiement progressif

- Ne pas modifier le sens des fingerprints existants ni les décisions de triage.
- Ne pas modifier le comportement actuel de `--new-only` avant d'avoir une couverture de tests
  équivalente ou supérieure pour le classificateur fondé sur le diff.
- Introduire le nouveau mode derrière une option ou un feature flag explicite.
- Conserver les findings globaux dans les tableaux de bord, rapports, exports SARIF et indicateurs
  de posture du projet.
- Enregistrer le commit de base, le commit de tête, les versions des moteurs, l'identité des
  règles et la complétude de l'analyse pour chaque évaluation diff-aware de la gate.

L'invariant essentiel : **analyser le programme entier pour son contexte ; classifier les
changements séparément ; bloquer uniquement sur les findings réellement introduits par la
modification.**
