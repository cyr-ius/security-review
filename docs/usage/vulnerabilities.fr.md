# Vulnérabilités

La page **Vulnérabilités** (`reports.read`) répond à deux questions :

- une nouvelle vulnérabilité vient d'être publiée : **lesquels de nos projets sont impactés ?**
- ce paquet, ou cette version du paquet, **est-il connu comme vulnérable ?**

Elle compare la [base OSV](../review/analysis/dependencies.md#base-de-vulnerabilites-hors-ligne-format-osv)
du serveur Controller aux composants du dernier scan de dépendances de chaque projet. Une
vulnérabilité publiée après ce scan est trouvée **sans rescanner**, dès que la base est mise à
jour.

## Paquets vulnérables

La page s'ouvre sur la vue **Paquets** : une ligne par version de paquet vulnérable que vos projets
utilisent.

| Colonne | Sens |
|---|---|
| **Sévérité** | La pire de ses avis ; c'est elle que compare le filtre |
| **Exploitation** | Vulnérabilité exploitée, ou EPSS le plus élevé |
| **Monter vers** | La plus basse version trouvée sans vulnérabilité connue ayant un correctif |
| **Avis**, **Projets** | Combien la touchent, combien de projets l'utilisent |

Les paquets exploités viennent d'abord, puis les pires sévérités. Dépliez une ligne pour voir les
projets, leurs fichiers et chaque avis. Quand des avis n'ont pas de correctif, la ligne indique combien
restent après la montée de version.

Une montée de version peut changer la version majeure : lisez d'abord les notes de version du paquet.

## Projets impactés

La vue **Avis** part de la vulnérabilité. Sans recherche, elle liste les avis qui touchent au moins un
de vos projets, les derniers publiés d'abord. Cliquez sur une ligne pour déplier les projets impactés : pour chacun, la version
vulnérable, le fichier, la version vers laquelle monter et le scan dont elle provient. Le bouton
dans l'en-tête de la dernière colonne déplie ou replie tous les avis de la page.

Le filtre **Projet** garde les avis qui touchent l'un des projets choisis, y compris avec une
recherche. L'adresse de la page le conserve, pour partager les vulnérabilités d'un projet ou les
mettre en favori.

Le score CVSS v3 s'affiche à côté de la sévérité. Un avis qui n'en a pas prend le plus élevé de ses
alias ; aucun score n'est affiché quand ceux-ci n'en ont pas non plus (uniquement un vecteur
CVSS v4, par exemple).

Vous ne voyez que les projets que vous pouvez lire. Le statut des findings n'est pas pris en
compte : un projet dont le risque a été accepté reste listé.

## Être prévenu d'une nouvelle vulnérabilité critique

Après chaque mise à jour de la base OSV, la [cloche](index.md#notifications) nomme les projets où
elle révèle une vulnérabilité **critique** : un nouvel avis, ou un avis devenu critique.

- Seul ce que la mise à jour change est annoncé : ni les vulnérabilités déjà connues, ni celles
  d'un projet scanné pour la première fois, ni le premier import de la base.
- La ligne disparaît quand vous cliquez sur **Marquer comme lu**, ou à la première mise à jour qui
  suit l'abandon de la version vulnérable par le projet.
- Une mise à jour interrompue par un redémarrage du serveur Controller n'annonce rien : cette page
  montre toujours l'état complet.

## Lesquelles corriger d'abord

Deux sources publiques disent à quel point une vulnérabilité risque d'être utilisée contre vous. Elles
sont **désactivées par défaut** : sur la page **Base OSV**, un administrateur active **Télécharger aussi
les données d'exploitation (CISA KEV, EPSS)**, puis clique sur **Mettre à jour** ou attend la prochaine
mise à jour.

| Affiché | Sens |
|---|---|
| **Exploitée** | Des attaquants l'utilisent déjà : elle est au catalogue KEV de la CISA |
| **EPSS 94 %** | Probabilité qu'elle soit exploitée dans les 30 prochains jours |

Corrigez d'abord les **Exploitée**, quelle que soit leur sévérité, puis triez par **Exploitation**. Un
filtre ne garde que les exploitées. La cloche les annonce aussi, même pour une vulnérabilité déjà connue.

Pas de badge ne veut pas dire pas de risque : beaucoup de vulnérabilités exploitées ne sont pas au
catalogue. Détails et import hors ligne :
[données d'exploitation](../advanced/scans.md#donnees-dexploitation-kev-et-epss).

## Rechercher un paquet ou une CVE

Saisissez dans le champ de la barre du haut : sur la page elle-même, ou depuis toute autre page
après Ctrl+Maj+K, où une CVE, une GHSA ou `paquet@version` propose d'abord la base de
vulnérabilités.

La vue **Paquets** ne cherche que dans ce que vos projets utilisent : aucun résultat n'y signifie pas
qu'une version est saine. Le lien sous les filtres lance la même recherche dans la vue **Avis**, sur
toute la base. Un identifiant CVE ou GHSA ouvre directement cette vue.

Dans la vue **Avis** :

| Saisie | Pour |
|---|---|
| `lodash` | Lister les avis des paquets dont le nom contient ce texte, le nom exact d'abord |
| `lodash@4.17.20`, `log4j-core@2.14.1` | Lister uniquement les avis qui touchent cette version (le groupe d'un artefact Maven et le scope d'un paquet npm peuvent être omis) |
| `CVE-2021-44228`, `GHSA-jfh8-c2jp-5v3q` | Trouver un avis par son identifiant ou l'un de ses alias |
| `vuln:lodash` | Depuis toute page, proposer uniquement la base de vulnérabilités |

Cette recherche porte sur toute la base, y compris les avis qui ne touchent aucun de vos projets. La
vue trie par sévérité, exploitation ou date de publication et filtre sur la sévérité.

## Export CSV

**Exporter en CSV** télécharge tous les résultats de la recherche et des filtres, pas seulement la
page affichée, avec une ligne par composant vulnérable d'un projet. Depuis la vue **Paquets**, le fichier donne la
version vers laquelle monter (`upgrade`) et les avis restants (`unresolved`). La colonne `status` distingue
les lignes :

| `status` | Ligne |
|---|---|
| `affected` | Un projet utilise une version vulnérable du paquet |
| `none_known` | L'avis a été trouvé par la recherche mais ne touche aucun projet vérifié |
| `not_checked` | Les dépendances du projet sont inconnues : il peut être impacté |

Le fichier est en UTF-8, séparé par des virgules : si votre tableur n'affiche qu'une colonne,
importez-le en choisissant ce séparateur. Un texte qu'un tableur exécuterait comme une formule
commence par une apostrophe (`'@scope/paquet`). Au-delà de 5 000 avis ou 50 000 lignes, l'export
est coupé, et la page le signale.

## Projets non vérifiés

Un projet dont les dépendances sont inconnues **peut être impacté** : la page compte et nomme ces
projets au lieu de les présenter comme sains. Pour qu'un projet soit vérifié, enregistrez son scan
de dépendances depuis son pipeline, à chaque changement de la branche par défaut :

```bash
security-review-ci scan-deps uv.lock web/package-lock.json --project my-project --save
```

- Seuls les scans enregistrés par [`security-review-ci`](../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps)
  conservent les composants (jusqu'à `SECREVIEW_MAX_DEPENDENCY_INVENTORY`), pas une revue
  enregistrée par un agent.
- La page lit le dernier scan de la branche par défaut du projet, ou de toute branche quand la
  branche par défaut est inconnue ou n'a jamais été scannée. Plusieurs scans d'un même commit
  s'additionnent.
- Seules les versions exactes sont comparées : scannez le lockfile ou un SBOM, car une plage
  (`requests>=2`) n'a pas de version.
- La [purge](../advanced/database.md#conservation-des-rapports-sans-findings) conserve ces scans,
  même sans findings.
- Une application déjà en production, sans pipeline, peut être vérifiée
  à partir d'Artifactory, dans l'[interface web](connectors/artifactory.md) ou avec un
  [script](../advanced/delivered-images.md).

La date de publication (**Publié le**) et le score CVSS sont vides pour les avis importés avant la
version 15.15, jusqu'à la prochaine mise à jour de la base.

## API REST

Un script peut lire les mêmes données, par exemple pour surveiller les nouveaux avis : voir
[API des vulnérabilités](../advanced/reports/triage-api.md#api-des-vulnerabilites).
