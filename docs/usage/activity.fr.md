# Activité

La page **Activité** (permission `settings.manage`) montre ce qui tourne en ce moment et se
recharge toutes les 2 secondes tant qu'elle est visible. Elle a quatre sections : le diagramme
d'activité, la délégation des scans de code, les réglages des agents et les
moteurs de scan, après une alerte quand aucun moteur de scan n'est en ligne.

![Diagramme d'activité : agents, pipelines, serveurs MCP, serveurs Controller et moteurs de scan](../assets/screenshots/activity-diagram.png)

Le bouton **Journal d'audit**, à côté d'**Actualiser**, ouvre le [journal d'audit](audit-metrics.md)
(`audit.read`). L'ancienne adresse `/ui/scan-engines` mène à cette page.

## Aucun moteur de scan en ligne

Quand les moteurs sont activés (`SECREVIEW_SCAN_ENGINE_TOKEN`) mais qu'aucun n'est actif, la page
s'ouvre sur une alerte, l'anneau du nœud du serveur Controller et son libellé de repli passent en
rouge ou en jaune, et l'entrée **Activité** du menu affiche un badge d'alerte, sur toutes les
pages :

- **rouge**, repli `refuse` (par défaut) : les scans de code des pipelines, des agents
  (`scan_codebase`) et le `scan_code` délégué sont refusés (503) ; les agents se rabattent
  sur les règles du serveur MCP, sans OpenGrep. Démarrez un moteur de scan, ou activez le repli
  (interrupteur de la section [Moteurs de scan](#moteurs-de-scan), signalé par un triangle jaune
  qui clignote pendant 5 secondes) ;
- **jaune**, repli `local` : le serveur Controller exécute lui-même les scans de code.

Pour être alerté hors de l'interface web, surveillez le résultat `unavailable` de
[`secreview_scan_engine_requests_total`](../reference/metrics.md).

## Diagramme d'activité

Le **Diagramme d'activité** montre les scans de code en cours. Il s'affiche aussi sans aucun
moteur. Il se lit de gauche à droite :

| Colonne | Contenu |
|---|---|
| Gauche | Pipelines et agents, avec les **créneaux** occupés |
| Ensuite | Les serveurs MCP par lesquels passent les agents |
| Centre | Un cercle par processus du serveur Controller en marche |
| Droite | Un cercle par moteur de scan |

Pour le lire :

- les points en mouvement sont les scans en cours ;
- les anneaux montrent les créneaux occupés ; un anneau de moteur plein signale un moteur
  occupé, qui refuse de nouveaux scans ;
- un moteur grisé, ou **Sans battement de cœur**, est arrêté ;
- un lien en pointillés avec **Scan local** signifie que le serveur MCP scanne lui-même les
  fragments de `scan_code` ;
- survolez un cercle pour voir son détail.

Chaque élément est décrit dans
[Diagramme d'activité en détail](../advanced/projects.md#diagramme-dactivite-en-detail).

![Infobulle d'un serveur MCP : ses requêtes par famille depuis son battement de cœur précédent](../assets/screenshots/activity-tooltip.png)

Une légende en haut à droite donne le bleu des icônes des nœuds où OpenGrep est activé ; les
autres couleurs du diagramme sont :

| Couleur | Signification |
|---|---|
| Bleu | Scans envoyés par les pipelines (`security-review-ci`, revues du dépôt) |
| Orange | Fragments envoyés par `scan_code`, et les scans de code des agents (`scan_code`, `scan_diff`, `scan_changes`, `scan_codebase`) |
| Aqua | Scans de dépendances (`scan_dependencies`, scan des dépendances du dépôt) |
| Violet | Rapports et triage (`save_security_report`, `propose_finding_status`, `propose_opengrep_rule`, `request_project`) |
| Gris | Lectures (les autres outils, les prompts et les ressources) |
| Jaune | Un serveur MCP et son battement de cœur (toutes les 5 s, aussitôt quand une requête d'un agent commence ou se termine) |
| Pourpre | Battement de cœur du serveur Controller (toutes les 5 s) |
| Vert | Battement de cœur d'un moteur (toutes les 5 s pendant un scan, 30 s au repos) |
| Vert clair | Un moteur connecté et inactif |
| Gris (atténué) | Un moteur sans battement de cœur récent |

Les points en mouvement sont les scans en cours ; les anneaux montrent les créneaux occupés.

## Délégation des scans de code

L'interrupteur **Le serveur MCP délègue l'analyse du code au serveur Controller** envoie les
fragments donnés à `scan_code` par les serveurs MCP à l'adresse du serveur Controller de la page
**Général** ([scans de fragments](../review/analysis/opengrep.md#scans-de-fragments-scan_code)), et
permet à `scan_codebase` de lui demander un
[ticket de scan](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase).
Il est verrouillé tant que `SECREVIEW_SCANCODE_DELEGATED` est définie, et exige une adresse du
serveur Controller connue.

## Réglages des agents

Trois réglages disent aux agents comment scanner et rédiger leurs rapports :

- **Les agents peuvent exécuter security-review-ci sur les postes** (activé par défaut) :
  désactivez-le quand les postes ne peuvent pas l'exécuter. `scan_changes` et `scan_codebase` sont
  retirés, et les agents scannent un changement avec `scan_code` ou `scan_diff`
  ([ce qui change](../review/analysis/scan-codebase.md#postes-sans-security-review-ci)) ;
- **Plus grand fichier scanné avec scan_code (lignes)** (300 par défaut) : taille du seul fichier
  modifié qu'un agent scanne avec `scan_code`
  ([scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)) ;
- **Langue des rapports** (choisie par l'agent par défaut) : langue des réponses et des rapports
  enregistrés ([langue des rapports](../reference/prompts-tools.md#langue-des-rapports)).

Un changement s'applique sans redémarrage, à la prochaine connexion, au prochain prompt ou appel
d'outil. Un agent déjà connecté garde ses instructions et sa liste d'outils jusqu'à ce qu'il se
reconnecte ; un outil retiré répond alors par une erreur qui le renvoie vers `scan_diff`. Chaque
changement des deux premiers est enregistré dans le [journal d'audit](audit-metrics.md) (`agent_scans.changed`).

`SECREVIEW_AGENT_CI_CLIENT_ENABLED`, `SECREVIEW_SCAN_CODE_MAX_LINES` et
`SECREVIEW_REPORT_LANGUAGE` l'emportent sur la page.
Définissez-les sur les deux serveurs : définies sur le seul serveur MCP, elles s'appliquent mais la
page ne le montre pas.

## Moteurs de scan

La section liste les [moteurs de scan](../advanced/architecture/scan-engine.md) enrôlés auprès du
serveur Controller : nom, version, état (actif tant que son battement de cœur est récent), URL,
créneaux libres, date d'enrôlement et dernière activité, jamais un secret.

Tant que les moteurs sont activés, l'interrupteur **Le serveur Controller scanne le code
lui-même. Active le mode Repli** décide de ce qui se passe quand aucun moteur ne répond :

- **désactivé** (par défaut) : les scans de code sont refusés (`503`), pour ne pas charger le
  serveur Controller ;
- **activé** : le serveur Controller scanne le code lui-même.

Chaque changement est enregistré dans le [journal d'audit](audit-metrics.md)
(`scan_engine_fallback.changed`). Quand `SECREVIEW_SCAN_ENGINE_FALLBACK` est définie, elle
l'emporte et l'interrupteur est verrouillé.

**Révoquer** coupe un moteur aussitôt : il ne reçoit plus de scans, et ne s'enrôle de nouveau
qu'à son redémarrage. Un moteur qui s'arrête normalement part de lui-même : rien à révoquer.
Détails : [Moteurs de scan : administration](../advanced/architecture/scan-engine.md#administration).
