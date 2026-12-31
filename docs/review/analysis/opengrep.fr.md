# Moteur OpenGrep

OpenGrep est un second moteur d'analyse, facultatif, lancé par le serveur Controller. Il suit une
valeur à travers le code : il trouve donc des failles qu'une règle ligne par ligne manque, comme
une injection qui traverse plusieurs fonctions.

Il s'exécute pendant un scan de code complet (`security-review-ci scan-codebase`). Le scanner
intégré reste actif et inchangé. Les findings des deux moteurs vont dans le même rapport et le même
export SARIF ; les identifiants des règles OpenGrep commencent par `OPENGREP:`
(`OPENGREP:secreview.python.taint-sql`).

Fonctionnement interne, mémoire, concurrence, réglages et API :
[OpenGrep en détail](../../advanced/opengrep.md).

## Ce que couvre l'analyse statique

- **Langages** : Java, Kotlin, Python, JavaScript/TypeScript, C#, Go, Rust, PHP et Ruby.
- **Règles** : 297, dont 165 de propagation (taint), qui suivent une valeur jusqu'à un appel
  dangereux ([règles par défaut](#regles-par-defaut)).
- **Flux de données** : d'une fonction à l'autre dans un fichier et, dans un scan du dépôt, d'un
  fichier à l'autre ([analyse entre fichiers](#analyse-entre-fichiers)).
- **Efficacité** : [mesurée sur l'OWASP Benchmark](../../reference/detection-benchmark.md).

!!! warning "Ses limites"
    - Il ne construit pas de modèle complet du programme (graphe d'appels complet, injection de
      dépendances, réflexion).
    - Il ne voit ni la logique métier ni un contrôle absent : cela reste le travail de la revue par
      l'IA et d'une relecture humaine.
    - Sans OpenGrep, le scan par motifs ne produit que des **pistes**, avec des faux positifs.
    - Les dépendances ont leur propre [analyse](dependencies.md), qui n'est pas une SCA complète.

    Toutes les limites : [Sécurité et limites](../../reference/security.md#limites-connues).

## Activer OpenGrep

OpenGrep est **désactivé par défaut**, pour limiter la mémoire du serveur Controller.

### Image Docker

L'[image Docker](../../advanced/deployment/docker.md#images-publiees) embarque OpenGrep. Définissez
cette variable sur le serveur Controller, et sur les
[moteurs de scan](../../advanced/architecture/scan-engine.md) si vous en avez :

```bash
SECREVIEW_OPENGREP_ENABLED=true
```

### Paquet PyPI

1. Installez OpenGrep vous-même.
2. Définissez `SECREVIEW_OPENGREP_ENABLED=true`.
3. S'il n'est pas dans `/usr/local/bin`, donnez son chemin dans `SECREVIEW_OPENGREP_BINARY`.

## Configuration

Une fois activé, OpenGrep s'exécute dès qu'au moins une règle est installée. Les
[règles par défaut](#regles-par-defaut) sont installées à chaque démarrage.

Les variables que vous changerez le plus souvent, sur le serveur Controller :

| Variable | Défaut | Effet |
|---|---|---|
| `SECREVIEW_OPENGREP_ENABLED` | `false` | Active OpenGrep |
| `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` | `600` | Durée maximale d'un scan |
| `SECREVIEW_OPENGREP_MAX_MEMORY_MB` | `2048` | Mémoire d'un scan, en Mio |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` | `1` | Scans exécutés en même temps |

Toutes les variables sont listées dans les
[variables de réglage](../../advanced/opengrep.md#variables-de-reglage).

## Scans de fragments (`scan_code`)

Par défaut, `scan_code` applique seulement les règles du serveur MCP : OpenGrep ne s'exécute pas.

Pour ajouter OpenGrep, déléguez ces scans au serveur Controller. Le fragment lui est alors envoyé,
il le scanne avec ses règles et OpenGrep, et n'enregistre rien.

Un administrateur active la délégation de l'une de ces façons :

- dans l'interface web, page **Activité** : interrupteur **Le serveur MCP délègue l'analyse de code
  au serveur Controller** (section **Délégation des scans de code**) ;
- ou avec `SECREVIEW_SCANCODE_DELEGATED` sur le serveur Controller, ce qui verrouille
  l'interrupteur.

Le même interrupteur est nécessaire à
[`scan_codebase`](scan-codebase.md#scan-lance-par-lagent-scan_codebase). Si le serveur Controller
ne répond pas, `scan_code` revient aux règles locales et dit pourquoi. Voir la
[délégation en détail](../../advanced/opengrep.md#delegation-des-scans-de-fragments).

## Analyse entre fichiers

Un scan de code suit une valeur d'un fichier à l'autre : un paramètre lu dans une route, passé à un
service, puis utilisé dans une requête. Le finding est signalé sur l'appel dangereux.

Elle est **activée par défaut**. Elle ne s'applique pas à un fragment isolé (`scan_code`, ou un
fichier enregistré dans l'IDE). Un
[scan d'un changement](scan-codebase.md#scan-dun-changement-scan_changes-scan_diff) l'utilise.

Pour inclure vos propres règles de propagation, ajoutez cette option :

```yaml
    mode: taint
    options:
      taint_interfile: true
```

Elle coûte du temps et de la mémoire. Sur un gros projet, augmentez
`SECREVIEW_OPENGREP_MAX_MEMORY_MB` et `SECREVIEW_OPENGREP_TIMEOUT_SECONDS`, ou définissez
`SECREVIEW_OPENGREP_INTERFILE=false`. Mesures et replis :
[analyse entre fichiers en détail](../../advanced/opengrep.md#analyse-entre-fichiers).

## Règles par défaut

Security Review fournit 297 règles OpenGrep écrites pour le projet (Apache-2.0). Elles complètent
les [règles intégrées](../rules.md) avec trois sortes de contrôles :

- **flux de données** : une saisie de l'utilisateur qui atteint un appel dangereux (SQL, commande,
  chemin de fichier, URL sortante...) ;
- **structure** : une option absente (Dockerfile sans `USER`) ou une combinaison risquée (CORS avec
  toute origine et identifiants) ;
- **gestion des erreurs** : un contrôle de sécurité qui répond oui en cas d'erreur, ou le détail
  d'une erreur envoyé au client.

Une valeur relue depuis la base, un fichier ou un cache n'est pas suivie. Voir
[ce que suivent les règles](../../advanced/opengrep.md#ce-que-suivent-les-regles-par-defaut).

| Langage (répertoire) | Règles |
|---|---|
| Python (`python`) | 42 |
| Java, Spring (`java`) | 43 |
| JavaScript, TypeScript, Angular (`javascript`) | 35 |
| Go (`go`) | 26 |
| C#, ASP.NET Core (`csharp`) | 34 |
| PHP : PHP pur, Laravel, Symfony (`php`) | 25 |
| Ruby, Rails (`ruby`) | 21 |
| Kotlin : Spring, Ktor, Android (`kotlin`) | 26 |
| Rust (`rust`) | 16 |
| TypeScript : NestJS, Prisma, TypeORM (`typescript`) | 5 |
| Dockerfile (`dockerfile`) | 6 |
| GitHub Actions (`github-actions`) | 12 |
| Kubernetes (`kubernetes`) | 3 |
| Terraform (`terraform`) | 3 |

Les contrôles de chaque langage sont listés dans les
[règles par défaut par langage](../../advanced/opengrep.md#regles-par-defaut-par-langage).

### Mettre à jour et réinstaller

À chaque démarrage, le serveur Controller ajoute les nouvelles règles par défaut et met à jour
celles que vous n'avez pas modifiées. Une règle que vous avez modifiée ou supprimée n'est pas
touchée.

Pour les installer à la demande :

```bash
security-review-controller opengrep list                          # bundled rules by language
security-review-controller opengrep install                       # every language
security-review-controller opengrep install --language python --language javascript
security-review-controller opengrep install --overwrite           # after an upgrade
```

Une règle existante est conservée, sauf avec `--overwrite`. La commande affiche les identifiants
installés, remplacés et ignorés (JSON). Dans un conteneur, lancez-la dans le serveur Controller :
`docker compose exec controller security-review-controller opengrep install`.

!!! note "Mise à niveau depuis une version qui gardait les règles en fichiers"
    Les fichiers de règles sont importés une fois en base, au premier démarrage. Voir la
    [mise à niveau depuis les fichiers](../../advanced/opengrep.md#mise-a-niveau-depuis-les-fichiers-de-regles).

## Gestion des règles depuis l'interface web

Ouvrez l'onglet **Règles OpenGrep** de la page **Règles** (`/ui/rules/opengrep`).

| Permission | Ce que vous pouvez faire |
|---|---|
| `rules.read` | Lire les règles YAML |
| `rules.manage` | Créer, modifier, valider et supprimer des règles |

Le tableau montre l'identifiant, le message, la CWE, le langage, la sévérité et la date de dernière
modification. Vous pouvez chercher, filtrer par langage et par sévérité, et trier.

La sévérité vient de la règle : `ERROR` donne **Élevée**, `WARNING` **Moyenne**, `INFO` **Faible**.

Le crayon (l'œil avec `rules.read` seul) ouvre la règle, avec **Valider**, **Enregistrer la règle**
et **Supprimer la règle**.

Chaque règle contient exactement une règle OpenGrep, dont l'identifiant YAML est celui de la règle.
Aucune règle n'est téléchargée d'une source distante. La créer ou la modifier demande l'exécutable
OpenGrep sur le serveur Controller (voir
[validation](../../advanced/opengrep.md#stockage-et-validation-des-regles)).

## Règles proposées par les agents

Quand un problème confirmé suit un motif que le scan a manqué, l'agent peut proposer une règle
(`propose_opengrep_rule`, voir [outils](../../reference/prompts-tools.md#outils)), avec sa raison et
son code de test.

**La règle n'est pas installée** : elle attend une personne.

1. Ouvrez l'onglet **Règles OpenGrep**. Les propositions en attente sont en haut, et leur nombre
   s'affiche à côté de **Règles** dans le menu.
2. Cliquez sur **Examiner** : vous voyez le projet, l'auteur, la raison, le résultat du test et le
   code de test.
3. Corrigez le YAML au besoin (pas son identifiant) et validez-le.
4. Choisissez **Approuver et installer**, ou **Rejeter** avec un motif facultatif.

Il faut `rules.manage` et une personne connectée à l'interface web. Un agent ne peut pas approuver
sa propre règle. Cas de refus :
[ce qui est refusé](../../advanced/opengrep.md#regles-proposees-par-les-agents).

### Test d'une règle proposée

Avant d'enregistrer la proposition, le serveur Controller exécute la règle sur son code de test. Un
commentaire `ruleid: <id>` ou `ok: <id>` s'applique à la ligne suivante :

```python
# ruleid: acme.python.unsafe-template
render_template_string(request.args.get("t"))
# ok: acme.python.unsafe-template
render_template("page.html")
```

| Résultat | Effet |
|---|---|
| Réussi | Chaque ligne `ruleid:` est détectée et aucune ligne `ok:`. Affiché **Réussi** |
| En échec | **Proposition refusée** : l'agent corrige la règle et la propose à nouveau |
| Non testée | Le test n'a pas pu s'exécuter. Enregistrée comme **Non testée**, avec la raison |

Un test réussi n'approuve pas la règle : une personne décide toujours. Voir le
[déroulement du test](../../advanced/opengrep.md#test-dune-regle-proposee).

## Sécurité opérationnelle

- Lancez le serveur Controller avec l'utilisateur non privilégié `secreview`, avec des limites de
  processeur, de mémoire et de processus sur son conteneur.
- Seuls les administrateurs doivent changer les règles : traitez un changement comme sensible.
- Une réponse `503` signifie qu'OpenGrep est occupé ou indisponible : réessayez plus tard.
- Si des règles sont installées mais qu'OpenGrep est absent ou échoue, le scan du code **échoue**.
  Il n'annonce jamais un succès avec les seules règles intégrées.

!!! warning "Un scan réussi peut être incomplet"
    Quand la mémoire ou le temps manque, OpenGrep abandonne des règles. Le scan réussit et le dit :
    avertissement de `security-review-ci`, `incomplete_rules` dans la réponse et le rapport. Une
    politique peut [bloquer la gate](../policies.md#scans-de-code-incomplets). Voir les
    [très gros projets](../../advanced/architecture/scan-engine.md#duree-et-memoire-dun-scan).
