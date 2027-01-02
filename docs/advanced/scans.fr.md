# Scans en détail

Cette page explique le fonctionnement interne des scans. Pour les lancer, voir
[l'analyse du code complet](../review/analysis/scan-codebase.md) et
[l'analyse des dépendances](../review/analysis/dependencies.md). Le moteur OpenGrep a
[sa propre page](opengrep.md).

## Scan du code

### Sélection des fichiers

Les fichiers viennent de `git ls-files` (suivis et non suivis non ignorés : `.gitignore` est
respecté). Hors dépôt git, ou avec `--no-git`, l'arborescence est parcourue en ignorant
`node_modules`, `.venv`, `dist`, `build`, `target`, `obj`, etc.

Le langage est déduit du nom :

- **Code** : `.py`, `.java`, `.go`, `.cs`/`.cshtml`/`.razor`, `.rs`, `.php`, `.rb`/`.erb`/`.rake`,
  `.kt`/`.kts`, `.ts`, `.js`, `.vue` ;
- **Templates** : `.html`, `.twig`, `.jinja`/`.jinja2` ;
- **Configuration et CI/CD** : `AndroidManifest.xml`, `network_security_config*.xml`,
  `.tf`/`.tfvars`, `.yml`/`.yaml`, `.properties`, `.toml`, `.env*`, `Dockerfile*`, `Jenkinsfile`,
  `.gitlab-ci.yml` ;
- **Fichiers des agents IA** : `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
  `copilot-instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `*.mdc`,
  `*.instructions.md`, `*.prompt.md`, `*.md` sous `.claude/`, `.cursor/`, `.windsurf/` ou
  `.clinerules/`.

Les fichiers des agents IA sont analysés pour y trouver du texte caché et des instructions
injectées (règles `AI-*`). Les lockfiles, `*.min.js` et `*.d.ts` sont ignorés. Seuls ces fichiers
sont envoyés.

Les fichiers sont écartés de deux façons :

- `--exclude GLOB` (répétable) : seulement comptés ;
- signalés : les fichiers au-delà de `--max-file-bytes` (1 Mio par défaut), les binaires, les liens
  symboliques et les fichiers atteints par un dossier lié (hors du dossier scanné).

### Commits exacts

Avec `--save` et `--commit`, le rapport enregistre les motifs `--exclude` et si l'arbre scanné est
exactement ce commit (arbre git propre, `HEAD` est ce commit). Le rapport d'un arbre modifié est
marqué non exact, c'est signalé sur stderr, et la
[gate diff-aware](architecture/ci.md#snapshots-exacts) l'ignore.

### Reprise des résultats récents

Un pipeline envoie souvent des fichiers inchangés depuis un scan récent : commit de documentation sur
des fichiers exclus, pipeline relancé, fusion. Le serveur Controller reprend alors les
correspondances de ce scan au lieu de relancer les règles et OpenGrep. La réponse, le journal SARIF,
le verdict et les droits sont ceux de n'importe quel scan, et `--save` enregistre toujours un
rapport, sur le nouveau commit.

**Identiques** veut dire tout ceci :

- mêmes chemins, langages et contenus (un seul fichier modifié relance tout le scan) ;
- mêmes règles actives et règles OpenGrep ;
- mêmes réglages et même exécutable OpenGrep ;
- même version de Security Review.

Ce qui est gardé :

- les correspondances seulement, jamais le contenu d'un fichier ;
- dans la mémoire du processus du serveur Controller : au plus 256 résultats et 32 Mio, pendant
  `SECREVIEW_SCAN_CACHE_TTL_SECONDS` (un jour par défaut, `0` désactive la reprise) ;
- un redémarrage vide ce cache, et chaque réplica a le sien.

Un scan en échec, ou dans lequel OpenGrep a
[abandonné des règles](../review/analysis/opengrep.md#securite-operationnelle), n'est jamais repris.
Un fragment de `scan_code` non plus. Avec des
[moteurs de scan](architecture/scan-engine.md#fichiers-deja-scannes), un résultat est repris tant que
le moteur qui l'a trouvé est actif.

Seul le scan est évité : le client envoie toujours tous les fichiers et attend son tour dans la
[file d'attente](architecture/ci.md#file-dattente-des-scans-de-code).

Mesuré sur 200 commits de chaque projet, le temps de scan évité est de 8 % (Gitea), 23 % (Django) et
42 % (Spring Boot).

### Contenu d'un scan enregistré

Un rapport `scan-codebase` contient :

- au plus `SECREVIEW_MAX_FINDINGS_PER_REPORT` findings, les plus sévères d'abord ;
- dans `scope`, la liste des fichiers non analysés ;
- le libellé du jeton, comme appareil qui l'a enregistré ;
- comme auteur, l'utilisateur d'un jeton `ci` personnel, sinon le nom donné avec `--author` ;
- le contexte donné par `--repository`, `--branch` et `--commit`.

La page **Rapport** liste les fichiers dans une section dépliable **Fichiers scannés** : langage,
lignes et nombre de pistes de chaque fichier scanné, et motif de chaque fichier non scanné.
`get_security_report` ne renvoie pas cette liste.

Avec `--save --format sarif`, le journal SARIF porte les identifiants des findings enregistrés. Sans
politique de sécurité, le seuil de blocage est celui des findings à corriger des projets sans
politique, sinon `high`.

## Scan lancé par l'agent

L'agent appelle `scan_codebase` avec le projet et le nom de la branche, obligatoire pour tous les
scopes (`all`, `code` ou `deps`).

- Le serveur MCP relaie son jeton (accès OAuth ou jeton `mcp` personnel) au serveur Controller, qui
  émet le ticket.
- La délégation est activée par `SECREVIEW_SCANCODE_DELEGATED` ou par l'interrupteur de la page
  [**Activité**](../usage/activity.md), qui couvre `scan_code` et `scan_codebase`
  ([délégation](opengrep.md#delegation-des-scans-de-fragments)).
- La commande scanne le code et les dépendances, ou l'un des deux avec `scope` `code` ou `deps`.
- `uvx` exécute le [client servi par le serveur Controller](architecture/ci.md#depuis-le-serveur-controller)
  sans l'installer, à la version du serveur MCP (`X.Y.Z`).
- Le ticket passe par l'entrée standard, jamais par la ligne de commande.
- L'agent n'ajoute `--commit` que si l'arbre de travail est propre (`git status --porcelain`
  n'affiche rien), sinon le scan est enregistré comme non exact.

Le serveur Controller enregistre un rapport `scan-codebase`, et un rapport `dependency-scan` avec
`--with-deps`, qui trouve lui-même les manifestes, lockfiles et SBOM. `--format summary` n'affiche que
les compteurs et les fichiers et règles qui ont le plus de correspondances, pour que l'agent ne
charge pas chaque correspondance dans son contexte.

### Le ticket de scan

- Il est à usage unique et valable `SECREVIEW_SCAN_TICKET_TTL_SECONDS` (600 secondes par défaut).
- Il n'atteint que le scan du code et le scan des dépendances de son projet, **une fois chacun**
  (seulement le scan de `scope` quand l'agent demande `code` ou `deps`).
- Il a les droits du jeton qui l'a demandé, relus à chaque usage : seul un utilisateur qui peut
  enregistrer des rapports sur le projet (`reports.write`) en obtient un.
- Il passe par le contexte du modèle, qui le recopie dans la commande : il ne vaut plus rien une fois
  utilisé ou expiré ([sécurité](../reference/security.md#securite-du-serveur-lui-meme)).

### Rapports liés

L'outil renvoie aussi un `review_group` : l'identifiant du ticket, qui n'est pas un secret.

- Les rapports des scans enregistrés avec le ticket le portent.
- L'agent le passe à `save_security_report` pour sa propre revue.
- La page **Rapport** de chacun affiche alors les autres sous **Rapports liés** (par exemple le
  `scan-codebase`, le `dependency-scan` et le `codebase-review` d'une même revue).
- Un `review_group` déclaré par l'agent n'est gardé que si un ticket ou un rapport du même projet le
  porte. Sinon le rapport est enregistré sans lui, avec un avertissement.

## Règles et checklists de `codebase-review`

- **Règles** : appliquées par le scan. `security-review-ci scan-codebase` applique toutes les règles
  actives de la base (intégrées et internes), et `scan_code` fait de même fichier par fichier. Leurs
  correspondances sont des pistes que l'agent confirme ou écarte en lisant le code.
- **Checklists** : incluses dans le prompt : celles des `languages` donnés, puis `api`, `config` et
  `cicd`, les checklists `*` (tous langages) et `company`. Les autres sont citées, pour que l'agent
  les récupère avec `get_review_checklist` quand elles s'appliquent
  ([détails](../review/checklists.md#checklists-des-prompts-de-revue)).

Le rapport liste les fichiers lus dans `files_reviewed`. Avec le `review_group` des scans, il liste
aussi les fichiers avec des pistes que l'agent n'a pas lus
([couverture de la revue](../reference/prompts-tools.md#couverture-de-la-revue)).

## Scans d'un changement

### Seuil de taille de `scan_code`

Le seuil compte les lignes du fichier entier, et non les lignes modifiées : le modèle recopie le
fichier dans l'appel. Avec `0`, l'agent préfère toujours `scan_changes`, sinon `scan_diff`. C'est une
consigne donnée à l'agent : `scan_code` scanne quand même un contenu plus long, avec un rappel dans sa
réponse. Dès deux fichiers, `scan_changes` est préféré quelle que soit leur taille, car il suit les
données de l'un à l'autre.

### Fichiers d'un scan de changement

`scan_changes` renvoie une commande avec un ticket à usage unique, qui lance
`security-review-ci scan-codebase . --changed`.

- Elle prend les fichiers modifiés depuis la base commune avec l'upstream de la branche (sinon la
  branche par défaut d'`origin`, sinon `HEAD`) : fichiers commités, modifiés et nouveaux.
- Elle lit les imports sur le poste et ajoute les fichiers les plus proches que les fichiers modifiés
  importent ou qui les importent : deux niveaux, au plus 30 fichiers et 300 000 caractères, tests
  exclus.
- Ces fichiers ne servent qu'à suivre les données. Une piste dans un fichier non modifié n'est
  signalée que si les données passent par un fichier modifié. Les étapes du flux sont affichées sous
  la piste.
- Le résultat n'est jamais un snapshot du dépôt pour la gate.
- Les imports sont reconnus par leur nom en Python, TypeScript/JavaScript, Java, Kotlin, Go, C#, PHP,
  Ruby et Rust. Un lien qu'ils ne montrent pas (injection de dépendance par une chaîne, réflexion) ou
  au-delà des plafonds est manqué : le scan de tout le dépôt par le pipeline le couvre.

### Scan d'un diff

`scan_diff` prend la sortie de `git diff -W <base>` (`-W` montre les fonctions entières). Le serveur
reconstruit les nouvelles lignes de chaque fichier, les scanne comme un fragment et donne les numéros
de ligne du fichier. `added` dit si une piste est sur une ligne ajoutée par le changement. Au plus 50
fichiers et `SECREVIEW_MAX_CONTENT_CHARS` caractères.

### Postes sans client : un guide, pas un contrôle

Le réglage des postes sans `security-review-ci` guide les agents. Ce n'est pas un contrôle d'accès :
les routes du serveur Controller ne changent pas. Les pipelines scannent toujours tout le dépôt et
suivent les données entre fichiers.

## Scan des dépendances

### Détail par écosystème

| Écosystème | Fichier à privilégier |
|---|---|
| [Go](#go) | `go.mod` |
| [Rust](#rust-cratesio) | `Cargo.lock` |
| [.NET](#net-nuget) | `packages.lock.json` |
| [PHP](#php-packagist) | `composer.lock` |
| [Ruby](#ruby-rubygems) | `Gemfile.lock` |
| [Dart / Flutter](#dart-flutter-pub) | `pubspec.lock` |
| [Elixir / Erlang](#elixir-erlang-hex) | `mix.lock` |

Dans un `uv.lock`, le projet lui-même et les membres de son workspace (sources `editable` ou
`virtual`) ne sont pas des dépendances et sont ignorés. Toute autre source `git`, `url`, `path`,
`directory` ou `editable` lève `DEP-003`.

#### Go

- Depuis Go 1.17, `go.mod` liste tous les modules de la compilation (`// indirect` compris) à leur
  version sélectionnée : il est traité comme un lockfile.
- Les directives `replace` sont appliquées : un fork lève `DEP-003`, un chemin local `DEP-007`.
- Les pseudo-versions (`v0.0.0-<date>-<commit>`) sont comparées par date.
- La bibliothèque standard (directives `go` et `toolchain`) n'est pas vérifiée : utilisez
  `govulncheck`.

#### Rust (crates.io)

- `Cargo.lock` : toutes les crates de la compilation, transitives comprises ; les membres du
  workspace sont ignorés.
- Une source `git` lève `DEP-003`, un autre registre `DEP-005`.
- `Cargo.toml` ne contient que des plages (`"1.0"` vaut `^1.0`) : il est contrôlé pour l'hygiène
  (`*`, `git`, `path`, `registry`, `[patch]`, `workspace = true`).

#### .NET (NuGet)

- `packages.lock.json` : les paquets de chaque framework cible sont vérifiés.
- Dans un `*.csproj`, `Version="1.2.3"` est la version restaurée (la plus basse applicable) et elle
  est vérifiée.
- Les versions flottantes (`1.*`) lèvent `DEP-002` ; les versions gérées dans
  `Directory.Packages.props` ou par une propriété MSBuild lèvent `DEP-009`.
- `nuget.config` est contrôlé pour les sources HTTP (`DEP-004`) et pour plusieurs sources sans
  `packageSourceMapping` (`DEP-005`, confusion de dépendances).

#### PHP (Packagist)

- `composer.lock` : tous les paquets, `packages-dev` compris (marqués `dev`).
- Un paquet verrouillé sur une branche (`dev-main`) lève `DEP-002`, un téléchargement en HTTP
  `DEP-004`.
- `composer.json` ne contient que des contraintes : il est contrôlé pour l'hygiène (`*`, `dev-*`,
  absence de borne haute, dépôts `vcs` / `path` / `composer` supplémentaires, `secure-http: false`,
  scripts d'installation).
- `php`, `ext-*` et `lib-*` sont ignorés.

#### Ruby (RubyGems)

- `Gemfile.lock` : toutes les gems du bundle, transitives comprises.
- Un suffixe de plateforme (`-x86_64-linux`) est retiré de la version.
- Les gems d'une section `GIT` lèvent `DEP-003`, d'une section `PATH` `DEP-007`.
- Une source autre que rubygems.org lève `DEP-005`, en HTTP `DEP-004`.
- Le `Gemfile` n'est pas lu.

#### Dart / Flutter (Pub)

- `pubspec.lock` : tous les paquets hébergés, transitifs compris (`direct dev` marqués `dev`).
- Les paquets du SDK (`flutter`...) sont ignorés.
- Un paquet `git` lève `DEP-003`, un paquet `path` `DEP-007`, un hôte autre que pub.dev `DEP-005`.

#### Elixir / Erlang (Hex)

- `mix.lock` : tous les paquets Hex, transitifs compris.
- Un dépôt autre que `hexpm` lève `DEP-005`, une dépendance `git` `DEP-003`, une dépendance `path`
  `DEP-007`.

### SBOM CycloneDX

- Lu en JSON (`bomFormat: "CycloneDX"`) ou en XML (espace de noms CycloneDX), composants imbriqués
  inclus.
- Un SBOM XML contenant un `DOCTYPE` ou une `ENTITY` est refusé.
- Chaque composant est identifié par son package URL (`purl`) : `pkg:maven/...` (Maven),
  `pkg:npm/...` (npm), `pkg:pypi/...` (PyPI), `pkg:golang/...` (Go), `pkg:cargo/...` (crates.io),
  `pkg:nuget/...` (NuGet), `pkg:composer/...` (Packagist), `pkg:gem/...` (RubyGems), `pkg:pub/...`
  (Pub) et `pkg:hex/...` (Hex).
- Un SBOM peut mélanger ces écosystèmes. Les autres types (`pkg:swift`, `pkg:conan`...) et les
  composants sans `purl` sont comptés dans une note et ne sont pas vérifiés.
- Les versions sont résolues : le SBOM est traité comme un lockfile. Un composant de portée
  `excluded` est marqué `dev` ; une version Maven `-SNAPSHOT` lève `DEP-002`.

## Base d'avis

### Avis retirés

Un avis retiré par son éditeur (champ `withdrawn` de l'enregistrement OSV, par exemple un problème qui
ne s'est pas révélé être une vulnérabilité) n'est pas importé. Un import le supprime quand un import
précédent l'avait enregistré : le compteur `withdrawn` du résultat indique combien. La mise à jour
automatique fait de même.

### Téléchargement automatique OSV

Le serveur MCP ne se connecte jamais à l'extérieur : seul le serveur Controller télécharge.

- Un changement fait sur la page **Base OSV** s'applique sous 15 minutes, sans redémarrage, et est
  enregistré dans le [journal d'audit](audit-log.md) (`osv_download.changed`).
- L'interrupteur du téléchargement et l'intervalle sont verrouillés tant que `SECREVIEW_OSV_AUTO_UPDATE` ou
  `SECREVIEW_OSV_UPDATE_INTERVAL_HOURS` est définie.
- L'échéance dépend de l'âge de la base (dernier import, manuel ou automatique). Un redémarrage ou un
  second réplica ne retélécharge pas avant la fin de l'intervalle
  (`SECREVIEW_OSV_UPDATE_INTERVAL_HOURS`, 24 par défaut). Une base vide ou trop ancienne est mise à
  jour au démarrage.
- Un écosystème en échec (réseau, taille, archive invalide) n'empêche pas les autres. Il est
  journalisé et réessayé une heure plus tard.
- Une seule mise à jour tourne à la fois, en arrière-plan. L'historique couvre les mises à jour
  planifiées, CLI et web.

**Écosystèmes.** `SECREVIEW_OSV_ECOSYSTEMS` (`PyPI,npm,Maven,Go,crates.io,NuGet` par défaut) limite
les exports ; `Packagist`, `RubyGems`, `Pub` et `Hex` peuvent s'y ajouter. Tant qu'elle n'est pas
définie, un administrateur les coche dans **Écosystèmes téléchargés** sur la page **Base OSV**,
appliqués à la prochaine mise à jour.

**Miroir.** `SECREVIEW_OSV_URL` remplace la source (Nexus, Artifactory, bucket interne…) si elle sert
`<URL>/<écosystème>/all.zip` en HTTPS. HTTP en clair, identifiants dans l'URL et redirections vers
autre chose que HTTPS sont refusés.

**Disque.** Chaque archive est bornée par `SECREVIEW_OSV_MAX_DOWNLOAD_MB` (1024 Mio), écrite dans un
dossier temporaire puis supprimée. Le serveur Controller télécharge au plus quelques centaines de Mio
par jour (l'export npm est le plus gros) : prévoyez cet espace dans son dossier temporaire (`/tmp`).

### Données d'exploitation (KEV et EPSS)

Avec l'interrupteur de la page **Base OSV**, ou avec `SECREVIEW_EXPLOIT_DATA_ENABLED=true` (qui
verrouille l'interrupteur), chaque mise à jour OSV (planifiée, CLI ou web) télécharge aussi :

- le catalogue **KEV** de la CISA (vulnérabilités dont l'exploitation est connue), depuis
  `SECREVIEW_EXPLOIT_KEV_URL` ;
- les scores **EPSS** de FIRST (probabilité d'exploitation), depuis `SECREVIEW_EXPLOIT_EPSS_URL`.

Mêmes règles que le téléchargement OSV : HTTPS uniquement, proxy sortant, `SECREVIEW_OSV_CAFILE` ; 50 Mio
au plus par fichier. Rien sur vos projets n'est envoyé. L'historique des mises à jour montre les deux
sources ; celle qui échoue garde ses données précédentes. Après une désactivation, les données déjà
téléchargées restent affichées, sans mise à jour. Seuls les scores des CVE de la base OSV sont
conservés.

Sans accès à Internet, téléchargez les fichiers ailleurs puis, après l'import des avis OSV :

```bash
security-review-controller advisories import-exploits \
  --kev known_exploited_vulnerabilities.json --epss epss_scores-current.csv.gz
```

Un avis sans CVE n'a ni l'un ni l'autre. Ces données ne changent ni la sévérité d'un finding ni la gate.

### Proxy sortant et hôtes sans proxy

Le téléchargement passe par le proxy sortant du serveur Controller :

- `HTTPS_PROXY` (sinon `HTTP_PROXY` ; noms en minuscules acceptés), sous la forme
  `http://[user:password@]host:port` (`host:port` vaut `http://host:port`), avec un tunnel `CONNECT`
  vers le site HTTPS ;
- sauf vers les hôtes de `NO_PROXY` ;
- sans ces variables, la connexion est directe.

Le même proxy sert à la [connexion OIDC](oidc.md). Si le proxy inspecte le TLS, donnez sa CA avec
`SECREVIEW_OSV_CAFILE` (elle remplace alors les CA du système).

Un administrateur peut aussi choisir le proxy dans **Proxy sortant du serveur Controller** sur la
page [**Général**](../usage/index.md#pages). `HTTPS_PROXY`, `HTTP_PROXY` et `NO_PROXY`, quand elles
sont définies, l'emportent sur la page. Les valeurs s'appliquent au téléchargement suivant.

Correspondance de `NO_PROXY` :

- Une entrée IP ne s'applique qu'à une URL dont l'hôte **est** cette adresse (`https://10.0.0.5/...`) :
  un nom d'hôte n'est jamais résolu. Pour contourner le proxy vers un serveur joint par son nom,
  indiquez son domaine.
- Un port (`10.0.0.5:8443`) est ignoré.
- Une plage CIDR (`10.0.0.0/8`) ne correspond à aucun hôte dans `NO_PROXY`, et la page **Général** la
  refuse.
- La boucle locale (`localhost`, `127.0.0.0/8`, `::1`) est toujours jointe directement.

## Scan des dépendances lancé par l'agent

`scan-deps .` trouve lui-même les manifestes, lockfiles et SBOM (`git ls-files`, `--exclude GLOB` pour
en écarter) et les envoie tels quels. L'agent ne les lit pas, et un gros lockfile n'est pas limité par
la taille d'un appel d'outil, comme avec `scan_dependencies`. Les fichiers gardent leur chemin dans le
dépôt (`web/package-lock.json`) : les manifestes d'un monorepo donnent des findings distincts.

Sans cet outil (stdio, délégation de `scan_code` désactivée), l'agent se rabat sur
`security-review-ci scan-deps` avec un jeton `ci` personnel, puis sur `scan_dependencies` fichier par
fichier.

## Scan de dépendances enregistré

- L'utilisateur d'un jeton `ci` personnel est l'auteur, sinon `--author` enregistre le nom
  d'utilisateur du développeur
  ([auteur d'un rapport](../reference/prompts-tools.md#auteur-dun-rapport)).
- `--repository`, `--branch` et `--commit` donnent le contexte ; le libellé du jeton est l'appareil.
- `--save` sans aucune branche échoue.
- La page **Rapport** liste les fichiers dans une section dépliable **Fichiers scannés** :
  écosystème, nombre de composants et de findings, et les fichiers dont la vérification n'a pas pu
  avoir lieu. `get_security_report` ne renvoie pas cette liste.
- Chaque fichier est limité au `SECREVIEW_MAX_DEPENDENCY_CHARS` du serveur Controller, la requête à
  `SECREVIEW_MAX_SCAN_REQUEST_MB`. Les liens symboliques ne sont pas lus.

Pour la gate tenant compte du diff :

- un rapport enregistré garde la version résolue de chaque composant
  (`SECREVIEW_MAX_DEPENDENCY_INVENTORY`) ;
- la gate ne bloque que sur les avis qu'apporte la modification (dépendance ajoutée, nouvelle
  version), en comparant les scans enregistrés des deux commits ;
- `--skip-if-saved` ne rescanne pas un commit déjà enregistré sur la branche ;
- `--with-base` enregistre d'abord le scan avec lequel la gate compare
  ([s'il manque](architecture/ci.md#premiere-execution-et-base-manquante)).

## Construction des résultats

- Les avis qui partagent un alias, comme un GHSA et son CVE, sont fusionnés.
- Une version corrige souvent de nombreux avis d'un paquet : le résumé du rapport compte à part les
  composants vulnérables et leurs avis, et l'interface web regroupe les avis d'un même composant
  (pages **Rapport** et **Findings**, findings ouverts d'un **Projet**).
- Chaque composant est marqué `dev` ou non. Dans `pyproject.toml`, les extras nommées d'après le
  développement (`dev`, `test`, `docs`, `lint`...) et les `[dependency-groups]` sont `dev`. Les autres
  extras (`postgres`...) sont installées en production et restent des dépendances d'exécution.
- Pour un SBOM qui mélange des écosystèmes, la vérification est `performed` dès que l'un d'eux a des
  avis ; une note nomme les écosystèmes qui n'ont pas pu être vérifiés.
