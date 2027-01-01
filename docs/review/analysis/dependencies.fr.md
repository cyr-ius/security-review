# Analyse des dépendances

Security Review trouve les vulnérabilités connues de vos dépendances et les déclarations risquées
(versions non épinglées, sources inhabituelles). Les versions sont comparées à une base d'avis
stockée dans le serveur Controller.

## Fichiers pris en charge

`requirements*.txt`, `pyproject.toml` (PEP 621/735, Poetry), `poetry.lock`, `Pipfile.lock`,
`uv.lock`, `package.json`, `package-lock.json` / `npm-shrinkwrap.json`, `yarn.lock` (v1 et
berry), `pnpm-lock.yaml` (v5, v6 et v9), `pom.xml`, `build.gradle(.kts)`, `go.mod`, `Cargo.lock`, `Cargo.toml`,
`packages.lock.json`, `*.csproj` / `*.fsproj` / `*.vbproj`, `Directory.Packages.props`,
`Directory.Build.props`, `packages.config`, `nuget.config`, `composer.lock`, `composer.json`,
`Gemfile.lock`, `pubspec.lock`, `mix.lock`, SBOM CycloneDX (`bom.json`,
`bom.xml`, `sbom.json`, `*.cdx.json`, `*.cdx.xml`...).

Analysez le lockfile quand il y en a un : il donne les versions réellement installées.

| Écosystème | Fichier à analyser en priorité |
|---|---|
| Go | `go.mod` (liste tous les modules de la compilation depuis Go 1.17) |
| Rust (crates.io) | `Cargo.lock` |
| .NET (NuGet) | `packages.lock.json` (activez `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`) |
| PHP (Packagist) | `composer.lock` |
| Ruby (RubyGems) | `Gemfile.lock` |
| Dart / Flutter (Pub) | `pubspec.lock` |
| Elixir / Erlang (Hex) | `mix.lock` |

La bibliothèque standard de Go n'est pas vérifiée : analysez le binaire avec `govulncheck`. Ce qui
est lu et signalé pour chaque écosystème :
[détail par écosystème](../../advanced/scans.md#detail-par-ecosysteme).

### SBOM CycloneDX (dépendances transitives)

`pom.xml` et `build.gradle` ne listent que les dépendances directes. Les transitives, souvent les
vulnérables, ne sont pas vérifiées (une note le dit dans le résultat). Générez un SBOM CycloneDX dans
le pipeline et analysez-le :

```bash
# Maven: writes target/bom.json and target/bom.xml
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
security-review-ci scan-deps target/bom.json --project my-project --require-database
```

Avec Gradle, la tâche `cyclonedxBom` du plugin `org.cyclonedx.bom` produit le même fichier. Pour npm,
utilisez `npm sbom --sbom-format cyclonedx`. JSON et XML sont lus :
[comment un SBOM est lu](../../advanced/scans.md#sbom-cyclonedx).

## Base de vulnérabilités hors ligne (format OSV)

Le serveur MCP n'appelle aucun service externe : il lit une base d'avis OSV. Alimentez-la de l'une de
ces deux façons :

- **import manuel**, sans aucun accès réseau ;
- **mise à jour quotidienne par le serveur Controller**, s'il peut sortir sur Internet, directement
  ou par un proxy.

### Import manuel

1. Sur une machine connectée, téléchargez les exports d'osv.dev
   (`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`, idem `npm`, `Maven`, `Go`,
   `crates.io`, `NuGet`, `Packagist`, `RubyGems`, `Pub` et `Hex`).
2. Transférez-les.
3. Importez-les (CLI uniquement, peut être relancé) :

```bash
security-review-controller advisories import PyPI.zip      # .json, folder or .zip
security-review-controller advisories import npm.zip
security-review-controller advisories import Maven.zip --ecosystem Maven   # optional filter
security-review-controller advisories status
```

Les [avis retirés](../../advanced/scans.md#avis-retires) ne sont pas importés.

### Mise à jour automatique par le serveur Controller

Elle est **désactivée par défaut**. Une fois activée, `security-review-controller serve` télécharge et
importe les exports, puis recommence toutes les 24 heures.

Activez-la sur la page **Base OSV**, avec l'interrupteur **Télécharger automatiquement les avis OSV**
et son **Intervalle (heures)**. Ou avec des variables, qui l'emportent sur la page :

```bash
SECREVIEW_OSV_AUTO_UPDATE=true
# Optional: outgoing HTTP proxy of the Controller server (credentials accepted, never logged)
HTTPS_PROXY=http://user:password@proxy.example.com:3128
```

La même page montre l'état de la base, l'historique et un bouton **Mettre à jour** (disponible quand
le téléchargement est activé).

Derrière un proxy, avec un miroir ou d'autres écosystèmes :
[le téléchargement OSV en détail](../../advanced/scans.md#telechargement-automatique-osv). Il peut aussi
dire [quelles vulnérabilités sont exploitées](../../usage/vulnerabilities.md#lesquelles-corriger-dabord).

Pour mettre à jour à la demande, ou depuis un `CronJob` :

```bash
security-review-controller advisories update                  # ecosystems of SECREVIEW_OSV_ECOSYSTEMS
security-review-controller advisories update --ecosystem npm  # repeatable option
# exit code: 0 = all imported, 2 = at least one ecosystem failed or invalid setting
```

#### Hôtes sans proxy

`NO_PROXY` (ou la liste de la page **Général**) donne, séparées par des virgules, les destinations
jointes **sans** le proxy :

| Entrée | Exemple | Effet |
|---|---|---|
| Domaine | `corp.example` ou `.corp.example` | Le domaine et tous ses sous-domaines (`sso.corp.example`) |
| Joker de sous-domaines | `*.corp.example` | Identique à `.corp.example` |
| Adresse IP | `10.0.0.5`, `[fd00::5]` | Cette adresse (un port est ignoré) |
| Tout | `*` | Aucune connexion ne passe par le proxy |

```bash
NO_PROXY=.corp.example,10.0.0.5
```

Les plages d'adresses (`10.0.0.0/8`) ne sont pas prises en charge. Règles de correspondance et
réglages du proxy dans l'interface web :
[proxy sortant](../../advanced/scans.md#proxy-sortant-et-hotes-sans-proxy).

## Scan lancé par l'agent

Pendant une `dependency-review`, un agent qui peut lancer des commandes shell appelle
[`scan_codebase`](scan-codebase.md#scan-lance-par-lagent-scan_codebase) avec `scope` `deps`, et
exécute la commande renvoyée à la racine du dépôt :

```bash
echo 'secreview_scan_…' | uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
    security-review-ci@X.Y.Z scan-deps . --url https://secreview.example.com \
    --project my-project --save --token-stdin
```

Vous n'installez rien (seul `uv` est nécessaire) et ne créez aucun jeton `ci` : un ticket à usage
unique passe par l'entrée standard. Sans cet outil, l'agent se rabat sur
[d'autres moyens](../../advanced/scans.md#scan-des-dependances-lance-par-lagent).

## Scan dans un pipeline (`security-review-ci scan-deps`)

!!! tip "Vous scannez aussi le code ?"
    Utilisez [`scan-codebase --with-deps`](scan-codebase.md#code-et-dependances-en-une-commande) :
    une seule commande scanne les deux. `scan-deps` sert aux dépendances seules, ou à un SBOM généré.

Le [client de pipeline](../../advanced/architecture/ci.md) envoie les fichiers de dépendances au
serveur Controller, qui les vérifie et, avec `--save`, enregistre un rapport `dependency-scan`. Le
pipeline n'a besoin que d'un [jeton `ci`](../../advanced/architecture/ci.md#jeton-ci-et-projets-visibles)
(ou `admin`) du projet :

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=...   # ci token restricted to my-project
security-review-ci scan-deps package-lock.json requirements.txt \
    --require-database --project my-project --save
# exit code: 0 = ok, 1 = blocked, 2 = error
```

- `--require-database` refuse le scan (code `2`, rien n'est enregistré) quand la vérification des
  vulnérabilités ne peut pas avoir lieu pour un fichier.
- Le code de sortie juge toutes les dépendances envoyées, y compris un nouvel avis sur une dépendance
  que personne n'a touchée. Dans un pipeline de pull request, laissez décider la
  [gate New Code tenant compte du diff](../../advanced/architecture/ci.md#dependances-dans-la-gate-new-code)
  (`|| [ $? -eq 1 ]`) : elle ne bloque que sur ce qu'apporte la modification.
- `--save` demande une branche : `--branch`, sinon les variables CI/CD, sinon git
  ([branche du rapport](../../advanced/architecture/ci.md#branche-du-rapport)).

Auteur, limites et contenu du rapport :
[scan de dépendances enregistré](../../advanced/scans.md#scan-de-dependances-enregistre).

Un scan est une photographie. Pour les vulnérabilités publiées ensuite, ouvrez la page
[**Vulnérabilités**](../../usage/vulnerabilities.md) : elle compare le dernier scan enregistré de
chaque projet à la base actuelle.

## Scan depuis un poste de travail (hook de commit)

Mise en place pas à pas : [Hooks de commit](../../advanced/commit-hooks.md).

1. Créez un [jeton `ci` personnel](../../usage/tokens.md#jetons-mcp-et-ci-personnels) dans
   **Mon compte**. Il atteint les projets que vous pouvez lire, et n'enregistre que sur ceux où vous
   avez `reports.write`.
2. Installez le client avec uv, sans Python à prévoir
   ([Installation](../../advanced/architecture/ci.md#installation)) :

```bash
uv tool install security-review-ci
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=<personal ci token>
security-review-ci scan-deps uv.lock web/package-lock.json --project my-project --require-database
# exit code: 0 = ok, 1 = blocked, 2 = error (Controller server unreachable, token refused...)
```

Les fichiers sont envoyés exactement tels qu'ils sont sur le disque.

Pour le lancer à chaque commit qui change un manifeste ou un lockfile, ajoutez un hook
([prek](https://prek.j178.dev) ou [pre-commit](https://pre-commit.com)) :

```yaml
repos:
  - repo: local
    hooks:
      - id: scan-deps
        name: dependency scan
        entry: security-review-ci scan-deps --skip-unconfigured --require-database --project my-project
        language: python
        additional_dependencies: ["security-review-ci==X.Y.Z"] # version of your Controller server
        files: (^|/)(uv\.lock|requirements[^/]*\.txt|pyproject\.toml|package(-lock)?\.json)$
```

- Avec `language: python`, le hook installe lui-même le client. prek télécharge aussi Python ;
  pre-commit en a besoin d'un.
- Avec le client déjà installé (`uv tool install`), utilisez `language: system`.
- `--skip-unconfigured` laisse passer le commit, avec un avertissement, quand
  `SECREVIEW_CONTROLLER_URL` n'est pas défini (contributeurs sans serveur Controller).
- Les deux variables sont lues dans l'environnement uniquement, jamais dans le fichier `.env`.

## Lire le résultat

Le champ `vulnerability_check` dit si la vérification a eu lieu :

| Valeur | Signification |
|---|---|
| `performed` | Les versions ont été comparées à la base |
| `skipped_no_advisory_database` | Aucune base importée |
| `skipped_no_advisories_for_ecosystem` | Aucun avis pour cet écosystème |

!!! danger "Liste vide ≠ dépendances sûres"
    Dans les deux derniers cas, **une liste vide ne signifie pas que les dépendances sont sûres**.
    `--require-database` fait échouer le pipeline dans ce cas.

- Une base de plus de 30 jours est signalée.
- Une sévérité absente de l'avis compte comme `medium` (`severity_known: false`).
- Les versions en intervalle (`>=2`) ne sont pas vérifiables : analysez le lockfile.
- Les règles d'hygiène `DEP-001` à `DEP-009` signalent les versions non épinglées, les sources URL /
  VCS, HTTP, index supplémentaire, `--trusted-host`, etc.
- Chaque avis est un finding, intitulé par le composant et le problème
  (`pillow 12.3.0: Heap buffer overflow in ImagingJpegDecode`).

Regroupement des avis, composants `dev` et SBOM mixtes :
[comment sont construits les résultats](../../advanced/scans.md#construction-des-resultats).
