# Tests

Les tests tournent avec pytest, sans accès réseau, sur une base SQLite en mémoire, en parallèle
(pytest-xdist, 4 workers ; `-n0` les lance en série pour déboguer). Ne lancez pas plusieurs exécutions
à la fois : leurs workers s'additionnent et peuvent épuiser la mémoire de la machine.

```bash
uv run pytest tests/test_scanner.py -k python   # d'abord les tests du module modifié
uv run pytest                                   # puis toute la suite, une fois
```

## Quoi tester

Un test protège un contrat ou un invariant, pas une ligne de code, et il n'y a pas d'objectif de
couverture.

Testez d'abord :

- les invariants de sécurité ;
- les contrats publics : outils et prompts MCP, codes de sortie CLI, schéma REST, migrations ;
- chaque bug corrigé (un test de régression).

Ne testez pas ce que garantit déjà une bibliothèque, le détail d'implémentation ni le texte exact
d'un message. Avant d'ajouter un test, étendez celui qui couvre déjà le comportement (assertion
supplémentaire, ligne de `parametrize`) : un changement ajoute en général un à trois tests.

Un bug corrigé reçoit **un** test de régression qui échoue avant la correction. Un invariant de
sécurité est testé une fois, au plus près du module qui le garantit. Les tests d'un changement
sont dans le même commit que lui.

## Conventions

- Un fichier par module : `tests/test_<module>.py`. Ajoutez au fichier existant plutôt que d'en
  créer un nouveau.
- `tests/conftest.py` ignore le fichier `.env` du développeur et les variables `SECREVIEW_*` du
  shell : un test qui a besoin d'un réglage le définit lui-même (`monkeypatch.setenv`,
  `Settings(...)`).
- `tests/conftest.py` fournit à chaque test une base SQLite en mémoire et un registre de règles
  vide : n'utilisez jamais la base réelle. Il place aussi `SECREVIEW_OPENGREP_RULES_DIR` (la copie
  des règles OpenGrep écrite pour un scan) sous `tmp_path` (fixture `opengrep_rules_dir`).
- Autres fixtures : `import_pack` importe des règles internes (pack TOML), `triage` enregistre une
  décision comme le ferait une personne, `tmp_path` accueille les fichiers.
- La base est marquée à la dernière révision : `outdated_schema` la marque une révision en arrière,
  et `legacy_database` la remplace par une base de la version 1.x (sans révision), pour les tests de
  migration.
- `make_user` crée un compte avec `role`, sur ses projets (tous les projets sans aucun), des rôles
  `role_ids` et des projets `read_only` qu'il ne fait que lire. `reader`, `reviewer` (lecture et
  écriture) et `triager` valent leurs droits par projet, `admin` le rôle intégré avec tous les
  droits par projet.
- `known_projects` rend des projets connus et `map_claim` ajoute une correspondance OIDC de la même
  façon ; la base contient le rôle intégré `admin`.
- `tests/conftest.py` hache les mots de passe avec un coût scrypt minime ; un test qui vérifie le
  coût de production est marqué `@pytest.mark.real_password_hashing`.
- Pas de réseau, pas de `sleep`, pas de dépendance à l'ordre des tests. Les clés et jetons sont
  factices.

## Tests par type de code

| Code | Test | Exemple |
|---|---|---|
| Outil, prompt ou ressource MCP | De bout en bout avec `mcp.client.Client(mcp)` (`pytestmark = pytest.mark.anyio`), avec un cas d'erreur représentatif (`result.is_error`) | `tests/test_server.py`, voir [Serveur MCP](mcp-server.md#tests) |
| Règle de scan | Au moins un cas **positif** (le motif vulnérable est détecté) et un cas **négatif** (le code sûr équivalent ne l'est pas) | `tests/test_scanner.py` |
| Règle OpenGrep par défaut | Cas annotés dans `tests/opengrep_rules/<langage>/`, voir [ci-dessous](#regles-opengrep-par-defaut) | `tests/test_opengrep_rules.py` |
| Route REST | `TestClient` avec les fixtures `client`, `secured` ou `web_sessions`, code de statut et corps, au moins un refus | `tests/test_web_api.py`, voir [Serveur Controller](controller.md#tests) |
| Commande CLI | `cli.run([...])` (ou `server.main([...])`), **code de sortie** et sortie (`capsys`) | `tests/test_cli_and_tools.py` |
| Modèle de table | Une nouvelle révision Alembic ; `test_upgrade_creates_the_schema_of_the_models` vérifie que les migrations produisent les modèles | `tests/test_database.py` |
| Interface Angular | Pas de test unitaire : `npm run build` vérifie les types et les clés de traduction ; le catalogue de l'audit est vérifié par `tests/test_audit.py` | [Interface web](web-ui.md#verifications) |

```python
def test_advisories_import_and_status(tmp_path, capsys):
    assert cli.run(["advisories", "status"]) == 0
    assert json.loads(capsys.readouterr().out)["loaded"] is False
    assert cli.run(["advisories", "import", str(import_osv(tmp_path))]) == 0
    capsys.readouterr()
    assert cli.run(["advisories", "status"]) == 0
    assert json.loads(capsys.readouterr().out)["advisories"] == 1
    assert cli.run(["advisories", "import", str(tmp_path / "nope.json")]) == cli.EXIT_ERROR
```

En CI, `tests.yml` lance la suite sur Python 3.14 et 3.15 (voir
[Vérifications, revues et publication](checks-and-releases.md)).

## Tests sur PostgreSQL

Le verrou de la file des scans entre plusieurs serveurs Controller ne peut pas être testé sur
SQLite. Son test, dans `tests/test_scan_queue.py`, est ignoré sauf si `TEST_POSTGRES_URL` donne un
serveur PostgreSQL ; le job **postgres** de `tests.yml` en démarre un. Le test crée sa propre base
et la supprime à la fin : l'utilisateur de l'URL doit avoir le droit de créer des bases. Utilisez
un serveur jetable :

```bash
docker run --rm -d --name secreview-test-pg -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:5433:5432 postgres:18-alpine
TEST_POSTGRES_URL=postgresql+psycopg2://postgres:postgres@127.0.0.1:5433/postgres \
  uv run pytest -n0 tests/test_scan_queue.py
docker stop secreview-test-pg
```

## Règles OpenGrep par défaut

Les [règles OpenGrep par défaut](../review/analysis/opengrep.md#regles-par-defaut) sont des
fichiers YAML dans `src/security_review/rules/opengrep/<langage>/`, une règle par fichier
nommé d'après son identifiant (`secreview.<langage>.<contrôle>`). Leurs cas sont des fichiers
source dans `tests/opengrep_rules/<langage>/`, exclus de ruff : un commentaire `ruleid:` indique
que la ligne de code suivante doit correspondre à la règle, un commentaire `ok:` qu'elle ne le
doit pas (l'équivalent sûr).

```python
@app.get("/fetch")
def fetch():
    url = request.args.get("url")
    # ruleid: secreview.python.taint-ssrf
    requests.get(url, timeout=5)
    # ok: secreview.python.taint-ssrf
    requests.get("https://api.example.com/status", params={"q": url}, timeout=5)
```

`test_bundled_rules_match_their_test_cases` lance OpenGrep sur ces cas et échoue quand une règle
manque une ligne `ruleid:`, correspond à une ligne `ok:` ou n'a aucun cas. Il a besoin de
l'exécutable `opengrep` (installé dans le devcontainer et en CI) et est ignoré sans lui.

## Mesure de la détection

`scripts/detection_benchmark.py` mesure les règles par défaut sur l'OWASP Benchmark et sur un corpus de
projets réels, clonés à des commits figés hors de ce dépôt.

Il donne les chiffres de la
[mesure de la détection](../reference/detection-benchmark.md#methode) et se lance à la main, jamais en
CI : relancez-le après un changement des règles de propagation ou de la version d'OpenGrep, et mettez
cette page à jour. N'ajustez jamais une règle à un idiome du benchmark.

Il affiche aussi ce que le moteur journalise, dont les règles qu'OpenGrep a abandonnées faute de
mémoire ou de temps (`OpenGrep scan incomplete`) : des chiffres accompagnés de cet avertissement sont incomplets.

## Test de charge des scans du dépôt

`scripts/load_test_scans.py` mesure combien de `scan-codebase` un déploiement supporte, pour choisir
le nombre de [moteurs de scan](../advanced/architecture/scan-engine.md#dimensionnement). Il se lance
à la main, jamais en CI :

```bash
# Jetable : un serveur Controller (SQLite, répertoire temporaire) et deux moteurs sur cette machine
uv run python scripts/load_test_scans.py ../my-repository --local 2 --concurrency 1,2,4

# Un déploiement de test, avec un jeton ci du projet load-test dans SECREVIEW_CI_TOKEN
uv run python scripts/load_test_scans.py ../my-repository --url https://secreview-test.example.com \
    --project load-test --concurrency 1,5,20 --output load.json
```

Chaque ligne donne, pour un nombre de clients simultanés, les scans réussis et échoués, les réponses
`503` des moteurs occupés, la durée d'un scan vue par un pipeline (médiane et 95e centile, nouveaux
essais compris) et les scans par heure ; `--local` ajoute le pic de mémoire de chaque moteur.
`--copies` répète les fichiers pour se rapprocher d'un gros dépôt.

- `--local` a besoin d'`opengrep`, et refuse de démarrer sans 4 Gio disponibles par moteur
  (`--engine-memory-gb` abaisse ce seuil pour un petit répertoire).
- Ne le dirigez pas vers un déploiement de production : ses scans prennent les créneaux des pipelines.
- Les rapports ne sont pas enregistrés : la charge de la base de données n'est pas mesurée.
- Chaque scan porte un fichier qui lui est propre, pour qu'aucun résultat d'un [scan
  précédent](../review/analysis/scan-codebase.md#fichiers-deja-scannes) ne soit repris.
