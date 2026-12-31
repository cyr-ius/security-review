# Export SARIF

SARIF est un format de fichier standard pour les findings. Il permet de les afficher dans votre plateforme de CI ou votre éditeur.

Le [client de pipeline](../architecture/ci.md) télécharge le
journal SARIF d'un projet par l'API REST du serveur Controller, avec un jeton `ci` et sans accès à la
base :

```bash
security-review-ci sarif --project mon-projet -o results.sarif   # SECREVIEW_CONTROLLER_URL, SECREVIEW_CI_TOKEN
```

`--branch ma-branche` (paramètre `branch` de `GET /api/v1/ci/sarif`) ne garde que les findings des
rapports de cette branche ; les [éditeurs](../ide.md) l'utilisent pour afficher les findings de la
branche courante.

`unbranched` (`include`, `exclude` ou `only`) dit ce que ce filtre fait des rapports enregistrés
sans branche : `exclude` par défaut (les pipelines ne changent pas), `include` les ajoute, `only`
ne renvoie qu'eux. Chaque résultat porte la `branch` de son rapport dans `properties` (`null` sans
branche).

Le journal d'un seul rapport est exporté par l'outil MCP `export_sarif` ou par l'API REST
(`GET /api/v1/sarif?report_id=N`). Le fichier produit est du SARIF 2.1.0 (validé contre le
schéma officiel).

- Seuls les findings **ouverts** sont exportés ; `--include-resolved` ajoute les autres
  (`baselineState: absent` pour les corrigés, `suppressions` pour les acceptés / faux positifs /
  observations lues).
  Une acceptation ou un faux positif expiré est exporté comme ouvert.
- Pour un projet, un finding signalé dans plusieurs rapports n'apparaît qu'une fois (sa
  dernière occurrence, voir [finding signalé de nouveau](../../usage/triage.md#finding-signale-de-nouveau)).
  Les findings distincts d'un même rapport sont tous exportés, même avec la même empreinte (plusieurs
  lignes d'un fichier, ou des `pyproject.toml` de plusieurs répertoires).
- L'empreinte (`partialFingerprints`) ignore le numéro de ligne : elle reste stable quand le
  code bouge. Un finding de dépendance avec un `rule_id` ignore aussi son titre (voir
  [API de triage](triage-api.md#finding-signale-de-nouveau)).
- Sans chemin de fichier, le finding n'a qu'une localisation logique.

## Intégrations

| Plateforme | Ingestion |
|---|---|
| **GitHub** | `github/codeql-action/upload-sarif` (code scanning) |
| **GitLab** | N'ingère **pas** SARIF nativement (rapports `sast` au format GitLab) ; gardez le fichier comme artefact ou convertissez-le |
| **Jenkins** | Plugin Warnings Next Generation |

Exemple GitHub Actions :

```yaml
- run: security-review-ci scan-codebase . --project my-project --format sarif -o code.sarif
  env:
    SECREVIEW_CONTROLLER_URL: https://secreview.example.com
    SECREVIEW_CI_TOKEN: ${{ secrets.SECREVIEW_CI_TOKEN }}
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: code.sarif
```

## Ouvrir les findings dans l'éditeur

Pour voir les findings ouverts d'un projet à côté du code, téléchargez le journal et ouvrez-le
dans l'éditeur. Le fichier est un instantané : relancez la commande pour l'actualiser.

```bash
security-review-ci sarif --project my-project -o secreview.sarif   # SECREVIEW_CONTROLLER_URL, SECREVIEW_CI_TOKEN
```

- **VS Code** : installez l'extension Microsoft **SARIF Viewer**
  (`MS-SarifVSCode.sarif-viewer`), puis ouvrez `secreview.sarif`. Les findings sont listés avec
  leur emplacement et mènent au code.
- **IntelliJ** : les fichiers SARIF s'ouvrent avec un plugin qui les lit, comme le plugin
  **Qodana** de JetBrains ; consultez la documentation du plugin pour la marche exacte.
- Pour que l'agent de votre éditeur interroge directement le serveur (sans fichier), déclarez le
  serveur MCP dans l'hôte : voir [Configuration de l'hôte](../../getting-started/host.md) (le
  modèle `.vscode/mcp.json` pour VS Code s'y trouve).

Ajoutez `secreview.sarif` au `.gitignore`.
