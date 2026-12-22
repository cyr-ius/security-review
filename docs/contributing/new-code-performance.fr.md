# Benchmarks de performance New Code

Le script compare le classificateur batch optimisé à l'API publique de
classification individuelle. Il mesure également la requête exacte de recherche
d'un snapshot, avec et sans l'index composite ajouté pour les snapshots New Code.

## Exécution

Depuis la racine du dépôt :

```bash
uv run python scripts/benchmark_new_code.py
```

Paramètres facultatifs :

```bash
uv run python scripts/benchmark_new_code.py \
  --base-findings 10000 \
  --head-findings 2000 \
  --reports 50000 \
  --iterations 7
```

La commande produit un JSON contenant les temps médians et minimaux, le facteur
d'accélération du batch, celui de la recherche de snapshot, les vérifications
d'équivalence des résultats et le plan de requête SQLite.

## Mesures effectuées

- **Classification :** appels répétés à `classify_finding()` comparés à un
  appel unique à `classify_findings()` sur les mêmes findings de base et de tête.
- **Recherche de snapshot :** mêmes filtres d'égalité et tri décroissant sur
  `created_at` que la sélection d'un snapshot, sur une table SQLite synthétique,
  avant et après création de
  `ix_securityreport_snapshot_lookup`.

Le benchmark vérifie que les deux implémentations renvoient des résultats
équivalents. Il ne définit aucun seuil de performance : les mesures dépendent
du matériel, de la version de Python, du moteur de base de données et de la
charge du système.

## Interprétation et limites

Le benchmark du classificateur mesure le coût de construction et de réutilisation
de l'index des fingerprints. Le benchmark SQLite isole l'intérêt de l'index
composite pour cette forme de requête, mais **ne constitue pas un benchmark de
la base de production** et ne permet pas de conclure sur les performances
PostgreSQL. Le coût de création de l'index et son impact sur les écritures ne
sont pas inclus dans les temps de recherche.

Pour une évaluation en production, exécutez le script sur une machine au repos,
conservez le JSON avec le SHA du commit et la version de Python, puis répétez
la mesure de recherche sur une copie représentative de la base de production.
Comparez la latence des lectures ainsi que le coût en écriture et en stockage
avant de tirer des conclusions.
