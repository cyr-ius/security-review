# Mesure de la détection

La capacité du scan à détecter des vulnérabilités, mesurée sur
l'[OWASP Benchmark](https://owasp.org/www-project-benchmark/), et ce que cette mesure ne dit pas.
Elle porte sur un scan du code complet par le serveur Controller avec le
[moteur OpenGrep](../review/analysis/opengrep.md) activé (`SECREVIEW_OPENGREP_ENABLED=true`), où les deux moteurs
tournent : les règles par motifs intégrées et les règles OpenGrep par défaut.

## Ce qu'est le scan

| Moteur | Analyse | Rôle |
|---|---|---|
| [Règles intégrées](../review/rules.md) (toujours actives) | Motifs ligne par ligne (expressions régulières) | Pistes : algorithmes faibles, appels risqués, secrets, configuration. Larges, avec des faux positifs |
| [Règles OpenGrep](../review/analysis/opengrep.md#regles-par-defaut) (`SECREVIEW_OPENGREP_ENABLED=true`) | Arbre syntaxique, et flux de données pour les règles de propagation (taint) (165 des 297 règles par défaut) | Analyse statique (SAST) : une valeur lue dans la requête est suivie jusqu'à un appel dangereux, un assainissement en chemin l'arrête |

L'analyse de propagation suit une valeur **dans un fichier** : à travers les variables, la
construction de chaînes, les listes et les dictionnaires, et à travers les fonctions du fichier
(`--taint-intrafile`, `SECREVIEW_OPENGREP_TAINT_INTRAFILE`).

L'[analyse entre fichiers](../review/analysis/opengrep.md#analyse-entre-fichiers), activée par
défaut, la suit aussi d'un fichier à l'autre (contrôleur, puis service, puis couche d'accès aux
données) : les scores ci-dessous sont donnés avec et sans elle.

La revue par l'IA, guidée par les [checklists](../review/checklists.md), et une
relecture humaine couvrent les flux que le scan manque, la logique métier et les contrôles absents
(autorisation, par exemple).

## Résultats

Score de l'OWASP Benchmark : **taux de vrais positifs (TPR) moins taux de faux positifs (FPR)**,
par catégorie, puis moyenne des catégories. Un outil qui signale tout, ou rien, obtient 0 %.

| Benchmark | Cas de test | Règles intégrées | Règles OpenGrep | Les deux moteurs | Les deux, sans l'analyse entre fichiers |
|---|---|---|---|---|---|
| Java 1.2 | 2 740 | 23 % | 56 % | **64 %** (TPR 91 %, FPR 27 %) | 61 % (TPR 85 %, FPR 25 %) |
| Python 0.1 | 1 230 | 16 % | 27 % | **43 %** (TPR 80 %, FPR 38 %) | 43 % (TPR 80 %, FPR 38 %) |

Mesuré le 28/12/2026 avec OpenGrep 2.2.0 et les réglages par défaut (`--taint-intrafile`, analyse
entre fichiers de profondeur 3), et les règles du commit `fc35565b` : 297 règles OpenGrep, dont 165
suivent un flux de données, et les règles intégrées de `default_rules.toml`. Les benchmarks sont
figés aux commits `86d670ff` (Java) et `f1291485` (Python).

L'analyse entre fichiers trouve davantage en Java (TPR de 85 à 91 %), où les cas de test appellent
des classes d'aide du projet, et signale un peu plus de cas sûrs (FPR de 25 à 27 %). Elle ne change
rien en Python.

### Pourquoi les scores baissent

La mesure précédente (12/11/2026, OpenGrep 1.31.0, commit `0a0614b1` : 147 règles, dont 60 suivent un
flux de données) donnait 67 % en Java et 45 % en Python, sans l'analyse entre fichiers. Rejoué avec
les règles et le moteur de cette date, le script ci-dessous retrouve les mêmes scores : chaque baisse
a donc une seule cause.

| Benchmark | Avant | Maintenant, même analyse | Cause |
|---|---|---|---|
| Java 1.2 | 67 % | 61 % | **Les règles** (commit `19b99b4a`) |
| Python 0.1 | 45 % | 43 % | **Le moteur** |

- **Java, les règles** : elles suivent une valeur placée dans une map ou un builder, mais ne
  distinguent pas les clés d'une map. Les 69 cas sûrs signalés en plus placent tous la valeur de la
  requête dans une `HashMap` et relisent une autre clé.
- **Python, le moteur** : OpenGrep 2 analyse l'instruction `match`, qu'OpenGrep 1.31.0 ne suivait
  pas. Il trouve plus de vraies vulnérabilités (TPR de 77 à 80 %) et signale les cas sûrs dont la
  branche dangereuse n'est jamais prise (FPR de 31 à 38 %). Les règles ajoutées depuis ne changent
  rien.

Ces deux évolutions suivent des flux qui existent dans du vrai code ; aucune règle n'a été modifiée
pour remonter le score.

### Avec la revue par l'IA (estimation)

Le scan produit des pistes que la [revue par l'IA](../review/index.md) confirme ou écarte
en lisant le code.

Pour estimer le score de cette chaîne complète, 400 cas de test signalés
(210 Java, 190 Python) ont été tirés au hasard parmi les alertes du scan actuel et triés à l'aveugle
par des agents IA (Claude Sonnet) le 2026-12-28.

Ils voyaient le code du fichier de test, les alertes
et le code des classes d'aide, jamais le résultat attendu ; les noms des cas de test et les
commentaires étaient retirés :

| Benchmark | Vraies alertes gardées | Fausses alertes écartées | Score estimé (fourchette à 95 %) |
|---|---|---|---|
| Java 1.2 | 90 / 90 | 120 / 120 | **91 %** (86 à 91 %) |
| Python 0.1 | 80 / 80 | 110 / 110 | **80 %** (75 à 80 %) |

Les taux mesurés sur l'échantillon sont appliqués aux taux de vrais et de faux positifs de tout
le benchmark (les deux moteurs, commit `3a58cbe9`, mêmes scores que ci-dessus) ; la fourchette vient
des intervalles de confiance à 95 % de ces taux.

La revue ne peut pas augmenter la détection : sans
erreur sur l'échantillon, l'estimation est égale au taux de vrais positifs des règles, son plafond.
Ce qui manque encore est ce que le scan ne signale pas.

**À lire comme le meilleur cas, pas comme le résultat à attendre sur votre code :**

- aucune erreur sur 400 cas ne veut pas dire que la revue n'en fait jamais : l'échantillon est
  limité, d'où la fourchette ;
- les cas de test sont courts et leurs fausses alertes répètent quelques motifs (une branche jamais
  prise, un autre élément d'une liste ou d'une map). Les consignes demandaient aux agents de suivre
  la valeur à travers les conditions, les listes et les maps, ce qui convient à ces motifs, et
  certaines constantes du code contiennent le mot « safe » ;
- 73 des 170 vraies alertes sont des algorithmes faibles, des valeurs aléatoires faibles ou des
  cookies non protégés, faciles à confirmer ;
- l'OWASP Benchmark est public : le modèle connaît peut-être ses idiomes, même sans les noms ;
- le score dépend du modèle de l'hôte qui fait la revue.

L'estimation précédente (novembre 2026 : 85 % en Java, 72 % en Python) n'est pas comparable. Les agents
n'avaient pas le code des fonctions d'aide et devaient supposer qu'elles font ce que leur nom indique.
La hausse vient au moins en partie de ce changement de méthode : elle ne mesure pas un progrès du scan.

### Java, par catégorie (les deux moteurs)

| Catégorie | CWE | TPR | FPR | Score | Sans analyse entre fichiers |
|---|---|---|---|---|---|
| Injection de commande | 78 | 66 % | 42 % | 24 % | 25 % |
| Chiffrement faible | 327 | 75 % | 0 % | 75 % | 75 % |
| Hachage faible | 328 | 69 % | 0 % | 69 % | 69 % |
| Injection LDAP | 90 | 100 % | 41 % | 59 % | 51 % |
| Traversée de chemin | 22 | 92 % | 47 % | 44 % | 39 % |
| Cookie non sécurisé | 614 | 100 % | 0 % | 100 % | 100 % |
| Injection SQL | 89 | 100 % | 38 % | 62 % | 58 % |
| Violation de frontière de confiance | 501 | 100 % | 56 % | 44 % | 31 % |
| Aléa faible | 330 | 100 % | 0 % | 100 % | 100 % |
| Injection XPath | 643 | 100 % | 35 % | 65 % | 68 % |
| Cross-site scripting | 79 | 100 % | 43 % | 57 % | 50 % |

### Python, par catégorie (les deux moteurs)

| Catégorie | CWE | TPR | FPR | Score | Sans analyse entre fichiers |
|---|---|---|---|---|---|
| Injection de commande | 78 | 54 % | 100 % | -46 % | -46 % |
| Injection de code | 94 | 100 % | 100 % | 0 % | 0 % |
| Désérialisation | 502 | 100 % | 33 % | 67 % | 67 % |
| Hachage faible | 328 | 100 % | 0 % | 100 % | 100 % |
| Injection LDAP | 90 | 75 % | 15 % | 60 % | 60 % |
| Traversée de chemin | 22 | 69 % | 51 % | 18 % | 18 % |
| Redirection ouverte | 601 | 77 % | 62 % | 15 % | 15 % |
| Cookie non sécurisé | 614 | 100 % | 0 % | 100 % | 100 % |
| Injection SQL | 89 | 60 % | 0 % | 60 % | 60 % |
| Violation de frontière de confiance | 501 | 56 % | 53 % | 3 % | 3 % |
| Aléa faible | 330 | 100 % | 0 % | 100 % | 100 % |
| Injection XPath | 643 | 71 % | 40 % | 31 % | 31 % |
| Cross-site scripting | 79 | 61 % | 36 % | 25 % | 25 % |
| Entités externes XML | 611 | 100 % | 35 % | 65 % | 65 % |

## Lecture des résultats

- **La plupart des faux positifs restants viennent des conditions et des conteneurs.** Un cas
  de test est sûr quand la valeur est abandonnée ou remplacée en chemin (une branche jamais
  prise, un élément de liste ou une clé de map qui n'est pas celui relu).

    OpenGrep n'évalue pas les
  conditions et ne distingue pas les clés d'un conteneur : un tel cas est signalé, et laissé à la
  revue. Les méthodes d'aide qui renvoient une constante ne sont pas signalées, puisque l'analyse
  suit les fonctions du fichier.
- **Les deux moteurs se complètent.** Les règles OpenGrep strictes ne signalent un hachage ou un
  aléa faible que pour un secret nommé (mot de passe, jeton, clé) ; les règles intégrées, larges,
  signalent chaque usage, ce qu'attend le benchmark. Le gate ne bloque pas ces pistes de
  sévérité moyenne à son seuil par défaut.
- **L'injection de code et l'injection de commande en Python** ont un score faible. Les règles
  intégrées signalent chaque `eval` ou `exec`, quelle que soit l'origine de la valeur. La
  catégorie des commandes n'a que 7 cas sûrs, tous signalés parce que la valeur est abandonnée en
  chemin : chaque faux positif pèse lourd.
- **Le benchmark est synthétique.** Ses cas de test sont de petites servlets ou routes Flask,
  avec un flux chacune. Un score ne prédit pas les résultats sur une vraie application. Les
  règles sont écrites pour être génériques : aucun changement ne cible un idiome du benchmark.

## Précision sur du code réel

Chaque changement des règles par défaut est aussi vérifié sur des projets open source qui ne
sont pas des tests : une nouvelle alerte doit y être un vrai problème, sinon la règle est
corrigée.

Le corpus couvre WebGoat, Spring PetClinic, Django, Flask, Express, OWASP Juice Shop,
eShopOnWeb, Gitea et une application Rust (Axum, SQLx), plus des projets Python hors web
(httpie, black, pip, uvicorn), sur lesquels les arguments de la ligne de commande et
l'environnement ne sont pas des sources.

Les chiffres de cette section ont été remesurés le 28/12/2026, sur les projets et les commits figés
dans `scripts/detection_benchmark.py` (l'application Rust n'en fait pas partie). Les commits des
mesures précédentes n'avaient pas été notés : un écart avec elles peut venir du projet.

### PHP, Ruby, Kotlin, Android et Terraform

Ces familles n'ont pas d'OWASP Benchmark : chacune est mesurée sur une application volontairement
vulnérable (ce qui est détecté) et sur une application réelle maintenue (ce qui est du bruit),
avec les règles intégrées (les familles du langage, plus `CFG-*` pour Terraform).

| Langage | Application vulnérable | Alertes | Application réelle | Alertes |
|---|---|---|---|---|
| PHP | DVWA | 40 `PHP-*` | BookStack (Laravel) | 0 `PHP-*` |
| Ruby, Rails | RailsGoat | 18 | Lobsters | 25 |
| Kotlin, Android | AndroGoat | 14 | Now in Android | 2 (`allowBackup`) |
| Terraform | TerraGoat | 29 | terraform-aws-eks | 6 |

Les alertes restantes sur les applications réelles sont des pistes à vérifier : HTML marqué comme
sûr (`RB-005`, 19 des 25 alertes de Lobsters), commande lancée par un shell, `0.0.0.0/0` dans une
règle de sortie (`CFG-004` ne distingue pas l'entrée de la sortie), sauvegardes autorisées.

Ces règles n'ont pas changé depuis leur ajout (21/11/2026), où une première passe avait trouvé des
faux positifs sur les applications réelles, corrigés et couverts par un test :

- identifiants MySQL entre backticks lus comme des commandes shell (`PHP-001`, `RB-001`) ;
- `raw` sur une chaîne fixe (`RB-005`) ;
- clé de hash sous forme de chaîne lue comme un fragment SQL (`RB-002`) ;
- commentaire finissant par `from IRSA` lu comme un `FROM` de Dockerfile (`CFG-003`).

Une règle ligne par ligne ne suit pas une valeur. Les règles OpenGrep de propagation le font. Leurs
alertes, avec l'analyse entre fichiers :

| Application | Alertes de propagation | Détail |
|---|---|---|
| DVWA | 53 | SQL 12, chemin 10, commande 9, en-tête de réponse 8, XSS 6, téléversement 3, redirection 3, `eval` 2 |
| BookStack | 9 | Téléversement de fichier 3, affectation de masse 3, SQL 2, une redirection protégée par un contrôle de même origine |
| RailsGoat | 12 | `constantize` 3, redirection 2, chemin 2, commande, SQL, `Marshal.load`, affectation de masse, `html_safe` |
| Lobsters | 1 | Une valeur de la requête dans un journal JavaScript |

La première passe sur les applications réelles a trouvé des faux positifs, corrigés et couverts
par un test : `$request->query()` de Laravel lu comme une requête de base, `php://input` lu comme
un chemin, redirections vers une URL construite par l'application (`$page->getUrl()`,
`redirect_to @post`, `user_path(params[:id])`, chemin relatif), `or()` d'Active Record et
enregistrements trouvés par `find_by`.

Un flux qui passe par un fichier inclus reste manqué : DVWA
construit son XSS dans un fichier et l'affiche depuis un autre.

### Analyse entre fichiers

Chaque projet du corpus a été scanné deux fois avec les règles OpenGrep par défaut, sans puis avec
l'[analyse entre fichiers](../review/analysis/opengrep.md#analyse-entre-fichiers)
(`--enable-interfile --interfile-depth 3`, `--taint-intrafile` dans les deux passes, 2 jobs) :

| Projet | Fichiers | Alertes sans → avec | Ajoutées | Retirées | Durée | Mémoire maximale |
|---|---|---|---|---|---|---|
| RailsGoat | 179 | 15 → 17 | 2 | 0 | 3,1 → 8,7 s | 0,3 → 0,4 Gio |
| WebGoat | 1 076 | 65 → 68 | 4 | 1 | 28 → 145 s | 0,6 → 1,0 Gio |
| OWASP Juice Shop | 886 | 272 → 273 | 1 | 0 | 22 → 103 s | 0,6 → 0,9 Gio |
| DVWA | 197 | 68 → 68 | 0 | 0 | 1,8 → 4,9 s | 0,3 → 0,4 Gio |
| PyGoat | 333 | 114 → 114 | 0 | 0 | 3,1 → 8,4 s | 0,3 → 0,4 Gio |
| Spring PetClinic | 88 | 12 → 12 | 0 | 0 | 0,8 → 1,4 s | 0,2 → 0,3 Gio |
| Flask | 117 | 1 → 1 | 0 | 0 | 1,9 → 5,9 s | 0,3 → 0,3 Gio |
| Express | 157 | 9 → 9 | 0 | 0 | 1,4 → 3,0 s | 0,3 → 0,3 Gio |
| eShopOnWeb | 324 | 21 → 21 | 0 | 0 | 1,3 → 3,6 s | 0,3 → 0,3 Gio |
| httpie | 157 | 29 → 30 | 1 | 0 | 2,5 → 6,4 s | 0,3 → 0,4 Gio |
| black | 521 | 4 → 4 | 0 | 0 | 12 → 52 s | 0,6 → 0,7 Gio |
| pip | 783 | 13 → 16 | 3 | 0 | 22 → 84 s | 0,5 → 0,8 Gio |
| uvicorn | 96 | 16 → 16 | 0 | 0 | 7,6 → 28 s | 0,3 → 0,4 Gio |
| Lobsters | 726 | 9 → 8 | 0 | 1 | 3,4 → 11 s | 0,3 → 0,5 Gio |
| BookStack | 2 238 | 53 → 58 | 5 | 0 | 18 → 52 s | 0,4 → 1,0 Gio |
| Django | 3 454 | 44 → 38 | 0 | 6 | 27 → 93 s | 0,4 → 1,0 Gio |
| Gitea | 3 829 | 47 → 44 | 1 | 4 | 68 → 104 s | 0,4 → 1,9 Gio |
| Spring Boot | 9 628 | 141 → 143 | 2 | 0 | 48 → 108 s | 0,5 → 1,5 Gio |
| Mattermost | 9 584 | 130 → 126 | 0 | 4 | 340 → 310 s | 0,8 → 3,5 Gio |

Mesuré le 28/12/2026 avec OpenGrep 2.2.0, sur les fichiers qu'envoie `scan-codebase`. La durée est
celle d'OpenGrep ; la mémoire est celle de tout le processus de scan, fichiers compris. Les gros
projets sont mesurés avec plus de jobs dans
[Moteurs de scan : dimensionnement](../advanced/architecture/scan-engine.md#dimensionnement).

- **Mattermost** dépasse la taille qu'un déploiement accepte par défaut, et OpenGrep a
  [abandonné des règles faute de mémoire](../advanced/architecture/scan-engine.md#duree-et-memoire-dun-scan)
  avec l'analyse entre fichiers : ses chiffres sont incomplets.
- **Alertes ajoutées.** Les deux de RailsGoat sont réelles (une commande et un chemin, dans un
  modèle appelé par un contrôleur). Sur WebGoat, une est une piste : un nom d'utilisateur concaténé
  dans du SQL, validé en entrée. La redirection ouverte de Gitea est une piste. Les autres ne sont
  pas des vulnérabilités :
    - un chemin contrôlé avant usage, un utilitaire lancé à la main et un journal de niveau debug
      (WebGoat) ;
    - un nom de fichier tiré d'un en-tête de réponse et nettoyé (httpie), le client HTTP recopié
      dans pip ;
    - une pollution de prototype inatteignable en pratique (Juice Shop), deux journaux du
      gestionnaire d'erreurs de Spring Boot.
- **Alertes retirées.** Ce sont des faux positifs : URL construites par l'administration de Django,
  HTML renvoyé par le propre serveur de Gitea, redirections validées par une fonction d'un autre
  fichier (Mattermost), un `send_file` sur Lobsters.

Une première mesure, le 20/12/2026, avait trouvé surtout des faux positifs sur les applications
réelles (24 sur BookStack, 7 sur Django, 5 sur Gitea) ; les règles ont ensuite été corrigées, chaque
correction couverte par un test.

Les corrections rendent les règles de propagation par défaut plus précises, avec ou sans analyse
entre fichiers :

- les sinks reconnus par leur seul nom exigent désormais le bon objet : un client HTTP
  (`taint-ssrf` en C#), une connexion SQL ou un fragment de requête brut plutôt qu'un constructeur
  de requêtes ou un disque de stockage (`taint-sql` en PHP et en Go), un template Go plutôt que
  `url.Parse` ;
- les valeurs de l'application ne sont plus des données de la requête : une entité trouvée en
  base, une valeur lue dans une constante ou une liste blanche, une valeur comparée à des
  littéraux, une valeur rejetée par un validateur avant usage, le chemin temporaire d'un fichier
  téléversé, un secret CSRF ;
- une source reconnue par un nom de propriété (`$this->files->...`) doit être l'objet requête.

Les 5 alertes restantes sur BookStack demandent ce que le moteur ne suit pas : les clés d'un
tableau, le `$fillable` d'un modèle déclaré dans un autre fichier. Peu de flux traversent les
fichiers par de simples appels de fonction : DVWA construit son XSS dans un fichier qu'un autre
inclut, ce que l'analyse ne suit pas. L'analyse entre fichiers est activée par défaut.

## Méthode

`scripts/detection_benchmark.py` clone l'OWASP Benchmark et les projets du corpus aux commits qu'il
fige, les scanne avec le code du produit et affiche ces chiffres. Les projets sont seulement lus,
jamais exécutés ni compilés ; ni la base de données ni le fichier `.env` ne sont utilisés :

```bash
uv run python scripts/detection_benchmark.py owasp --workdir /tmp/bench --output owasp.json
uv run python scripts/detection_benchmark.py corpus django gitea --workdir /tmp/bench --jobs 2
```

`--rules` mesure les règles d'un autre commit (issues de `git archive`), pour distinguer l'effet des
règles de celui du moteur. Pour l'OWASP Benchmark :

1. Scanner les fichiers qu'envoie `scan-codebase` avec toutes les règles OpenGrep par défaut, sans
   puis avec l'analyse entre fichiers, et avec les règles intégrées
   (`scanner.scan_content_detailed`).
2. Un cas de test est **signalé** quand un finding sur son fichier porte la CWE de sa catégorie,
   ou une CWE fille (338 pour 330, 95 pour 94, 77 pour 78, 80 pour 79, 326 pour 327, 916 pour
   328).
3. Comparer avec `expectedresults-<version>.csv` du benchmark : une vraie vulnérabilité signalée
   est un vrai positif, un cas sûr signalé un faux positif. Le score est calculé par catégorie,
   puis moyenné.

Ce décompte retient un finding par sa CWE et son fichier, comme les scorecards du benchmark ;
il ne vérifie pas la ligne.
