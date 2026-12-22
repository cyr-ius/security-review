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
| [Règles OpenGrep](../review/analysis/opengrep.md#regles-par-defaut) (`SECREVIEW_OPENGREP_ENABLED=true`) | Arbre syntaxique, et flux de données pour les règles de propagation (taint) (165 aujourd'hui, 77 lors de la mesure des scores ci-dessous) | Analyse statique (SAST) : une valeur lue dans la requête est suivie jusqu'à un appel dangereux, un assainissement en chemin l'arrête |

L'analyse de propagation suit une valeur **dans un fichier** : à travers les variables, la
construction de chaînes, les listes et les dictionnaires, et à travers les fonctions du fichier
(`--taint-intrafile`, `SECREVIEW_OPENGREP_TAINT_INTRAFILE`).
L'[analyse entre fichiers](../review/analysis/opengrep.md#analyse-entre-fichiers), activée par
défaut, la suit aussi d'un fichier à l'autre (contrôleur, puis service, puis couche d'accès aux
données) : elle est mesurée [à part](#analyse-entre-fichiers), les scores ci-dessous sont mesurés
sans elle. La revue par l'IA, guidée par les [checklists](../review/checklists.md), et une
relecture humaine couvrent les flux que le scan manque, la logique métier et les contrôles absents
(autorisation, par exemple).

## Résultats

Score de l'OWASP Benchmark : **taux de vrais positifs (TPR) moins taux de faux positifs (FPR)**,
par catégorie, puis moyenne des catégories. Un outil qui signale tout, ou rien, obtient 0 %.

| Benchmark | Cas de test | Règles intégrées | Règles OpenGrep | Les deux moteurs |
|---|---|---|---|---|
| Java 1.2 | 2 740 | 23 % | 59 % | **67 %** (TPR 85 %, FPR 19 %) |
| Python 0.1 | 1 230 | 16 % | 31 % | **45 %** (TPR 77 %, FPR 31 %) |

Mesuré le 12/11/2026 avec OpenGrep 1.31.0 et `--taint-intrafile`, et les règles du commit
`0a0614b1` (147 règles OpenGrep, règles intégrées de `default_rules.toml`). Sans
`--taint-intrafile`, Java obtient 51 % (TPR 84 %, FPR 34 %) : suivre la valeur dans les méthodes
d'aide d'un cas de test montre quand elles renvoient une constante. Python est inchangé.

### Avec la revue par l'IA (estimation)

Le scan produit des pistes que la [revue par l'IA](../review/index.md) confirme ou écarte
en lisant le code. Pour estimer le score de cette chaîne complète, 394 cas de test signalés
(209 Java, 185 Python) ont été tirés au hasard et triés à l'aveugle par un agent IA (Claude
Sonnet), qui ne voyait que le code du fichier de test et les alertes, jamais le résultat
attendu :

| Benchmark | Vraies alertes gardées | Fausses alertes écartées | Score estimé (fourchette à 95 %) |
|---|---|---|---|
| Java 1.2 | 89 / 89 | 119 / 120 | **85 %** (81 à 85 %) |
| Python 0.1 | 78 / 79 | 93 / 106 | **72 %** (65 à 74 %) |

Les taux mesurés sur l'échantillon sont appliqués aux taux de vrais et de faux positifs de tout
le benchmark ; la fourchette vient des intervalles de confiance à 95 % de ces taux. La revue ne
peut pas augmenter la détection : le score estimé reste sous le taux de vrais positifs des
règles.

C'est une estimation, pas une mesure du benchmark :

- l'échantillon est limité (120 cas Java sûrs, 106 cas Python sûrs), et une partie des cas Java
  a été triée sur les alertes des règles d'avant `--taint-intrafile` ;
- l'agent a parfois gardé une alerte sans motif précis : ces erreurs gardent de fausses alertes,
  elles font donc baisser l'estimation plutôt que la gonfler ;
- l'agent voyait un fichier à la fois et avait pour consigne de supposer que les fonctions
  d'aide font ce que leur nom indique, là où une vraie revue explore le dépôt ;
- l'OWASP Benchmark est public : le modèle connaît peut-être ses idiomes, ce qui peut flatter le
  tri ;
- le score dépend du modèle de l'hôte qui fait la revue.

### Java, par catégorie (les deux moteurs)

| Catégorie | CWE | TPR | FPR | Score |
|---|---|---|---|---|
| Injection de commande | 78 | 63 % | 35 % | 27 % |
| Chiffrement faible | 327 | 75 % | 0 % | 75 % |
| Hachage faible | 328 | 69 % | 0 % | 69 % |
| Injection LDAP | 90 | 89 % | 22 % | 67 % |
| Traversée de chemin | 22 | 82 % | 31 % | 51 % |
| Cookie non sécurisé | 614 | 100 % | 0 % | 100 % |
| Injection SQL | 89 | 94 % | 26 % | 68 % |
| Violation de frontière de confiance | 501 | 87 % | 47 % | 40 % |
| Aléa faible | 330 | 100 % | 0 % | 100 % |
| Injection XPath | 643 | 93 % | 15 % | 78 % |
| Cross-site scripting | 79 | 89 % | 32 % | 57 % |

### Python, par catégorie (les deux moteurs)

| Catégorie | CWE | TPR | FPR | Score |
|---|---|---|---|---|
| Injection de commande | 78 | 54 % | 100 % | -46 % |
| Injection de code | 94 | 100 % | 100 % | 0 % |
| Désérialisation | 502 | 100 % | 33 % | 67 % |
| Hachage faible | 328 | 100 % | 0 % | 100 % |
| Injection LDAP | 90 | 50 % | 0 % | 50 % |
| Traversée de chemin | 22 | 65 % | 43 % | 22 % |
| Redirection ouverte | 601 | 77 % | 43 % | 34 % |
| Cookie non sécurisé | 614 | 100 % | 0 % | 100 % |
| Injection SQL | 89 | 60 % | 0 % | 60 % |
| Violation de frontière de confiance | 501 | 50 % | 26 % | 24 % |
| Aléa faible | 330 | 100 % | 0 % | 100 % |
| Injection XPath | 643 | 63 % | 31 % | 32 % |
| Cross-site scripting | 79 | 58 % | 29 % | 29 % |
| Entités externes XML | 611 | 100 % | 35 % | 65 % |

## Lecture des résultats

- **La plupart des faux positifs restants viennent des conditions et des conteneurs.** Un cas
  de test est sûr quand la valeur est abandonnée ou remplacée en chemin (une branche jamais
  prise, un élément de liste qui n'est pas celui relu, une valeur remplacée dans un
  dictionnaire). OpenGrep n'évalue pas les conditions et ne distingue pas les clés d'un
  conteneur : un tel cas est signalé, et laissé à la revue. Les méthodes d'aide qui renvoient une
  constante ne sont plus signalées, puisque l'analyse suit les fonctions du fichier.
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
corrigée. Le corpus couvre WebGoat, Spring PetClinic, Django, Flask, Express, OWASP Juice Shop,
eShopOnWeb, Gitea et une application Rust (Axum, SQLx), plus des projets Python hors web
(httpie, black, pip, uvicorn), sur lesquels les arguments de la ligne de commande et
l'environnement ne sont pas des sources.

### PHP, Ruby, Kotlin, Android et Terraform

Ces familles n'ont pas d'OWASP Benchmark : chacune est mesurée sur une application volontairement
vulnérable (ce qui est détecté) et sur une application réelle maintenue (ce qui est du bruit),
avec les règles intégrées (les familles du langage, plus `CFG-*` pour Terraform).

| Langage | Application vulnérable | Alertes | Application réelle | Alertes |
|---|---|---|---|---|
| PHP | DVWA | 41 | BookStack (Laravel) | 0 `PHP-*` |
| Ruby, Rails | RailsGoat | 18 | Lobsters | 18 |
| Kotlin, Android | AndroGoat | 14 | Now in Android | 2 (`allowBackup`) |
| Terraform | TerraGoat | 29 | terraform-aws-eks | 6 |

Mesuré le 2026-11-21 avec les règles du commit qui les ajoute. Une première passe a trouvé des
faux positifs sur les applications réelles, désormais corrigés et couverts par un test :
identifiants MySQL entre backticks lus comme des commandes shell (`PHP-001`, `RB-001`), `raw` sur
une chaîne fixe (`RB-005`), clé de hash sous forme de chaîne lue comme un fragment SQL (`RB-002`),
et commentaire finissant par `from IRSA` lu comme un `FROM` de Dockerfile (`CFG-003`). Les
alertes restantes sur les applications réelles sont des pistes à vérifier : `raw` avec un nom
d'utilisateur interpolé, commande lancée par un shell, `0.0.0.0/0` dans une règle de sortie
(`CFG-004` ne distingue pas l'entrée de la sortie), sauvegardes autorisées.

Une règle ligne par ligne ne suit pas une valeur. Les règles OpenGrep de propagation de PHP et Ruby
le font, au sein d'un fichier :

| Application | Alertes OpenGrep | Détail |
|---|---|---|
| DVWA | 38 | Commande 9, SQL 8, XSS 6, redirection 3, `eval` 2, chemin 10 |
| BookStack | 3 | Une redirection protégée par un contrôle de même origine, deux `unlink` |
| RailsGoat | 9 | Tous les flux connus : SQL, `Marshal.load`, `constantize`, `send_file`, redirections, `html_safe` |
| Lobsters | 2 | Une durée interpolée dans du SQL, un `send_file` |

La première passe sur les applications réelles a trouvé des faux positifs, corrigés et couverts
par un test : `$request->query()` de Laravel lu comme une requête de base, `php://input` lu comme
un chemin, redirections vers une URL construite par l'application (`$page->getUrl()`,
`redirect_to @post`, `user_path(params[:id])`, chemin relatif), `or()` d'Active Record et
enregistrements trouvés par `find_by`. Un flux qui traverse plusieurs fichiers reste manqué : DVWA
construit son XSS dans un fichier et l'affiche depuis un autre.

### Analyse entre fichiers

Chaque projet du corpus a été scanné deux fois avec les règles OpenGrep par défaut, sans puis avec
l'[analyse entre fichiers](../review/analysis/opengrep.md#analyse-entre-fichiers)
(`--enable-interfile --interfile-depth 3`, `--taint-intrafile` dans les deux passes, 2 jobs). La
première passe a trouvé surtout des faux positifs sur les applications réelles ; les règles ont
ensuite été corrigées, chaque correction couverte par un test :

| Projet | Alertes ajoutées, première passe | Alertes ajoutées, règles corrigées | Dont réelles | Durée | Mémoire maximale |
|---|---|---|---|---|---|
| RailsGoat | 2 | 2 | 2 (commande et chemin dans un modèle appelé par un contrôleur) | 3 → 10 s | 259 → 319 Mio |
| WebGoat | 4 | 4 | 1 ou 2 (un nom d'utilisateur concaténé dans du SQL, validé en entrée) | 25 → 134 s | 528 → 986 Mio |
| OWASP Juice Shop | 7 | 1 | 0 (une pollution de prototype inatteignable en pratique) | 15 → 67 s | 525 → 767 Mio |
| DVWA, PyGoat, Spring PetClinic, Flask | 0 | 0 | | × 2 à 3 | + 10 à 25 % |
| eShopOnWeb | 3 | 0 | | × 2 | + 20 % |
| Lobsters | 1 | 0 | | × 3,5 | + 55 % |
| BookStack | 24 | 5 | 0 | 14 → 48 s | 286 → 897 Mio |
| Django | 7 | 0 | | 27 → 96 s | 311 → 855 Mio |
| Gitea | 5 | 1 | Une piste (redirection ouverte) | 43 → 96 s | 300 Mio → 1,9 Gio |

Mesuré le 2026-12-20 avec OpenGrep 2.2.0, sur les fichiers qu'envoie `scan-codebase` pour Juice Shop
et Gitea (fichiers source uniquement). Les règles corrigées ne perdent aucun résultat du scan sans
analyse entre fichiers sur les applications volontairement vulnérables, et l'analyse entre fichiers
retire aussi des faux positifs : six redirections ouvertes sur Django (URL construites par son
interface d'administration), quatre XSS DOM sur Gitea (HTML renvoyé par son propre serveur), un
`send_file` sur Lobsters.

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

1. Scanner le code du benchmark avec les règles OpenGrep par défaut du langage
   (`opengrep scan --json --taint-intrafile --config src/security_review/rules/opengrep/<language> <benchmark>`),
   et chaque fichier de test avec les règles intégrées (`scanner.scan_content_detailed`).
2. Un cas de test est **signalé** quand un finding sur son fichier porte la CWE de sa catégorie,
   ou une CWE fille (338 pour 330, 95 pour 94, 77 pour 78, 80 pour 79, 326 pour 327, 916 pour
   328).
3. Comparer avec `expectedresults-<version>.csv` du benchmark : une vraie vulnérabilité signalée
   est un vrai positif, un cas sûr signalé un faux positif. Le score est calculé par catégorie,
   puis moyenné.

Ce décompte retient un finding par sa CWE et son fichier, comme les scorecards du benchmark ;
il ne vérifie pas la ligne.
