# Le fichier AGENTS.md

L'agent lit `AGENTS.md`, à la racine du dépôt, au début de chaque session. C'est là que vous lui
demandez de faire les revues de sécurité et de suivre les normes de votre organisation.

!!! note "Le serveur demande déjà la revue"
    À la connexion, les [instructions du serveur MCP](../advanced/architecture/mcp-server.md#prompts-outils-et-ressources)
    exigent une revue de sécurité de toute modification de code, de configuration ou de
    dépendances avant que l'agent dise la tâche terminée, dans tous les dépôts. L'hôte décide de
    les montrer au modèle, et le modèle peut encore les ignorer : `AGENTS.md` répète la règle et
    contient ce qui est propre au dépôt. Seul le [gate](../review/gate.md) du pipeline rend la
    revue obligatoire, puisque le développeur maîtrise l'agent et ce fichier.

## Ce qu'il contient

| Section | Pourquoi |
|---|---|
| **Le nom du projet** | Tous les rapports arrivent au même endroit : le gate, les tendances et la posture fonctionnent sur ce nom. Sans lui, l'agent prend le nom du dépôt, comme le demandent les instructions du serveur |
| **Avant d'écrire du code** | L'agent récupère les [normes de développement](../review/standards.md) auprès du serveur |
| **Avant de terminer une tâche** | L'agent fait la revue de sécurité et enregistre le rapport |
| **Ce qui est propre au dépôt** | Commandes de test, structure, exceptions locales |

## Exemple

Copiez ce fichier à la racine du dépôt et remplacez seulement `<nom-du-projet>`. Il convient
à tous les langages : l'agent choisit les normes et les checklists d'après les fichiers qu'il
modifie.

```markdown
# Consignes pour les agents IA

## Projet
- Nom du projet pour le serveur MCP `security-review` : `<nom-du-projet>`.
- Utilisez toujours ce nom dans `save_security_report`.

## Avant d'écrire du code
- Appelez `get_development_standards` avec les fichiers que vous allez modifier
  (ou les technologies du changement).
- Appliquez ces normes. Signalez tout écart avec sa raison.
- Ne recopiez pas les normes ici : le serveur les fournit à jour.

## Avant de déclarer une tâche terminée
1. Scannez les fichiers modifiés : `scan_code` pour un seul fichier, dans la limite de
   `scan_code_max_lines` (donnée par `request_project`), sinon `scan_changes`, ou `scan_diff` si
   sa commande ne peut pas s'exécuter. Jamais `scan_codebase` pour un changement. Vérifiez chaque
   piste dans le code.
2. Appelez `list_checklists`, puis `get_review_checklist` pour :
   - le langage de chaque fichier modifié et `*` ;
   - chaque framework utilisé par le code (`django`, `spring`, `nextjs`...) ;
   - `api` si des routes ou des endpoints changent ;
   - `auth` si la connexion, les comptes, les sessions ou les rôles changent ;
   - `llm` si du code qui appelle un modèle de langage, un agent ou un serveur MCP change ;
   - `internet-exposed` si le projet est exposé sur Internet et que ses routes, son authentification ou son déploiement changent ;
   - `privacy` si du code qui traite des données personnelles change ;
   - `config` si un Dockerfile, un fichier YAML ou de configuration change ;
   - `cicd` si un pipeline CI/CD change.
3. Si un manifeste, un lockfile ou un SBOM change, appelez `scan_dependencies` sur chacun
   et parcourez la checklist `dependencies`.
4. Terminez toujours par `save_security_report`, une seule fois pour tous les fichiers, même si
   le scan n'a rien trouvé : projet `<nom-du-projet>`,
   `review_type` `security-review`, branche et commit, `checklist_results` et `scan_rules` remplis.
5. Corrigez les findings `critical` et `high` de la modification, et ceux de la sévérité donnée par
   `get_review_checklist` ou `scan_code` (`fix_min_severity`). Proposez-les ensuite comme `fixed`,
   puis suivez les `next_steps` de la `gate` renvoyée avec le rapport.
6. Ne changez jamais un statut. Utilisez `propose_finding_status` avec un motif.

## Avant un push
- Appelez `scan_changes` (sinon `scan_diff`), puis relisez en profondeur tout le diff à pousser, tous ses commits ensemble : flux de données
  entre fichiers, appelants du code modifié, autorisations, checklists. Enregistrez le rapport
  sur le commit à pousser.
- Ne sautez cette revue que si un rapport enregistré couvre déjà tout ce diff en profondeur sur
  ce commit.
- N'appelez `scan_codebase` que pour une revue de tout le dépôt, demandée par le développeur ou
  par `request_project`.

Si le serveur `security-review` ne répond pas, dites-le. Ne prétendez pas avoir fait la revue.

## Propre à ce dépôt
- Ajoutez ici vos commandes de test et vos exceptions locales.
- En cas de conflit avec les normes du serveur, ce fichier prévaut.
```

L'étape 5 suit les [findings à corriger](../reference/prompts-tools.md#findings-a-corriger)
réglés une fois pour tous les dépôts dans les politiques de sécurité, page **Politiques de
sécurité** (ou `SECREVIEW_FIX_MIN_SEVERITY` pour les projets sans politique) : changez la
sévérité là plutôt que dans chaque `AGENTS.md`.

## Les autres hôtes

Certains hôtes lisent un autre fichier : `CLAUDE.md` pour Claude Code,
`.github/copilot-instructions.md` pour GitHub Copilot. Faites-les pointer vers `AGENTS.md` pour
garder une seule source. Par exemple, `CLAUDE.md` :

```markdown
Les consignes du projet sont dans `AGENTS.md`. Suivez-les intégralement.

@AGENTS.md
```

## Les normes restent dans le serveur

Ne recopiez pas les normes dans `AGENTS.md` : un administrateur les écrit une fois dans la page
**Normes**, et une mise à jour s'applique tout de suite à tous les agents. Une norme ne peut
jamais affaiblir la sécurité : en cas de conflit, l'agent garde le comportement sûr.

**Pour aller plus loin :** [normes de développement](../review/standards.md),
[fonctionnement d'une revue](../review/index.md).
