# Le fichier AGENTS.md

`AGENTS.md`, à la racine du dépôt, contient les consignes que votre agent lit au début de chaque
session. **Il n'est pas obligatoire** : à la connexion, le serveur MCP explique déjà à l'agent quand et
comment faire une revue de sécurité.

Il renforce cette consigne : certains agents ne lisent qu'une partie des instructions reçues à la
connexion.

## Exemple

Copiez ces lignes dans le fichier `AGENTS.md` du dépôt :

```markdown
# Consignes pour les agents IA

## Sécurité
- Suivez les instructions du serveur MCP `security-review`, sans attendre qu'on vous le demande.
- Nom du projet pour ce serveur : `<nom-du-projet>`.
- S'il ne répond pas, dites-le. Ne prétendez pas avoir fait la revue.
```

Le nom du projet n'est utile que s'il diffère du nom du dépôt.

## Ce qu'il ne faut pas y mettre

- **Les étapes de la revue** : le serveur les donne à jour. Une copie vieillirait dans chaque dépôt.
- **Vos normes de développement** : elles peuvent être fournies par le serveur MCP, pour tous les
  dépôts ([normes de développement](../review/standards.md)).
- **La sévérité à corriger** : elle se règle dans la page **Politiques de sécurité**
  ([findings à corriger](../reference/prompts-tools.md#findings-a-corriger)).

Pour voir ce que l'agent reçoit déjà, ouvrez
[**Consignes de l'agent**](../review/standards.md#consignes-de-lagent) dans la page **Normes**.

!!! warning "Une consigne n'est pas une garantie"
    Un agent peut ignorer ses consignes. Pour rendre la revue obligatoire, exigez-la dans la
    [gate](../review/gate.md#exiger-une-revue-de-lagent) du pipeline.

## Si votre agent lit un autre fichier

Claude Code lit `CLAUDE.md`, et GitHub Copilot `.github/copilot-instructions.md`. Faites-les pointer
vers `AGENTS.md` pour garder une seule source. Par exemple, `CLAUDE.md` :

```markdown
Les consignes du projet sont dans `AGENTS.md`. Suivez-les intégralement.

@AGENTS.md
```

## Étape suivante

En mode partagé, installez l'[extension VS Code ou le plugin IntelliJ](ide.md) pour voir les findings
directement dans votre éditeur.
