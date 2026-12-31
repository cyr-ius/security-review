# Comment ça marche

**Security Review apprend à votre agent IA à relire votre code comme un expert en sécurité.**

Vous gardez l'agent que vous utilisez déjà (GitHub Copilot, Claude, Cursor...). Le serveur MCP
de Security Review lui donne la méthode d'un relecteur sécurité, puis enregistre ce qu'il trouve.

## Qui fait quoi pendant une revue

| Qui | Son rôle |
|---|---|
| **Vous** | Demandez la revue, puis décidez du sort de chaque faille |
| **L'agent IA** | Lit le code, réfléchit, confirme les failles et les corrige |
| **Le serveur MCP** | Donne les instructions, les points à vérifier et les outils, puis garde le rapport |

```mermaid
sequenceDiagram
    actor D as Développeur
    participant A as Agent IA
    participant M as Serveur MCP
    D->>A: Relis mes changements côté sécurité
    A->>M: Comment dois-je faire la revue ?
    M-->>A: Les instructions et les points à vérifier
    A->>M: Scanne ce code
    M-->>A: Les lignes suspectes
    Note over A: Lit le code, vérifie chaque piste,<br/>écarte les fausses alertes
    A->>M: Voici mon rapport
    M-->>A: Rapport enregistré
    A-->>D: Les failles trouvées et leur correction
```

Un exemple :

1. Vous venez d'écrire une route qui cherche un client par son nom. Vous demandez : *« Relis mes
   changements côté sécurité »*.
2. Le serveur indique à l'agent ce qu'il doit vérifier : injections, droits d'accès, secrets
   dans le code... Son scan signale une requête SQL suspecte.
3. L'agent ouvre le fichier et confirme : le nom saisi par l'utilisateur arrive tel quel dans la
   requête.
4. Il enregistre la faille, vous l'explique et corrige le code.

Après la connexion, l'agent reçoit aussi ces instructions quand il écrit du code : il relit ses
propres modifications sans que vous le demandiez. Le [fichier AGENTS.md](getting-started/agents-md.md)
renforce cette consigne. Pour chaque étape en détail, voir
[Fonctionnement d'une revue](review/index.md).

## Choisir votre installation

Le serveur MCP peut s'installer de deux façons :

- **En local** (mode local), directement sur le poste du développeur : quelques lignes dans le fichier
  `.mcp.json` suffisent.
- **Sur un serveur ou dans un conteneur** (mode partagé), pour toute l'équipe et des fonctionnalités
  plus poussées : interface web, analyse statique (SAST), règles personnalisées et blocage des pipelines.

La revue se déroule de la même façon dans les deux modes. La différence tient à qui voit les
résultats, et aux contrôles automatiques qui s'y ajoutent.

| | Mode local | Mode partagé |
|---|---|---|
| Pour qui | Un développeur, pour essayer ou travailler hors ligne | Une équipe (**recommandé**) |
| À installer | `uv` seulement : l'agent lance le serveur MCP | Le serveur MCP, le serveur Controller et une base, dans des conteneurs |
| Revue du code par l'agent | ✅ | ✅ |
| Règles de scan (plus de 330) | ✅ | ✅ (personnalisables) |
| Checklists (plus de 300 points à vérifier) | ✅ | ✅ (personnalisables) |
| Normes de développement de votre organisation | — | ✅ (à rédiger dans l'interface web) |
| Rapports | Sur votre poste | Centralisés, visibles par l'équipe |
| Décider du sort d'une faille | Dans la conversation avec l'agent | Dans l'interface web |
| Recherche de dépendances vulnérables | — | ✅ (avec la base d'avis importée) |
| Analyse SAST (297 règles OpenGrep) | — | ✅ |
| Blocage d'un pipeline (gate) | — | ✅ |

!!! info "Règles et checklists sont livrées avec le serveur MCP"
    Elles sont prêtes à l'emploi dans les deux modes. En mode local, vous les utilisez telles quelles :
    vous ne pouvez ni les modifier, ni en ajouter, ni en supprimer. Pour les adapter à votre
    organisation, choisissez le mode partagé.

### Mode local

Tout se passe sur votre poste, sans réseau, sans jeton et sans serveur à administrer. L'agent
lance lui-même le serveur MCP, et les rapports restent dans une base locale.

```mermaid
flowchart LR
    dev(["Développeur"]) --> agent
    subgraph ws["Poste du développeur"]
        agent["Agent IA<br/>VS Code, Claude"] -- "stdio" --> mcp["Serveur MCP<br/>security-review-mcp<br/>(processus lancé par l'agent)"]
        mcp --> sqlite[("Base SQLite<br/>locale")]
    end
```

!!! success "Ce que vous pouvez faire en mode local"
    - Faire relire vos changements, ou tout le dépôt, par votre agent.
    - Lui faire suivre les checklists fournies.
    - Repérer les lignes suspectes grâce aux règles de scan fournies.
    - Garder l'historique des rapports et le faire écrire dans un fichier `SECURITY_REPORT.md`.
    - Trier les failles en parlant à l'agent.

Installation en une étape : [Mode local (stdio)](getting-started/stdio.md).

### Mode partagé

Les agents de tous les postes appellent le même serveur MCP. L'équipe sécurité lit et trie les
rapports dans l'interface web du serveur Controller, que les pipelines appellent aussi.

```mermaid
flowchart LR
    dev(["Développeur"]) --> agent
    subgraph ws["Poste du développeur"]
        agent["Agent IA<br/>VS Code, Claude"]
    end
    analyst(["Analyste cyber<br/>(navigateur)"])
    ci(["Pipeline CI/CD<br/>security-review-ci"])
    subgraph srv["Serveur ou cluster (conteneurs)"]
        mcp["Conteneur serveur MCP<br/>security-review-mcp"]
        ctl["Conteneur du serveur Controller<br/>security-review-controller<br/>interface web, API REST"]
        pg[("Conteneur PostgreSQL<br/>rapports, règles, jetons")]
        eng["Moteurs de scan × N (facultatifs)<br/>security-review-scan-engine"]
    end
    agent -- "HTTPS /mcp<br/>jeton MCP" --> mcp
    analyst -- "HTTPS /ui<br/>compte utilisateur" --> ctl
    ci -- "HTTPS /api/v1/ci<br/>jeton ci" --> ctl
    mcp --> pg
    ctl --> pg
    ctl -. "scans de code" .-> eng
    style eng stroke-dasharray: 5 5
```

Mise en place : [Mode partagé](getting-started/deploy.md).

## Les quatre services

| Service | Qui l'utilise | À quoi il sert | Mode |
|---|---|---|---|
| [**Serveur MCP**](advanced/architecture/mcp-server.md) | Les agents IA | Guide la revue et enregistre les rapports | Local et partagé |
| [**Serveur Controller**](advanced/architecture/controller.md) | Les personnes | Montre les rapports, permet de décider et d'administrer. Il héberge l'interface web et donne accès à toutes les fonctions décrites dans le menu [**Application**](usage/index.md) | Partagé |
| [**Client de pipeline**](advanced/architecture/ci.md) | Les pipelines CI/CD | Scanne le dépôt et bloque un déploiement risqué | Partagé |
| [**Moteur de scan**](advanced/architecture/scan-engine.md) | Le serveur Controller | Prend en charge les scans de code quand il y en a beaucoup. Sans lui, le serveur Controller s'en charge | Partagé, facultatif |

En résumé : **l'agent parle au serveur MCP ; les personnes et les pipelines utilisent le serveur
Controller.** Pour une équipe, déployez les deux : sans serveur Controller, personne ne peut lire les
rapports dans un navigateur, décider d'une faille, ni créer les jetons des agents.

## Et maintenant ?

- Essayer seul, en quelques minutes : [Mode local](getting-started/stdio.md).
- Installer pour une équipe : [Mode partagé](getting-started/deploy.md).
