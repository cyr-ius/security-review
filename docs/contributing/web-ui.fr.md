# Interface web (Angular)

L'application Angular 22 (signaux, zoneless, Bootstrap 5) est dans `web/`. Sa build est écrite
dans `src/security_review/webui/`, d'où le serveur Controller la sert sur `/ui/` et le wheel l'embarque.

```bash
cd web
npm ci
npm run build                 # build de production (à refaire avant uv build)
npm start                     # serveur de dev sur http://localhost:4200/ui/
npm run format                # Prettier
```

`npm start` redirige `/api` vers `http://127.0.0.1:8080` (`web/proxy.conf.json`). Lancez le serveur
Controller en parallèle avec `security-review-controller serve --port 8080`.

Ou utilisez la configuration VS Code **Controller (debug: FastAPI + Angular)**, qui démarre les deux
sous le débogueur. Chaque enregistrement d'un fichier de `web/src/` recharge la page (styles et
templates sans rechargement complet), et les points d'arrêt posés dans les fichiers `.ts` sont pris
en compte. Dans le devcontainer, Chrome est ouvert sur le poste local et le port 4200 est redirigé
automatiquement.

## Organisation de `web/src/app/`

| Dossier | Contenu |
|---|---|
| `core/` | Services (appels à l'API, session, triage), guards, intercepteurs, modèles de l'API (`models/api.models.ts`), traductions (`i18n/`) |
| `features/` | Un dossier par page (`reports`, `rules`, `tokens`, `access`…), chargé par `app.routes.ts` |
| `shared/` | Composants et utilitaires réutilisables, sans logique métier |
| `layout/` | Coque de l'application (menu, en-tête) |

## Conventions de code

- **Composants** : template et styles dans des fichiers séparés. Une fonctionnalité à plusieurs
  pages a un dossier par composant (`features/access/role-list/`) ; ses fichiers partagés
  (styles, classe de base, messages d'erreur) restent à la racine de la fonctionnalité.
- **Formulaires** : les formulaires de saisie utilisent les Signal Forms (`form()`,
  `[formField]`, validateurs avec un message traduit) ; les filtres de liste et les listes
  dynamiques de cases à cocher restent de simples gestionnaires d'événements.
- **Taille** : les pages utilisent la petite taille de Bootstrap : `btn-sm`, `form-control-sm`,
  `form-select-sm`, `input-group-sm`, libellés `form-label small mb-1`. Seules la page de connexion
  et les fenêtres plein écran (consentement OAuth, session expirée) gardent la taille par défaut.
- **Appels HTTP** : par `rxResource` pour les données d'une page, ou `await
  firstValueFrom(...)` pour une action ; pas de `.subscribe()` dans les composants.
- **État** : `signal()` et `computed()` ; une valeur dérivée d'une autre mais modifiable (un
  formulaire rempli avec les réglages chargés) est un `linkedSignal()`. `effect()` est réservé aux
  vrais effets de bord (attributs du document, stockage local, minuteries), jamais pour recopier
  un signal dans un autre. Un service expose ses signaux avec `asReadonly()` et les modifie par
  des méthodes nommées.
- **Dossiers** : `shared/` contient des composants réutilisables sans logique métier : ils
  reçoivent leurs données par des entrées et répondent par des sorties, jamais par un service
  métier de `core/` (la fiche d'un finding émet la décision, `TriageService` l'enregistre). La
  coquille de l'application est `layout/`.
- **Templates** : liaisons de l'hôte dans `host: {}` (pas de `@HostListener`) ; un message qui
  explique pourquoi un champ est invalide lui est relié par `aria-describedby`.
- **Actualisation** : une page qui suit une activité extérieure (revues, findings, événements
  d'audit) appelle `reloadOnReturn` (`shared/utils/reload-on-return.ts`) pour relire ses données
  quand l'onglet du navigateur redevient visible, avec une condition qui l'évite quand la
  relecture ferait perdre des lignes ajoutées par l'utilisateur (**Afficher plus**) ; elle garde un
  `app-refresh-button`. Une page dont les données ne changent que par elle-même (réglages,
  règles, rôles) n'a pas de bouton d'actualisation.
- **Couleurs** : variables Bootstrap (`var(--bs-…)`) ou jetons de `styles.css` (`--app-…`),
  jamais une couleur écrite dans un composant, pour que les thèmes clair et sombre fonctionnent,
  ainsi que les deux identités visuelles : `data-app-brand` sur l'élément racine (`BrandService`)
  choisit les jetons de l'identité cobalt (`[data-app-brand='cobalt']`, polices embarquées depuis
  `@fontsource-variable`) ou garde les jetons classiques. Un nouveau jeton reçoit une valeur dans
  les deux.

### Tableaux

`app-table-controls` porte les filtres, sur une ligne au-dessus du tableau, alignés à droite : le
contenu qu'il encadre (compteur), une loupe, puis les filtres.

**Recherche**

- Il n'a pas de champ de recherche : la loupe mène à celui de la barre du haut.
- Il relie son `search` à ce champ tant qu'il est affiché (`PageSearchService`), une page n'en
  ajoute donc jamais.
- Quand une page affiche plusieurs listes, la loupe choisit celle où chercher : donnez à chacune un
  `searchPlaceholder` qui la nomme.

**Filtres**

- Un élément marqué `control`, filtre géré par la page elle-même, précède les filtres. Un élément
  marqué `heading`, comme le titre de la liste, se place à gauche de la ligne.
- Chaque filtre est à choix multiples (`TableControlMultiFilter`, rien de coché : pas de filtre),
  avec un bouton tout / rien sélectionner dans son menu, et un champ de recherche au-delà de
  5 options.
- `knownValues` et `matchesFilter` gardent ses valeurs et testent une ligne.
- Pas d'en-tête de carte pour le compteur, ni d'autre ligne de recherche ou de filtres.

**Tri et défilement**

- Le tri se choisit sur les en-têtes de colonne (`<th [appSortHeader]="sort" sortKey="name">`), avec
  un `TableSort` nommé d'après le tableau (`shared/utils/table-sort.ts`) que le navigateur mémorise
  sous `secreview.sort.<nom>`.
- Le tableau principal d'une page défile en lui-même, avec `table-scroll` à côté de
  `table-responsive` (il prend la hauteur restante de la fenêtre), ou `table-scroll-capped` sous un
  formulaire (au plus la hauteur de la fenêtre). Les deux sont dans `styles.css`.

**Clavier**

- Pour parcourir ses lignes avec les flèches haut et bas, mettez `appRowNavigation`
  (`shared/directives/row-navigation.directive.ts`) sur la `<table>` et `data-row-link` sur le lien
  ou le bouton qui ouvre chaque ligne (la barre d'espace coche sa case, s'il y en a une). Un seul
  tableau de ce type par page.
- Une touche qui agit sur toute la page se teste avec `isPageKey` (`shared/utils/page-keys.ts`).

## Types de l'API REST

`core/models/api.generated.ts` est généré depuis le schéma OpenAPI du serveur Controller : ne le
modifiez jamais. Après un changement des schémas de `src/security_review/web_api/schemas/` :

```bash
uv run python scripts/generate_api_types.py          # écrit le fichier
uv run python scripts/generate_api_types.py --check  # code de sortie 1 s'il n'est pas à jour
```

Les composants importent leurs types de `core/models/api.models.ts`, qui nomme les types générés
et contient ce que le schéma ne décrit pas (paramètres de requête, constantes, fonctions) :

- `export type About = Api.About;` quand le type généré suffit ;
- `Refine<Api.AuditEvent, { action: AuditAction }>` quand un champ est plus précis dans
  l'interface (une union au lieu d'une chaîne). Le build échoue quand ce champ disparaît du schéma
  ou prend un type incompatible.

Tous les champs d'une réponse sont obligatoires, car l'API les envoie toujours ; les champs d'une
requête qui ont une valeur par défaut sont facultatifs.

## Traductions de l'interface

L'interface est traduite en anglais, français et espagnol par un service maison
(`web/src/app/core/i18n/`), sans dépendance supplémentaire. Chaque page a son catalogue dans
`core/i18n/messages/<page>.ts`, déclaré dans `messages/index.ts`, avec ses messages dans les trois
langues :

```ts
export const tokens = defineMessages({
  en: { 'tokens.created': 'Token “{label}” created.' },
  fr: { 'tokens.created': 'Jeton « {label} » créé.' },
  es: { 'tokens.created': 'Token «{label}» creado.' },
});
```

- Dans un template : `{{ 'tokens.title' | t }}`, ou avec des paramètres
  `{{ 'tokens.created' | t: { label: name } }}`.
- Dans le code : `I18nService.translate(...)` (confirmations, messages des validateurs Signal
  Forms via `message: () => ...`). Un message affiché plus tard (succès, erreur) est gardé sous la
  forme `msg(clé, paramètres)` et traduit dans le template, pour suivre un changement de langue.
- Le titre des routes est une clé, traduite par `I18nTitleStrategy`.
- Un lien vers la documentation est un point d'interrogation cerclé à côté du titre :
  `<app-help-link topic="tokens" />`. Les sujets, avec leur page et l'ancre du titre en anglais
  et en français, sont dans `core/constants/doc-links.ts`. `tests/test_mkdocs_hooks.py` vérifie
  que chaque sujet atteint un titre de `docs/` dans les deux langues : renommer un titre le fait
  échouer tant que l'ancre n'est pas corrigée.

- Le texte du rapport PDF sur les référentiels de sécurité est le seul catalogue absent de
  `messages/index.ts` (`framework-report-document.ts`) : comme `pdfmake`, il est chargé à la demande, pour
  que le premier chargement tienne dans le budget de `angular.json`.

Les clés sont typées : une clé inconnue, ou absente d'une des trois langues, fait échouer
`npm run build`.

## Vérifications

```bash
npm --prefix web run build                                   # vérifie aussi les clés i18n
npm --prefix web exec --no -- prettier --check <changed files>
```

Une modification du catalogue de l'audit (`core/i18n/messages/audit.ts`) est aussi vérifiée par
`uv run pytest tests/test_audit.py` : chaque type d'événement d'audit doit avoir son libellé
dans les trois langues. Les routes REST appelées par l'interface sont décrites dans
[Serveur Controller (FastAPI)](controller.md).
