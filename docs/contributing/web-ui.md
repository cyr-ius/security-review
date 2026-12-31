# Web interface (Angular)

The Angular 22 application (signals, zoneless, Bootstrap 5) is in `web/`. Its build is written
into `src/security_review/webui/`, from where the Controller server serves it on `/ui/` and the
wheel embeds it.

```bash
cd web
npm ci
npm run build                 # production build (to redo before uv build)
npm start                     # dev server on http://localhost:4200/ui/
npm run format                # Prettier
```

`npm start` forwards `/api` to `http://127.0.0.1:8080` (`web/proxy.conf.json`). Start the
Controller server in parallel with `security-review-controller serve --port 8080`.

Or use the VS Code configuration **Controller server (debug: FastAPI + Angular)**, which starts both
under the debugger. Every save of a file of `web/src/` reloads the page (styles and templates
without a full reload), and the breakpoints set in the `.ts` files are honored. In the
devcontainer, Chrome is opened on the local workstation and port 4200 is forwarded automatically.

## Layout of `web/src/app/`

| Folder | Content |
|---|---|
| `core/` | Services (API calls, session, triage), guards, interceptors, models of the API (`models/api.models.ts`), translations (`i18n/`) |
| `features/` | One folder per page (`reports`, `rules`, `tokens`, `access`…), loaded by `app.routes.ts` |
| `shared/` | Reusable components and utilities without business logic |
| `layout/` | Shell of the application (menu, header) |

## Code conventions

- **Components**: template and styles in separate files. A feature with several pages has one
  folder per component (`features/access/role-list/`); its shared files (styles, base class,
  error messages) stay at the root of the feature.
- **Forms**: the input forms use the Signal Forms (`form()`, `[formField]`, validators with a
  translated message); the list filters and the dynamic lists of checkboxes stay plain event
  handlers.
- **Size**: the pages use the small Bootstrap size: `btn-sm`, `form-control-sm`,
  `form-select-sm`, `input-group-sm`, labels `form-label small mb-1`. Only the login page and the
  full-screen dialogs (OAuth consent, expired session) keep the default size.
- **HTTP calls**: through `rxResource` for the data of a page, or `await
  firstValueFrom(...)` for an action; no `.subscribe()` in the components.
- **State**: `signal()` and `computed()`; a value derived from another one but still editable (a
  form filled with the loaded settings) is a `linkedSignal()`. `effect()` is kept for real side
  effects (document attributes, local storage, timers), never to copy a signal into another. A
  service exposes its signals with `asReadonly()` and changes them through named methods.
- **Folders**: `shared/` holds reusable components without business logic: they get their data
  through inputs and report through outputs, never through a business service of `core/` (the
  finding card emits the decision, `TriageService` saves it). The shell of the application is
  `layout/`.
- **Templates**: host bindings in `host: {}` (no `@HostListener`); a message that explains why a
  field is invalid is linked to it with `aria-describedby`.
- **Refresh**: a page that follows outside activity (reviews, findings, audit events) calls
  `reloadOnReturn` (`shared/utils/reload-on-return.ts`) to read its data again when the browser
  tab becomes visible, with a condition that skips it when the reload would drop rows the user
  added (**Load more**); it keeps an `app-refresh-button`. A page whose data only changes through
  the page itself (settings, rules, roles) has no refresh button.
- **Colors**: Bootstrap variables (`var(--bs-…)`) or the design tokens of `styles.css`
  (`--app-…`), never a color written in a component, so that the light and dark themes work,
  and both visual identities: `data-app-brand` on the root element (`BrandService`) selects the
  tokens of the cobalt identity (`[data-app-brand='cobalt']`, its fonts bundled from
  `@fontsource-variable`) or keeps the classic ones. A new token gets a value in both.

### Tables

`app-table-controls` holds the filters, on one line above the table, aligned on the right: the
content it wraps (count), a magnifier, then the filters.

**Search**

- It has no search field: the magnifier leads to the field of the top bar.
- It links its `search` to that field while it is shown (`PageSearchService`), so a page never adds
  one.
- When a page shows several lists, the magnifier chooses the one to search: give each a
  `searchPlaceholder` that names it.

**Filters**

- An element marked `control`, a filter the page handles itself, comes before the filters. One
  marked `heading`, such as the title of the list, comes at the left end of the line.
- Every filter is a multiple choice (`TableControlMultiFilter`, nothing ticked: no filter), with a
  select all / none button in its menu, and a search field beyond 5 options.
- `knownValues` and `matchesFilter` keep its values and test a row.
- Do not add a card header for the count, and no other search or filter row.

**Sort and scroll**

- The sort is chosen on the column headers (`<th [appSortHeader]="sort" sortKey="name">`), with a
  `TableSort` named after the table (`shared/utils/table-sort.ts`) that the browser remembers under
  `secreview.sort.<name>`.
- The main table of a page scrolls inside itself, with `table-scroll` next to `table-responsive`
  (it takes the height left in the window), or `table-scroll-capped` under a form (at most the
  height of the window). Both are in `styles.css`.

**Keyboard**

- To browse its rows with the up and down arrows, put `appRowNavigation`
  (`shared/directives/row-navigation.directive.ts`) on the `<table>` and `data-row-link` on the link
  or button that opens each row (the space bar ticks its box, if any). Use one such table per page.
- A key that acts on the whole page is tested with `isPageKey` (`shared/utils/page-keys.ts`).

## Types of the REST API

`core/models/api.generated.ts` is generated from the OpenAPI schema of the Controller server:
never edit it. After a change of the schemas in `src/security_review/web_api/schemas/`:

```bash
uv run python scripts/generate_api_types.py          # write the file
uv run python scripts/generate_api_types.py --check  # exit code 1 when it is not up to date
```

The components import their types from `core/models/api.models.ts`, which names the generated
types and holds what the schema does not describe (query parameters, constants, functions):

- `export type About = Api.About;` when the generated type is enough;
- `Refine<Api.AuditEvent, { action: AuditAction }>` when a field is more precise in the interface
  (a union instead of a string). The build fails when this field leaves the schema or changes to
  an incompatible type.

Every field of an answer is required, since the API always sends it; the fields of a request that
have a default value are optional.

## Interface translations

The interface is translated into English, French and Spanish by an in-house service
(`web/src/app/core/i18n/`), without any extra dependency. Each page has its catalog in
`core/i18n/messages/<page>.ts`, declared in `messages/index.ts`, with its messages in the three
languages:

```ts
export const tokens = defineMessages({
  en: { 'tokens.created': 'Token “{label}” created.' },
  fr: { 'tokens.created': 'Jeton « {label} » créé.' },
  es: { 'tokens.created': 'Token «{label}» creado.' },
});
```

- In a template: `{{ 'tokens.title' | t }}`, or with parameters
  `{{ 'tokens.created' | t: { label: name } }}`.
- In the code: `I18nService.translate(...)` (confirmations, messages of the Signal Forms
  validators through `message: () => ...`). A message shown later (success, error) is kept as
  `msg(key, parameters)` and translated in the template, so that it follows a change of language.
- The title of the routes is a key, translated by `I18nTitleStrategy`.
- A link to the documentation is a circled question mark next to the title:
  `<app-help-link topic="tokens" />`. The topics, with their page and the anchor of the heading
  in English and in French, are in `core/constants/doc-links.ts`. `tests/test_mkdocs_hooks.py`
  checks that each topic reaches a heading of `docs/` in both languages: renaming a heading
  makes it fail until the anchor is fixed.

- The text of the PDF report on the security frameworks is the only catalog left out of
  `messages/index.ts` (`framework-report-document.ts`): with `pdfmake`, it is loaded on demand, to keep
  the first page load within the budget of `angular.json`.

The keys are typed: an unknown key, or a key missing in one of the three languages, fails
`npm run build`.

## Checks

```bash
npm --prefix web run build                                   # also checks the i18n keys
npm --prefix web exec --no -- prettier --check <changed files>
```

A change of the audit catalog (`core/i18n/messages/audit.ts`) is also checked by
`uv run pytest tests/test_audit.py`: every kind of audit event needs its label in the three
languages. The REST routes called by the interface are described in
[Controller server (FastAPI)](controller.md).
