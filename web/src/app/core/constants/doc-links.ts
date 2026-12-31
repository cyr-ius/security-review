/** Published documentation of the project (English at the root, French under `fr/`). */
export const DOCS_URL = 'https://docs.security-review.net/';

/** Interface languages the documentation is translated into (English is served at the root). */
const DOCS_LANGUAGES = new Set(['fr']);

/**
 * ``url`` of a documentation page in the interface ``language`` when the documentation exists
 * in it: an address of the published site gets its language prefix (``fr/``), any other
 * address (a different documentation site) or language (English, Spanish) is kept as is.
 */
export function localizedDocsUrl(url: string, language: string): string {
  if (!DOCS_LANGUAGES.has(language) || !url.startsWith(DOCS_URL)) {
    return url;
  }
  const page = url.slice(DOCS_URL.length);
  if ([...DOCS_LANGUAGES].some((lang) => page === lang || page.startsWith(lang + '/'))) {
    return url;
  }
  return DOCS_URL + language + '/' + page;
}

/**
 * Page of the documentation explaining a screen or a section, with the anchor of its heading
 * in each language (anchors follow the titles, so they differ between languages).
 */
export interface DocLink {
  path: string;
  anchor?: { en: string; fr: string };
}

export const DOC_LINKS = {
  projects: { path: 'usage/projects/' },
  triage: { path: 'usage/triage/' },
  acceptances: {
    path: 'usage/triage/',
    anchor: { en: 'risk-acceptances', fr: 'acceptations-de-risque' },
  },
  rules: { path: 'review/rules/' },
  opengrepRules: {
    path: 'review/analysis/opengrep/',
    anchor: {
      en: 'managing-rules-from-the-web-interface',
      fr: 'gestion-des-regles-depuis-linterface-web',
    },
  },
  checklists: { path: 'review/checklists/' },
  standards: { path: 'review/standards/' },
  settings: {
    path: 'advanced/architecture/controller/',
    anchor: { en: 'settings-stored-in-the-database', fr: 'reglages-enregistres-en-base' },
  },
  users: { path: 'usage/user-accounts/' },
  oidcMappings: { path: 'usage/sso/', anchor: { en: 'oidc-mappings', fr: 'correspondances-oidc' } },
  projectMembers: { path: 'usage/projects/', anchor: { en: 'members', fr: 'membres' } },
  frameworks: {
    path: 'usage/projects/',
    anchor: { en: 'security-frameworks', fr: 'referentiels-de-securite' },
  },
  roles: { path: 'usage/access-control/', anchor: { en: 'roles', fr: 'roles' } },
  tokens: { path: 'usage/tokens/' },
  personalTokens: {
    path: 'usage/tokens/',
    anchor: { en: 'personal-tokens', fr: 'jetons-personnels' },
  },
  activity: { path: 'usage/activity/' },
  scanEngines: {
    path: 'usage/activity/',
    anchor: { en: 'scan-engines', fr: 'moteurs-de-scan' },
  },
  oauthClients: {
    path: 'advanced/mcp-oauth/',
    anchor: { en: 'administration', fr: 'administration' },
  },
  oauthGrants: {
    path: 'advanced/mcp-oauth/',
    anchor: { en: 'connected-clients', fr: 'clients-connectes' },
  },
  sso: { path: 'usage/sso/' },
  osv: {
    path: 'review/analysis/dependencies/',
    anchor: {
      en: 'automatic-update-by-the-controller-server',
      fr: 'mise-a-jour-automatique-par-le-serveur-controller',
    },
  },
  vulnerabilities: { path: 'usage/vulnerabilities/' },
  connectors: { path: 'usage/connectors/' },
  artifacts: { path: 'usage/connectors/artifactory/' },
  audit: { path: 'usage/audit-metrics/' },
  syslog: {
    path: 'usage/audit-metrics/',
    anchor: { en: 'forwarding-to-syslog', fr: 'envoi-vers-syslog' },
  },
} satisfies Record<string, DocLink>;

export type DocTopic = keyof typeof DOC_LINKS;
