import { Routes } from '@angular/router';

// Each title is a message key, translated by I18nTitleStrategy
import { authGuard } from './core/guards/auth.guard';
import { backendGuard } from './core/guards/backend.guard';
import { passwordChangeGuard } from './core/guards/password-change.guard';
import { permissionGuard } from './core/guards/permission.guard';

export const routes: Routes = [
  {
    path: 'unavailable',
    title: 'unavailable.title',
    loadComponent: () =>
      import('./features/unavailable/backend-unavailable.component').then(
        (m) => m.BackendUnavailableComponent,
      ),
  },
  {
    path: 'login',
    title: 'login.title',
    canActivate: [backendGuard],
    loadComponent: () => import('./features/login/login.component').then((m) => m.LoginComponent),
  },
  {
    // Consent screen of the OAuth login of the MCP clients, outside the layout
    path: 'oauth/authorize',
    title: 'oauth.title',
    canActivate: [backendGuard, authGuard],
    loadComponent: () =>
      import('./features/oauth/oauth-consent.component').then((m) => m.OAuthConsentComponent),
  },
  {
    path: '',
    canActivate: [backendGuard, authGuard],
    canActivateChild: [passwordChangeGuard],
    loadComponent: () => import('./layout/layout.component').then((m) => m.LayoutComponent),
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'projects' },
      {
        path: 'projects',
        title: 'layout.projects',
        loadComponent: () =>
          import('./features/projects/project-list/project-list.component').then(
            (m) => m.ProjectListComponent,
          ),
      },
      {
        path: 'projects/:project',
        title: 'reportTable.project',
        loadComponent: () =>
          import('./features/projects/project-detail/project-detail.component').then(
            (m) => m.ProjectDetailComponent,
          ),
      },
      {
        path: 'findings',
        canActivate: [permissionGuard('reports.read')],
        title: 'projectFindings.title',
        loadComponent: () =>
          import('./features/findings/findings-page/findings-page.component').then(
            (m) => m.FindingsPageComponent,
          ),
      },
      {
        path: 'findings/:id',
        canActivate: [permissionGuard('reports.read')],
        title: 'findingPage.title',
        loadComponent: () =>
          import('./features/findings/finding-page/finding-page.component').then(
            (m) => m.FindingPageComponent,
          ),
      },
      {
        path: 'vulnerabilities',
        canActivate: [permissionGuard('reports.read')],
        title: 'layout.vulnerabilities',
        loadComponent: () =>
          import('./features/vulnerabilities/vulnerability-list/vulnerability-list.component').then(
            (m) => m.VulnerabilityListComponent,
          ),
      },
      {
        path: 'projects/:project/findings',
        title: 'projectFindings.title',
        loadComponent: () =>
          import('./features/findings/findings-page/findings-page.component').then(
            (m) => m.FindingsPageComponent,
          ),
      },
      {
        path: 'projects/:project/frameworks',
        title: 'frameworks.title',
        loadComponent: () =>
          import('./features/projects/project-frameworks/project-frameworks.component').then(
            (m) => m.ProjectFrameworksComponent,
          ),
      },
      // Former addresses of the risk acceptances, now a view of the findings
      // (absolute: a relative redirect drops the query parameters)
      {
        path: 'risk-acceptances',
        pathMatch: 'full',
        redirectTo: '/findings?view=acceptances',
      },
      {
        path: 'projects/:project/risk-acceptances',
        pathMatch: 'full',
        redirectTo: '/projects/:project/findings?view=acceptances',
      },
      {
        path: 'reports',
        title: 'layout.reports',
        loadComponent: () =>
          import('./features/reports/report-list/report-list.component').then(
            (m) => m.ReportListComponent,
          ),
      },
      {
        path: 'rules',
        canActivate: [permissionGuard('rules.read')],
        loadComponent: () =>
          import('./features/rules/rules-page/rules-page.component').then(
            (m) => m.RulesPageComponent,
          ),
        children: [
          {
            path: '',
            title: 'layout.rules',
            loadComponent: () =>
              import('./features/rules/rule-list/rule-list.component').then(
                (m) => m.RuleListComponent,
              ),
          },
          {
            path: 'opengrep',
            title: 'opengrepRules.title',
            loadComponent: () =>
              import('./features/opengrep-rules/opengrep-rule-list.component').then(
                (m) => m.OpenGrepRuleListComponent,
              ),
          },
        ],
      },
      { path: 'opengrep-rules', pathMatch: 'full', redirectTo: 'rules/opengrep' },
      {
        path: 'checklists',
        title: 'layout.checklists',
        canActivate: [permissionGuard('rules.read')],
        loadComponent: () =>
          import('./features/checklists/checklist-list/checklist-list.component').then(
            (m) => m.ChecklistListComponent,
          ),
      },
      {
        path: 'standards',
        canActivate: [permissionGuard('standards.read')],
        title: 'layout.standards',
        loadComponent: () =>
          import('./features/standards/standard-list/standard-list.component').then(
            (m) => m.StandardListComponent,
          ),
      },
      {
        path: 'policies',
        canActivate: [permissionGuard('policies.manage')],
        title: 'layout.policies',
        loadComponent: () =>
          import('./features/policies/policy-list/policy-list.component').then(
            (m) => m.PolicyListComponent,
          ),
      },
      {
        path: 'about',
        title: 'about.title',
        loadComponent: () =>
          import('./features/about/about.component').then((m) => m.AboutComponent),
      },
      {
        path: 'account',
        title: 'layout.account',
        loadComponent: () =>
          import('./features/account/account-page/account.component').then(
            (m) => m.AccountComponent,
          ),
      },
      {
        path: 'users',
        canActivate: [permissionGuard('users.manage')],
        loadComponent: () =>
          import('./features/users/users-page/users-page.component').then(
            (m) => m.UsersPageComponent,
          ),
        children: [
          {
            path: '',
            title: 'layout.users',
            loadComponent: () =>
              import('./features/users/user-list.component').then((m) => m.UserListComponent),
          },
          {
            path: 'roles',
            title: 'layout.roles',
            loadComponent: () =>
              import('./features/access/role-list/role-list.component').then(
                (m) => m.RoleListComponent,
              ),
          },
          {
            path: 'sso',
            title: 'layout.sso',
            loadComponent: () =>
              import('./features/sso/sso-page/sso-page.component').then((m) => m.SsoPageComponent),
          },
        ],
      },
      {
        path: 'tokens',
        title: 'layout.tokens',
        canActivate: [permissionGuard('tokens.manage')],
        loadComponent: () =>
          import('./features/tokens/project-token-list.component').then(
            (m) => m.ProjectTokenListComponent,
          ),
      },
      {
        path: 'mcp-clients',
        title: 'layout.mcpClients',
        canActivate: [permissionGuard('tokens.manage')],
        loadComponent: () =>
          import('./features/mcp-clients/oauth-clients/oauth-clients.component').then(
            (m) => m.OAuthClientsComponent,
          ),
      },
      {
        path: 'activity',
        title: 'layout.activity',
        canActivate: [permissionGuard('settings.manage')],
        loadComponent: () =>
          import('./features/scan-engines/scan-engine-list.component').then(
            (m) => m.ScanEngineListComponent,
          ),
      },
      {
        path: 'audit',
        title: 'layout.audit',
        canActivate: [permissionGuard('audit.read')],
        loadComponent: () =>
          import('./features/audit/audit-log/audit-log.component').then((m) => m.AuditLogComponent),
      },
      // Former address of the Activity page, named after the scan engines it lists
      { path: 'scan-engines', pathMatch: 'full', redirectTo: 'activity' },
      // Former page of the groups, replaced by the roles of the users and the OIDC mappings
      { path: 'groups', pathMatch: 'full', redirectTo: 'users' },
      // Former single settings page, split into the three pages below
      { path: 'settings', pathMatch: 'full', redirectTo: 'settings/general' },
      // Former addresses of the Roles and OIDC pages, now tabs of the Users page
      { path: 'roles', pathMatch: 'full', redirectTo: 'users/roles' },
      { path: 'sso', pathMatch: 'full', redirectTo: 'users/sso' },
      { path: 'role-mappings', pathMatch: 'full', redirectTo: 'users/sso' },
      {
        path: 'settings/general',
        title: 'settings.generalTitle',
        canActivate: [permissionGuard('settings.manage')],
        loadComponent: () =>
          import('./features/settings/general-settings/general-settings.component').then(
            (m) => m.GeneralSettingsComponent,
          ),
      },
      // Former address of the report language, now on the Activity page
      { path: 'settings/language', pathMatch: 'full', redirectTo: 'activity' },
      // Former address of the outgoing proxy, now on the General page
      { path: 'settings/proxy', pathMatch: 'full', redirectTo: 'settings/general' },
      {
        path: 'settings/connectors',
        title: 'connectors.title',
        canActivate: [permissionGuard('settings.manage')],
        loadComponent: () =>
          import('./features/settings/connectors/connectors.component').then(
            (m) => m.ConnectorsComponent,
          ),
      },
      // Former address of the Connectors screen
      {
        path: 'settings/advisories',
        title: 'settings.osvTitle',
        canActivate: [permissionGuard('settings.manage')],
        loadComponent: () =>
          import('./features/settings/advisory-settings/advisory-settings.component').then(
            (m) => m.AdvisorySettingsComponent,
          ),
      },
      {
        path: 'reports/:id',
        title: 'common.reportPage',
        loadComponent: () =>
          import('./features/reports/report-detail/report-detail.component').then(
            (m) => m.ReportDetailComponent,
          ),
      },
    ],
  },
  { path: '**', redirectTo: '' },
];
