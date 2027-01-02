import { HttpClient, HttpHeaders, HttpParams, HttpResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, map } from 'rxjs';
import {
  About,
  AccessRole,
  AccessRoleWrite,
  AdvisoryOverview,
  AppSettings,
  AuditPage,
  AuditQuery,
  AuditSyslogSettings,
  AppNotification,
  AuditSyslogUpdate,
  AuthConfig,
  AuthSource,
  ChecklistCatalog,
  ChecklistItemWrite,
  ChecklistReloadResult,
  CodebaseReviewState,
  ProjectProfile,
  ProjectProfileFacts,
  WafRecommendations,
  CustomRuleCatalog,
  CustomRuleWrite,
  AgentGuidance,
  DevStandard,
  DevStandardCatalog,
  DevStandardWrite,
  Finding,
  FindingComment,
  FindingDecision,
  FindingSeverityChange,
  FindingViewCounts,
  Identity,
  KnownProject,
  LoginSession,
  OAuthGrant,
  OAuthOverview,
  ScanEngineList,
  OAuthPendingRequest,
  OAuthRedirect,
  OAuthSettings,
  OAuthSettingsUpdate,
  OidcSettings,
  OidcSettingsUpdate,
  OidcTestResult,
  PermissionInfo,
  PersonalTokenRole,
  Preferences,
  ProjectDeleted,
  ProjectRenamed,
  ProjectFinding,
  ProjectFindingPage,
  ProjectFindingQuery,
  ProjectFrameworks,
  ProjectFrameworksReport,
  PendingProject,
  PolicyRules,
  ProjectPolicy,
  FallbackFixSeverity,
  GateFindings,
  GateResult,
  SecurityPolicy,
  SecurityPolicyWrite,
  Permission,
  PendingProjectApproved,
  ProjectAutojoin,
  ProjectSummary,
  ProjectToken,
  ProjectTokenCreated,
  ProjectTokenRole,
  ProxyUpdate,
  Report,
  NewCodeEvaluation,
  ReportQuery,
  ReportSummary,
  RevokedUser,
  RiskAcceptancePage,
  RiskAcceptanceQuery,
  RulePackImportResult,
  RulePackSection,
  SkillTarget,
  RuleReloadResult,
  OpenGrepRule,
  OpenGrepRuleCatalog,
  OpenGrepRuleProposal,
  OpenGrepRuleProposalList,
  OpenGrepRuleWrite,
  OpenGrepRuleValidation,
  StandardPackImportResult,
  ArtifactApplication,
  ArtifactImported,
  ArtifactLink,
  ArtifactRepositoryName,
  ArtifactRequest,
  ArtifactStatus,
  UnlinkedApplications,
  ArtifactVersion,
  ProjectArtifacts,
  ConnectorDestination,
  ConnectorSystem,
  ConnectorKind,
  ConnectorTarget,
  ConnectorTargetUpdate,
  ConnectorSettings,
  ConnectorTestResult,
  ConnectorUpdate,
  FindingExport,
  TokenRoleChoice,
  Trend,
  VulnerabilityPage,
  VulnerabilityQuery,
  VulnerablePackagePage,
  UpdateStatus,
  UserProjectBinding,
  WebUser,
  WebUserWithPassword,
  OidcMappingCatalog,
  OidcRoleMappingWrite,
  ProjectMember,
  Versioned,
  PackageSortKey,
} from '../models/api.models';

/** Base path of the REST API (served by the same origin as the application). */
export const API_URL = '/api/v1';

/** Typed access to the REST API of Security Review. */
@Injectable({ providedIn: 'root' })
export class ApiService {
  private readonly http = inject(HttpClient);

  /** Version and links of the About page. */
  about(): Observable<About> {
    return this.http.get<About>(`${API_URL}/about`);
  }

  /** Latest release on GitHub against the running version. */
  aboutUpdate(): Observable<UpdateStatus> {
    return this.http.get<UpdateStatus>(`${API_URL}/about/update`);
  }

  /** Preferences of the logged-in web user, kept for every browser it uses. */
  preferences(): Observable<Preferences> {
    return this.http.get<Preferences>(`${API_URL}/me/preferences`);
  }

  setPreferences(preferences: Preferences): Observable<Preferences> {
    return this.http.put<Preferences>(`${API_URL}/me/preferences`, preferences);
  }

  me(): Observable<Identity> {
    return this.http.get<Identity>(`${API_URL}/me`);
  }

  /** Login methods offered besides the access token (public route). */
  authConfig(): Observable<AuthConfig> {
    return this.http.get<AuthConfig>(`${API_URL}/auth/config`);
  }

  /** Log a web user in; the returned session is used as a bearer token (public route). */
  login(username: string, password: string): Observable<LoginSession> {
    return this.http.post<LoginSession>(`${API_URL}/auth/login`, { username, password });
  }

  /** Change the password of the logged-in web user; returns a new session. */
  /** Record the logout of the web user in the audit log (the session is then dropped). */
  logout(): Observable<void> {
    return this.http.post<void>(`${API_URL}/me/logout`, null);
  }

  changePassword(currentPassword: string, newPassword: string): Observable<LoginSession> {
    return this.http.put<LoginSession>(`${API_URL}/me/password`, {
      current_password: currentPassword,
      new_password: newPassword,
    });
  }

  users(): Observable<WebUser[]> {
    return this.http.get<WebUser[]>(`${API_URL}/users`);
  }

  /**
   * Create a web user with its roles and its projects (every project with allProjects), the
   * only source of its permissions. A local one without password gets a generated one, returned
   * once; an OIDC one has no password and also gets those of its OIDC mappings at each login.
   */
  createUser(
    username: string,
    authSource: AuthSource,
    roleIds: number[],
    allProjectsPermissions: Permission[],
    projects: UserProjectBinding[],
    password: string | null,
  ): Observable<WebUserWithPassword> {
    return this.http.post<WebUserWithPassword>(`${API_URL}/users`, {
      username,
      auth_source: authSource,
      role_ids: roleIds,
      all_projects_permissions: allProjectsPermissions,
      projects,
      password,
    });
  }

  /** Replace the roles and projects given to a web user (those of its OIDC mappings are kept). */
  updateUser(
    id: number,
    roleIds: number[],
    allProjectsPermissions: Permission[],
    projects: UserProjectBinding[],
  ): Observable<WebUser> {
    return this.http.put<WebUser>(`${API_URL}/users/${id}`, {
      role_ids: roleIds,
      all_projects_permissions: allProjectsPermissions,
      projects,
    });
  }

  /** Known projects whose name contains ``search`` (users.manage), to give roles on them. */
  searchProjects(search: string, limit = 50): Observable<KnownProject[]> {
    const params = new HttpParams().set('search', search).set('limit', limit);
    return this.http.get<KnownProject[]>(`${API_URL}/access/projects`, { params });
  }

  /** Users who have a project (users.manage), with their version. */
  projectMembers(project: string): Observable<Versioned<ProjectMember[]>> {
    return this.http
      .get<ProjectMember[]>(`${API_URL}/access/projects/${encodeURIComponent(project)}/members`, {
        observe: 'response',
      })
      .pipe(map(versioned));
  }

  /** Replace the users who have a project (users.manage); refused (412) when they changed
   * since ``version`` was read. */
  setProjectMembers(
    project: string,
    members: { user_id: number; permissions: Permission[] }[],
    version: string | null,
  ): Observable<ProjectMember[]> {
    return this.http.put<ProjectMember[]>(
      `${API_URL}/access/projects/${encodeURIComponent(project)}/members`,
      { members },
      { headers: ifMatch(version) },
    );
  }

  /** Replace the password of a web user (generated when null) and end its sessions. */
  resetUserPassword(id: number, password: string | null): Observable<WebUserWithPassword> {
    return this.http.post<WebUserWithPassword>(`${API_URL}/users/${id}/password`, { password });
  }

  /** Delete a web user; a deleted OIDC user is revoked (never created again by a login). */
  deleteUser(id: number): Observable<void> {
    return this.http.delete<void>(`${API_URL}/users/${id}`);
  }

  revokedUsers(): Observable<RevokedUser[]> {
    return this.http.get<RevokedUser[]>(`${API_URL}/users/revoked`);
  }

  /** Let a deleted OIDC user be created again at its next login. */
  liftRevocation(username: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/users/revoked/${encodeURIComponent(username)}`);
  }

  customRules(): Observable<CustomRuleCatalog> {
    return this.http.get<CustomRuleCatalog>(`${API_URL}/rules`);
  }

  opengrepRules(): Observable<OpenGrepRuleCatalog> {
    return this.http.get<OpenGrepRuleCatalog>(`${API_URL}/opengrep/rules`);
  }

  opengrepRule(id: string): Observable<OpenGrepRule> {
    return this.http.get<OpenGrepRule>(`${API_URL}/opengrep/rules/${encodeURIComponent(id)}`);
  }

  createOpenGrepRule(rule: OpenGrepRuleWrite): Observable<OpenGrepRule> {
    return this.http.post<OpenGrepRule>(`${API_URL}/opengrep/rules`, rule);
  }

  updateOpenGrepRule(id: string, rule: OpenGrepRuleWrite): Observable<OpenGrepRule> {
    return this.http.put<OpenGrepRule>(`${API_URL}/opengrep/rules/${encodeURIComponent(id)}`, rule);
  }

  deleteOpenGrepRule(id: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/opengrep/rules/${encodeURIComponent(id)}`);
  }

  validateOpenGrepRule(rule: OpenGrepRuleWrite): Observable<OpenGrepRuleValidation> {
    return this.http.post<OpenGrepRuleValidation>(`${API_URL}/opengrep/rules/validate`, rule);
  }

  /** OpenGrep rules proposed by agents and waiting for a decision. */
  opengrepProposals(): Observable<OpenGrepRuleProposalList> {
    return this.http.get<OpenGrepRuleProposalList>(`${API_URL}/opengrep/proposals`);
  }

  /** Install a proposed rule, as proposed or as corrected in `content`. */
  approveOpenGrepProposal(id: number, content: string): Observable<OpenGrepRuleProposal> {
    return this.http.post<OpenGrepRuleProposal>(`${API_URL}/opengrep/proposals/${id}/approve`, {
      content,
    });
  }

  rejectOpenGrepProposal(id: number, reason: string | null): Observable<OpenGrepRuleProposal> {
    return this.http.post<OpenGrepRuleProposal>(`${API_URL}/opengrep/proposals/${id}/reject`, {
      reason,
    });
  }

  checklistItems(): Observable<ChecklistCatalog> {
    return this.http.get<ChecklistCatalog>(`${API_URL}/checklists`);
  }

  createChecklistItem(item: ChecklistItemWrite): Observable<ChecklistReloadResult> {
    return this.http.post<ChecklistReloadResult>(`${API_URL}/checklists`, item);
  }

  updateChecklistItem(
    domain: string,
    id: string,
    item: ChecklistItemWrite,
  ): Observable<ChecklistReloadResult> {
    return this.http.put<ChecklistReloadResult>(
      `${API_URL}/checklists/${encodeURIComponent(domain)}/${encodeURIComponent(id)}`,
      item,
    );
  }

  deleteChecklistItem(domain: string, id: string): Observable<void> {
    return this.http.delete<void>(
      `${API_URL}/checklists/${encodeURIComponent(domain)}/${encodeURIComponent(id)}`,
    );
  }

  /** The standards (without content); ``search`` also reads their content on the server. */
  devStandards(search?: string): Observable<DevStandardCatalog> {
    return this.http.get<DevStandardCatalog>(`${API_URL}/standards`, {
      params: search ? { search } : {},
    });
  }

  devStandard(slug: string): Observable<DevStandard> {
    return this.http.get<DevStandard>(`${API_URL}/standards/${encodeURIComponent(slug)}`);
  }

  /** Instructions and prompts the MCP server gives the agents (read-only). */
  agentGuidance(): Observable<AgentGuidance> {
    return this.http.get<AgentGuidance>(`${API_URL}/agent-guidance`);
  }

  createDevStandard(standard: DevStandardWrite): Observable<DevStandard> {
    return this.http.post<DevStandard>(`${API_URL}/standards`, standard);
  }

  updateDevStandard(slug: string, standard: DevStandardWrite): Observable<DevStandard> {
    return this.http.put<DevStandard>(`${API_URL}/standards/${encodeURIComponent(slug)}`, standard);
  }

  deleteDevStandard(slug: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/standards/${encodeURIComponent(slug)}`);
  }

  createCustomRule(rule: CustomRuleWrite): Observable<RuleReloadResult> {
    return this.http.post<RuleReloadResult>(`${API_URL}/rules`, rule);
  }

  updateCustomRule(id: string, rule: CustomRuleWrite): Observable<RuleReloadResult> {
    return this.http.put<RuleReloadResult>(`${API_URL}/rules/${encodeURIComponent(id)}`, rule);
  }

  deleteCustomRule(id: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/rules/${encodeURIComponent(id)}`);
  }

  setCustomRuleEnabled(id: string, enabled: boolean): Observable<RuleReloadResult> {
    return this.http.patch<RuleReloadResult>(`${API_URL}/rules/${encodeURIComponent(id)}/enabled`, {
      enabled,
    });
  }

  /** TOML pack of the rules and checklist items that differ from the defaults. */
  exportRulePack(sections: RulePackSection[]): Observable<Blob> {
    let params = new HttpParams();
    for (const section of sections) {
      params = params.append('sections', section);
    }
    return this.http.get(`${API_URL}/packs/rules`, { params, responseType: 'blob' });
  }

  importRulePack(name: string, content: string): Observable<RulePackImportResult> {
    return this.http.post<RulePackImportResult>(`${API_URL}/packs/rules`, { name, content });
  }

  /** Security review as an Agent Skill (zip), in the skills folder of the target agent. */
  exportSkill(target: SkillTarget): Observable<Blob> {
    const params = new HttpParams().set('target', target);
    return this.http.get(`${API_URL}/packs/skill`, { params, responseType: 'blob' });
  }

  /** TOML pack of every development standard (disabled ones included). */
  exportStandardPack(): Observable<Blob> {
    return this.http.get(`${API_URL}/packs/standards`, { responseType: 'blob' });
  }

  importStandardPack(name: string, content: string): Observable<StandardPackImportResult> {
    return this.http.post<StandardPackImportResult>(`${API_URL}/packs/standards`, {
      name,
      content,
    });
  }

  projects(): Observable<ProjectSummary[]> {
    return this.http.get<ProjectSummary[]>(`${API_URL}/projects`);
  }

  /** POST /api/v1/projects: a new project, read by its creator (projects.create). */
  createProject(project: string): Observable<ProjectSummary> {
    return this.http.post<ProjectSummary>(`${API_URL}/projects`, { project });
  }

  /** GET /api/v1/projects/pending: projects requested by MCP agents (projects.create). */
  pendingProjects(): Observable<PendingProject[]> {
    return this.http.get<PendingProject[]>(`${API_URL}/projects/pending`);
  }

  /** Approve a requested project: the requester gets the reader role on it, created if new. */
  approvePendingProject(id: number): Observable<PendingProjectApproved> {
    return this.http.post<PendingProjectApproved>(
      `${API_URL}/projects/pending/${id}/approve`,
      null,
    );
  }

  /** Reject a requested project: the request is deleted. */
  rejectPendingProject(id: number): Observable<void> {
    return this.http.delete<void>(`${API_URL}/projects/pending/${id}`);
  }

  /** PUT /api/v1/projects/{project}/autojoin: block or allow again the autojoin of a project
   * the caller reads (projects.create). */
  setProjectAutojoin(project: string, blocked: boolean): Observable<ProjectAutojoin> {
    return this.http.put<ProjectAutojoin>(
      `${API_URL}/projects/${encodeURIComponent(project)}/autojoin`,
      { blocked },
    );
  }

  /** GET /api/v1/projects/{project}/frameworks: the project against the security frameworks. */
  projectFrameworks(project: string): Observable<ProjectFrameworks> {
    return this.http.get<ProjectFrameworks>(
      `${API_URL}/projects/${encodeURIComponent(project)}/frameworks`,
    );
  }

  /** GET /api/v1/projects/{project}/frameworks/report: the content of the PDF report. */
  projectFrameworksReport(project: string): Observable<ProjectFrameworksReport> {
    return this.http.get<ProjectFrameworksReport>(
      `${API_URL}/projects/${encodeURIComponent(project)}/frameworks/report`,
    );
  }

  /** GET /api/v1/projects/{project}/codebase-review: the codebase review asked of the agent. */
  codebaseReview(project: string): Observable<CodebaseReviewState> {
    return this.http.get<CodebaseReviewState>(
      `${API_URL}/projects/${encodeURIComponent(project)}/codebase-review`,
    );
  }

  /** PUT /api/v1/projects/{project}/codebase-review: ask the agent for a codebase review, once
   * and/or every ``interval_days`` days (findings.triage on the project). */
  setCodebaseReview(
    project: string,
    requested: boolean,
    intervalDays: number | null,
  ): Observable<CodebaseReviewState> {
    return this.http.put<CodebaseReviewState>(
      `${API_URL}/projects/${encodeURIComponent(project)}/codebase-review`,
      { requested, interval_days: intervalDays },
    );
  }

  /** PUT /api/v1/projects/{project}/default-branch: pin the default branch of the repository,
   * or unpin it with null (findings.triage on the project). */
  setDefaultBranch(project: string, branch: string | null): Observable<CodebaseReviewState> {
    return this.http.put<CodebaseReviewState>(
      `${API_URL}/projects/${encodeURIComponent(project)}/default-branch`,
      { branch },
    );
  }

  /** GET /api/v1/projects/{project}/profile: identity card of a project. */
  projectProfile(project: string): Observable<ProjectProfile> {
    return this.http.get<ProjectProfile>(
      `${API_URL}/projects/${encodeURIComponent(project)}/profile`,
    );
  }

  /** PUT /api/v1/projects/{project}/profile: confirm the identity card of a project
   * (findings.triage on the project). */
  confirmProfile(project: string, facts: ProjectProfileFacts): Observable<ProjectProfile> {
    return this.http.put<ProjectProfile>(
      `${API_URL}/projects/${encodeURIComponent(project)}/profile`,
      facts,
    );
  }

  /** GET /api/v1/projects/{project}/waf: WAF recommendations of a project. */
  wafRecommendations(project: string): Observable<WafRecommendations> {
    return this.http.get<WafRecommendations>(
      `${API_URL}/projects/${encodeURIComponent(project)}/waf`,
    );
  }

  /** POST /api/v1/projects/{project}/rename: the project and its references (projects.delete). */
  renameProject(project: string, name: string): Observable<ProjectRenamed> {
    return this.http.post<ProjectRenamed>(
      `${API_URL}/projects/${encodeURIComponent(project)}/rename`,
      { name },
    );
  }

  /** DELETE /api/v1/projects/{project}: the project and its references (projects.delete). */
  deleteProject(project: string): Observable<ProjectDeleted> {
    return this.http.delete<ProjectDeleted>(`${API_URL}/projects/${encodeURIComponent(project)}`);
  }

  projectTokens(): Observable<ProjectToken[]> {
    return this.http.get<ProjectToken[]>(`${API_URL}/project-tokens`);
  }

  /**
   * projects null: every project (refused for a CI/CD token). expiresInDays null: the default
   * validity of the server (SECREVIEW_TOKEN_MAX_DAYS). accessRoleId and projectPermissions: the
   * role of an api token and its per-project permissions on its projects.
   */
  createProjectToken(
    label: string,
    projects: string[] | null,
    role: ProjectTokenRole,
    expiresInDays: number | null = null,
    accessRoleId: number | null = null,
    projectPermissions: Permission[] = [],
  ): Observable<ProjectTokenCreated> {
    return this.http.post<ProjectTokenCreated>(`${API_URL}/project-tokens`, {
      label,
      projects,
      role,
      expires_in_days: expiresInDays,
      access_role_id: accessRoleId,
      project_permissions: projectPermissions,
    });
  }

  /** The roles an api token may hold. */
  tokenRoles(): Observable<TokenRoleChoice[]> {
    return this.http.get<TokenRoleChoice[]>(`${API_URL}/project-tokens/roles`);
  }

  /** The personal tokens (REST API and MCP) of the logged-in user. */
  myTokens(): Observable<ProjectToken[]> {
    return this.http.get<ProjectToken[]>(`${API_URL}/me/tokens`);
  }

  /** Create a personal token of the logged-in user: api (its rights) or mcp (the projects it
   * may read); its secret is shown once. */
  createMyToken(
    label: string,
    expiresInDays: number | null,
    role: PersonalTokenRole = 'api',
  ): Observable<ProjectTokenCreated> {
    return this.http.post<ProjectTokenCreated>(`${API_URL}/me/tokens`, {
      label,
      role,
      expires_in_days: expiresInDays,
    });
  }

  deleteMyToken(id: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/me/tokens/${encodeURIComponent(id)}`);
  }

  /** A pending OAuth request of an MCP client (consent screen). */
  oauthRequest(request: string): Observable<OAuthPendingRequest> {
    return this.http.post<OAuthPendingRequest>(`${API_URL}/oauth/request`, { request });
  }

  /** Approve or deny a pending OAuth request: the answer gives where the browser goes. */
  oauthDecide(request: string, approve: boolean): Observable<OAuthRedirect> {
    const decision = approve ? 'approve' : 'deny';
    return this.http.post<OAuthRedirect>(`${API_URL}/oauth/${decision}`, { request });
  }

  /** The MCP clients the logged-in user approved. */
  myOAuthGrants(): Observable<OAuthGrant[]> {
    return this.http.get<OAuthGrant[]>(`${API_URL}/me/oauth-grants`);
  }

  /** Every OAuth client and grant (tokens.manage). */
  oauthOverview(): Observable<OAuthOverview> {
    return this.http.get<OAuthOverview>(`${API_URL}/oauth/clients`);
  }

  /** Turn the OAuth login on or off and set the URL of the MCP endpoint (settings.manage). */
  setOAuthSettings(values: OAuthSettingsUpdate): Observable<OAuthSettings> {
    return this.http.put<OAuthSettings>(`${API_URL}/oauth/settings`, values);
  }

  /** Revoke the grants of every user, even while the OAuth login is suspended. */
  revokeAllOAuthGrants(): Observable<{ revoked: number }> {
    return this.http.delete<{ revoked: number }>(`${API_URL}/oauth/grants`);
  }

  revokeOAuthGrant(id: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/oauth/grants/${encodeURIComponent(id)}`);
  }

  /** The scan engines enrolled with the Controller server (settings.manage). */
  scanEngines(): Observable<ScanEngineList> {
    return this.http.get<ScanEngineList>(`${API_URL}/scan-engines`);
  }

  /** What the Controller server does when no scan engine scanned the files (settings.manage);
   * refused while SECREVIEW_SCAN_ENGINE_FALLBACK is set. */
  setScanEngineFallback(fallback: ScanEngineList['fallback']): Observable<ScanEngineList> {
    return this.http.put<ScanEngineList>(`${API_URL}/scan-engines/fallback`, { fallback });
  }

  /** Revoke an enrolled scan engine: its access token stops working at once. */
  revokeScanEngine(id: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/scan-engines/${encodeURIComponent(id)}`);
  }

  deleteOAuthClient(clientId: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/oauth/clients/${encodeURIComponent(clientId)}`);
  }

  deleteMyOAuthGrant(id: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/me/oauth-grants/${encodeURIComponent(id)}`);
  }

  /** Change the projects of a token (null: every project); its secret stays the same. */
  updateProjectTokenProjects(id: string, projects: string[] | null): Observable<ProjectToken> {
    return this.http.put<ProjectToken>(
      `${API_URL}/project-tokens/${encodeURIComponent(id)}/projects`,
      { projects },
    );
  }

  /** Replace the secret of a project token; the previous one works for graceHours more. */
  rotateProjectToken(id: string, graceHours: number): Observable<ProjectTokenCreated> {
    return this.http.post<ProjectTokenCreated>(
      `${API_URL}/project-tokens/${encodeURIComponent(id)}/rotate`,
      { grace_hours: graceHours },
    );
  }

  auditEvents(query: AuditQuery): Observable<AuditPage> {
    // Repeated parameter: any of the actions matches
    let params = new HttpParams()
      .set('limit', query.limit)
      .set('offset', query.offset)
      .appendAll({ action: [...(query.action ?? [])] });
    if (query.project) {
      params = params.set('project', query.project);
    }
    if (query.search) {
      params = params.set('search', query.search);
    }
    if (query.sort_by) {
      params = params.set('sort_by', query.sort_by);
    }
    if (query.sort_direction) {
      params = params.set('sort_direction', query.sort_direction);
    }
    return this.http.get<AuditPage>(`${API_URL}/audit`, { params });
  }

  deleteProjectToken(id: string): Observable<void> {
    return this.http.delete<void>(`${API_URL}/project-tokens/${encodeURIComponent(id)}`);
  }

  reports(query: ReportQuery): Observable<ReportSummary[]> {
    let params = new HttpParams()
      .set('limit', query.limit)
      .set('offset', query.offset)
      .appendAll({
        project: [...(query.project ?? [])],
        risk_level: [...(query.risk_level ?? [])],
      });
    if (query.search) {
      params = params.set('search', query.search);
    }
    if (query.sort_by) {
      params = params.set('sort_by', query.sort_by);
    }
    if (query.sort_direction) {
      params = params.set('sort_direction', query.sort_direction);
    }
    return this.http.get<ReportSummary[]>(`${API_URL}/reports`, { params });
  }

  report(id: number): Observable<Report> {
    return this.http.get<Report>(`${API_URL}/reports/${id}`);
  }

  /** Latest persisted New Code comparison for an exact project branch and head commit. */
  newCodeEvaluation(
    project: string,
    branch: string,
    headCommit: string,
  ): Observable<NewCodeEvaluation> {
    const params = new HttpParams().set('branch', branch).set('head_commit', headCommit);
    return this.http.get<NewCodeEvaluation>(
      `${API_URL}/projects/${encodeURIComponent(project)}/new-code`,
      { params },
    );
  }

  trend(project: string, days: number, granularity: Trend['granularity']): Observable<Trend> {
    const params = new HttpParams()
      .set('project', project)
      .set('days', days)
      .set('granularity', granularity);
    return this.http.get<Trend>(`${API_URL}/trend`, { params });
  }

  /** Findings of a project (or of every project) across all reports, worst first. */
  projectFindings(query: ProjectFindingQuery): Observable<ProjectFindingPage> {
    // Repeated parameters: any of the values matches
    let params = new HttpParams()
      .set('limit', query.limit)
      .set('offset', query.offset)
      .appendAll({
        status: [...query.status],
        severity: [...query.severity],
        review_type: [...query.reviewType],
        proposed_status: [...(query.proposedStatus ?? [])],
        project: projectNames(query.project),
      });
    if (query.search) {
      params = params.set('search', query.search);
    }
    if (query.reportId !== undefined) {
      params = params.set('report_id', query.reportId);
    }
    if (query.proposed) {
      params = params.set('proposed', true);
    }
    if (query.dimension) {
      params = params.set('dimension', query.dimension);
    }
    if (query.sortBy && query.sortDirection) {
      params = params.set('sort_by', query.sortBy).set('sort_direction', query.sortDirection);
    }
    return this.http.get<ProjectFindingPage>(`${API_URL}/findings`, { params });
  }

  /** What waits for a person in ``project`` (omitted or empty: every project of the caller). */
  findingCounts(project?: string | readonly string[]): Observable<FindingViewCounts> {
    const params = new HttpParams().appendAll({ project: projectNames(project) });
    return this.http.get<FindingViewCounts>(`${API_URL}/finding-counts`, { params });
  }

  /** One finding with the context of its report (404 outside the scope of the caller). */
  projectFinding(id: number): Observable<ProjectFinding> {
    return this.http.get<ProjectFinding>(`${API_URL}/findings/${id}`);
  }

  /** Record a triage decision (accepted needs a reason and an expiry, false_positive neither). */
  updateFindingStatus(id: number, decision: FindingDecision): Observable<Finding> {
    return this.http.patch<Finding>(`${API_URL}/findings/${id}`, decision);
  }

  /** Record the same triage decision on several findings, all or nothing. */
  updateFindingsStatus(ids: readonly number[], decision: FindingDecision): Observable<Finding[]> {
    return this.http.patch<Finding[]>(`${API_URL}/findings`, { ...decision, finding_ids: ids });
  }

  /** Raise the severity of a finding, with the justification of the analyst. */
  updateFindingSeverity(id: number, change: FindingSeverityChange): Observable<Finding> {
    return this.http.patch<Finding>(`${API_URL}/findings/${id}/severity`, change);
  }

  /** Reject the status proposed by an agent (the status does not change). */
  rejectFindingProposal(id: number): Observable<Finding> {
    return this.http.delete<Finding>(`${API_URL}/findings/${id}/proposal`);
  }

  /** Accepted risks of a project (or of every project), expired ones included. */
  riskAcceptances(query: RiskAcceptanceQuery): Observable<RiskAcceptancePage> {
    // Repeated parameters: any of the values matches
    let params = new HttpParams()
      .set('limit', query.limit)
      .set('offset', query.offset)
      .appendAll({
        project: projectNames(query.project),
        state: [...query.state],
        severity: [...query.severity],
      });
    if (query.search) {
      params = params.set('search', query.search);
    }
    if (query.dated !== undefined) {
      params = params.set('dated', query.dated);
    }
    return this.http.get<RiskAcceptancePage>(`${API_URL}/risk-acceptances`, { params });
  }

  /** Comments of a finding, oldest first. */
  findingComments(id: number): Observable<FindingComment[]> {
    return this.http.get<FindingComment[]>(`${API_URL}/findings/${id}/comments`);
  }

  /** Comment a finding (a comment can never be edited nor deleted). */
  addFindingComment(id: number, body: string): Observable<FindingComment> {
    return this.http.post<FindingComment>(`${API_URL}/findings/${id}/comments`, { body });
  }

  /** Download the Markdown version of a report. */
  reportMarkdown(id: number): Observable<Blob> {
    return this.http.get(`${API_URL}/reports/${id}/markdown`, { responseType: 'blob' });
  }

  /** Download the SARIF export of a project or of a report. */
  sarif(target: { project: string } | { report_id: number }): Observable<Blob> {
    let params = new HttpParams();
    params =
      'project' in target
        ? params.set('project', target.project)
        : params.set('report_id', target.report_id);
    return this.http.get(`${API_URL}/sarif`, { params, responseType: 'blob' });
  }

  appSettings(): Observable<AppSettings> {
    return this.http.get<AppSettings>(`${API_URL}/settings`);
  }

  /** '' lets the agent choose, null restores SECREVIEW_REPORT_LANGUAGE. */
  setReportLanguage(value: string | null): Observable<AppSettings> {
    return this.http.put<AppSettings>(`${API_URL}/settings/report-language`, { value });
  }

  /** Lowest severity to fix of the projects without a security policy. */
  fallbackFixSeverity(): Observable<FallbackFixSeverity> {
    return this.http.get<FallbackFixSeverity>(`${API_URL}/policies/fix-severity`);
  }

  /** Set it; '' gives no instruction, null restores SECREVIEW_FIX_MIN_SEVERITY. */
  setFallbackFixSeverity(value: string | null): Observable<FallbackFixSeverity> {
    return this.http.put<FallbackFixSeverity>(`${API_URL}/policies/fix-severity`, { value });
  }

  /** null (or '') removes the stored URL of the controller. */
  setControllerUrl(value: string | null): Observable<AppSettings> {
    return this.http.put<AppSettings>(`${API_URL}/settings/controller-url`, { value });
  }

  /** Delegate scan_code of the MCP server to the public URL of the controller, or stop. */
  setMcpScanDelegation(enabled: boolean): Observable<AppSettings> {
    return this.http.put<AppSettings>(`${API_URL}/settings/mcp-scan-delegation`, { enabled });
  }

  /** Scans the MCP server offers to the agents; a field left out is unchanged. */
  setAgentScans(values: {
    ci_client_enabled?: boolean;
    scan_code_max_lines?: number;
  }): Observable<AppSettings> {
    return this.http.put<AppSettings>(`${API_URL}/settings/agent-scans`, values);
  }

  /** A field left out is unchanged; null restores the variable, url '' connects directly. */
  setProxy(values: ProxyUpdate): Observable<AppSettings> {
    return this.http.put<AppSettings>(`${API_URL}/settings/proxy`, values);
  }

  /** Turn on or off the OSV download or that of the exploitation data, or set the interval; a
   * field left out is unchanged. */
  setOsvDownload(values: {
    enabled?: boolean;
    update_interval_hours?: number;
    exploit_data?: boolean;
  }): Observable<AppSettings> {
    return this.http.put<AppSettings>(`${API_URL}/settings/osv-download`, values);
  }

  /** null removes the choice: SECREVIEW_OSV_ECOSYSTEMS (or its default) applies again. */
  setOsvEcosystems(ecosystems: string[] | null): Observable<AppSettings> {
    return this.http.put<AppSettings>(`${API_URL}/settings/osv-ecosystems`, { ecosystems });
  }

  auditSyslog(): Observable<AuditSyslogSettings> {
    return this.http.get<AuditSyslogSettings>(`${API_URL}/settings/audit-syslog`);
  }

  /** A field left out is unchanged; null restores the variable, address '' stops forwarding. */
  setAuditSyslog(values: AuditSyslogUpdate): Observable<AuditSyslogSettings> {
    return this.http.put<AuditSyslogSettings>(`${API_URL}/settings/audit-syslog`, values);
  }

  connectors(): Observable<ConnectorSettings> {
    return this.http.get<ConnectorSettings>(`${API_URL}/settings/connectors`);
  }

  /** A field left out is unchanged; null or '' deletes it; a secret sent back as '***' is kept. */
  setConnector(kind: ConnectorKind, values: ConnectorUpdate): Observable<ConnectorSettings> {
    return this.http.put<ConnectorSettings>(`${API_URL}/settings/connectors/${kind}`, values);
  }

  /** Switch a connector on or off (refused while its connection is not configured). */
  switchConnector(kind: ConnectorKind, enabled: boolean): Observable<ConnectorSettings> {
    return this.http.put<ConnectorSettings>(`${API_URL}/settings/connectors/${kind}/enabled`, {
      enabled,
    });
  }

  /** Test the connection with the stored values and ``values`` (not stored). */
  testConnector(kind: ConnectorKind, values: ConnectorUpdate): Observable<ConnectorTestResult> {
    return this.http.post<ConnectorTestResult>(
      `${API_URL}/settings/connectors/${kind}/test`,
      values,
    );
  }

  connectorTargets(): Observable<ConnectorTarget[]> {
    return this.http.get<ConnectorTarget[]>(`${API_URL}/connectors/targets`);
  }

  setConnectorTarget(
    project: string,
    kind: ConnectorKind,
    target: ConnectorTargetUpdate,
  ): Observable<ConnectorTarget> {
    return this.http.put<ConnectorTarget>(
      `${API_URL}/projects/${encodeURIComponent(project)}/connector-targets/${kind}`,
      target,
    );
  }

  deleteConnectorTarget(project: string, kind: ConnectorKind): Observable<void> {
    return this.http.delete<void>(
      `${API_URL}/projects/${encodeURIComponent(project)}/connector-targets/${kind}`,
    );
  }

  /** Available connectors, to label the exports of the findings. */
  connectorSystems(): Observable<ConnectorSystem[]> {
    return this.http.get<ConnectorSystem[]>(`${API_URL}/connectors`);
  }

  /** Projects and systems the current user may send findings to now. */
  connectorDestinations(): Observable<ConnectorDestination[]> {
    return this.http.get<ConnectorDestination[]>(`${API_URL}/connectors/destinations`);
  }

  exportFinding(id: number, kind: ConnectorKind): Observable<FindingExport> {
    return this.http.post<FindingExport>(`${API_URL}/findings/${id}/exports/${kind}`, {});
  }

  /** Applications of an import source whose path contains ``search``. */
  searchArtifacts(source: string, search: string): Observable<ArtifactApplication[]> {
    return this.http.get<ArtifactApplication[]>(`${API_URL}/artifacts/applications`, {
      params: { search, source },
    });
  }

  /** Applications linked to every project (settings.manage). */
  artifactLinks(): Observable<ArtifactLink[]> {
    return this.http.get<ArtifactLink[]>(`${API_URL}/artifacts/links`);
  }

  linkArtifact(source: string, project: string, application: string): Observable<ArtifactLink> {
    return this.http.post<ArtifactLink>(this.artifactsUrl(project), { application, source });
  }

  unlinkArtifact(project: string, id: number): Observable<void> {
    return this.http.delete<void>(`${this.artifactsUrl(project)}/${id}`);
  }

  /** Set how the version in production is recognized: ``latest``, ``key=value`` (Harbor:
   * ``label=name``) or null. */
  setArtifactRule(project: string, id: number, rule: string | null): Observable<ArtifactLink> {
    return this.http.put<ArtifactLink>(`${this.artifactsUrl(project)}/${id}`, {
      production_rule: rule,
    });
  }

  /** Applications linked to no project (settings.manage). */
  unlinkedArtifacts(source: string): Observable<UnlinkedApplications> {
    return this.http.get<UnlinkedApplications>(`${API_URL}/artifacts/unlinked`, {
      params: { source },
    });
  }

  /** Names of the Git repositories that built these versions (20 at most). */
  artifactRepositoryNames(versions: string[]): Observable<ArtifactRepositoryName[]> {
    return this.http.post<ArtifactRepositoryName[]>(`${API_URL}/artifacts/repository-names`, {
      versions,
    });
  }

  /** Applications requested by the members of the projects (settings.manage). */
  artifactRequests(): Observable<ArtifactRequest[]> {
    return this.http.get<ArtifactRequest[]>(`${API_URL}/artifacts/requests`);
  }

  approveArtifactRequest(id: number): Observable<ArtifactLink> {
    return this.http.post<ArtifactLink>(`${API_URL}/artifacts/requests/${id}/approve`, {});
  }

  rejectArtifactRequest(id: number): Observable<void> {
    return this.http.delete<void>(`${API_URL}/artifacts/requests/${id}`);
  }

  requestArtifact(
    source: string,
    project: string,
    application: string,
  ): Observable<ArtifactRequest> {
    return this.http.post<ArtifactRequest>(`${this.artifactsUrl(project)}/requests`, {
      application,
      source,
    });
  }

  artifactStatus(project: string): Observable<ArtifactStatus[]> {
    return this.http.get<ArtifactStatus[]>(`${this.artifactsUrl(project)}/status`);
  }

  projectArtifacts(project: string): Observable<ProjectArtifacts> {
    return this.http.get<ProjectArtifacts>(this.artifactsUrl(project));
  }

  artifactVersions(project: string, id: number): Observable<ArtifactVersion[]> {
    return this.http.get<ArtifactVersion[]>(`${this.artifactsUrl(project)}/${id}/versions`);
  }

  /** Import one version of each application of a project, by path. */
  importArtifacts(project: string, versions: string[]): Observable<ArtifactImported> {
    return this.http.post<ArtifactImported>(`${this.artifactsUrl(project)}/import`, { versions });
  }

  private artifactsUrl(project: string): string {
    return `${API_URL}/projects/${encodeURIComponent(project)}/artifacts`;
  }

  advisories(): Observable<AdvisoryOverview> {
    return this.http.get<AdvisoryOverview>(`${API_URL}/advisories`);
  }

  /** What deserves the attention of the user, the most urgent first. */
  notifications(): Observable<AppNotification[]> {
    return this.http.get<AppNotification[]>(`${API_URL}/notifications`);
  }

  /** Mark as read the new vulnerabilities revealed up to ``until``. */
  markNotificationsRead(until: string): Observable<void> {
    return this.http.post<void>(`${API_URL}/notifications/read`, { until });
  }

  /** Advisories found by a search, or those that affect a project, with these projects. */
  vulnerabilities(query: VulnerabilityQuery): Observable<VulnerabilityPage> {
    return this.http.get<VulnerabilityPage>(`${API_URL}/vulnerabilities`, {
      params: this.vulnerabilityParams(query).set('limit', query.limit).set('offset', query.offset),
    });
  }

  /** Vulnerable package versions used by the projects, each with the version to upgrade to. */
  vulnerablePackages(query: VulnerabilityQuery<PackageSortKey>): Observable<VulnerablePackagePage> {
    return this.http.get<VulnerablePackagePage>(`${API_URL}/vulnerabilities/packages`, {
      params: this.vulnerabilityParams(query).set('limit', query.limit).set('offset', query.offset),
    });
  }

  /** Every result as CSV; the X-Export-Truncated header tells whether it was cut. */
  vulnerabilitiesCsv(
    query: Omit<VulnerabilityQuery, 'limit' | 'offset'>,
  ): Observable<HttpResponse<Blob>> {
    return this.http.get(`${API_URL}/vulnerabilities/csv`, {
      params: this.vulnerabilityParams(query),
      responseType: 'blob',
      observe: 'response',
    });
  }

  /** Same as vulnerabilitiesCsv, by package. */
  vulnerablePackagesCsv(
    query: Omit<VulnerabilityQuery<PackageSortKey>, 'limit' | 'offset'>,
  ): Observable<HttpResponse<Blob>> {
    return this.http.get(`${API_URL}/vulnerabilities/packages/csv`, {
      params: this.vulnerabilityParams(query),
      responseType: 'blob',
      observe: 'response',
    });
  }

  private vulnerabilityParams(
    query: Omit<VulnerabilityQuery<string>, 'limit' | 'offset'>,
  ): HttpParams {
    const params = new HttpParams()
      .set('sort_by', query.sort_by)
      .set('sort_direction', query.sort_direction)
      .set('exploited', query.exploited)
      .appendAll({ severity: [...query.severity], project: [...query.project] });
    return query.search ? params.set('search', query.search) : params;
  }

  startAdvisoryUpdate(): Observable<{ id: number }> {
    return this.http.post<{ id: number }>(`${API_URL}/advisories/update`, {});
  }

  oidcSettings(): Observable<OidcSettings> {
    return this.http.get<OidcSettings>(`${API_URL}/oidc/settings`);
  }

  /** A field left out is unchanged; null restores the SECREVIEW_OIDC_* variable. */
  setOidcSettings(values: OidcSettingsUpdate): Observable<OidcSettings> {
    return this.http.put<OidcSettings>(`${API_URL}/oidc/settings`, values);
  }

  /** Test the identity provider of these values (over the effective ones), nothing stored. */
  testOidcSettings(values: OidcSettingsUpdate): Observable<OidcTestResult> {
    return this.http.post<OidcTestResult>(`${API_URL}/oidc/settings/test`, values);
  }

  /** Permissions a role may hold, and whether they can be limited to projects. */
  permissions(): Observable<PermissionInfo[]> {
    return this.http.get<PermissionInfo[]>(`${API_URL}/permissions`);
  }

  roles(): Observable<AccessRole[]> {
    return this.http.get<AccessRole[]>(`${API_URL}/roles`);
  }

  createRole(role: AccessRoleWrite): Observable<AccessRole> {
    return this.http.post<AccessRole>(`${API_URL}/roles`, role);
  }

  updateRole(id: number, role: AccessRoleWrite): Observable<AccessRole> {
    return this.http.put<AccessRole>(`${API_URL}/roles/${id}`, role);
  }

  deleteRole(id: number): Observable<void> {
    return this.http.delete<void>(`${API_URL}/roles/${id}`);
  }

  /** The security policies (policies.manage), the default one first. */
  policies(): Observable<SecurityPolicy[]> {
    return this.http.get<SecurityPolicy[]>(`${API_URL}/policies`);
  }

  createPolicy(policy: SecurityPolicyWrite): Observable<SecurityPolicy> {
    return this.http.post<SecurityPolicy>(`${API_URL}/policies`, policy);
  }

  updatePolicy(id: number, policy: SecurityPolicyWrite): Observable<SecurityPolicy> {
    return this.http.put<SecurityPolicy>(`${API_URL}/policies/${id}`, policy);
  }

  deletePolicy(id: number): Observable<void> {
    return this.http.delete<void>(`${API_URL}/policies/${id}`);
  }

  /** The security gate of a project, as the pipeline gets it without fail_on. */
  projectGate(project: string): Observable<GateResult> {
    return this.http.get<GateResult>(`${API_URL}/projects/${encodeURIComponent(project)}/gate`);
  }

  /** The findings that block the gate of a project, the worst first. */
  gateFindings(project: string, limit: number): Observable<GateFindings> {
    return this.http.get<GateFindings>(
      `${API_URL}/projects/${encodeURIComponent(project)}/gate/findings`,
      { params: { limit } },
    );
  }

  /** The policy that applies to a project. */
  projectPolicy(project: string): Observable<ProjectPolicy> {
    return this.http.get<ProjectPolicy>(
      `${API_URL}/projects/${encodeURIComponent(project)}/policy`,
    );
  }

  /** Override the rules of the policy of a project for that project alone. */
  overrideProjectPolicy(project: string, rules: PolicyRules): Observable<ProjectPolicy> {
    return this.http.put<ProjectPolicy>(
      `${API_URL}/projects/${encodeURIComponent(project)}/policy/override`,
      { rules },
    );
  }

  /** Go back to the rules of the policy of a project. */
  dropProjectPolicyOverride(project: string): Observable<ProjectPolicy> {
    return this.http.delete<ProjectPolicy>(
      `${API_URL}/projects/${encodeURIComponent(project)}/policy/override`,
    );
  }

  /** Assign a policy to a project (null: the default policy). */
  setProjectPolicy(project: string, policyId: number | null): Observable<ProjectPolicy> {
    return this.http.put<ProjectPolicy>(
      `${API_URL}/projects/${encodeURIComponent(project)}/policy`,
      { policy_id: policyId },
    );
  }

  /** The OIDC mappings of the roles claim, with the OIDC settings that use them and the
   * version of the mappings. */
  oidcMappings(): Observable<Versioned<OidcMappingCatalog>> {
    return this.http
      .get<OidcMappingCatalog>(`${API_URL}/oidc/mappings`, { observe: 'response' })
      .pipe(map(versioned));
  }

  /** Replace every OIDC mapping (applies at once to the OIDC users); refused (412) when they
   * changed since ``version`` was read. */
  setOidcMappings(
    mappings: OidcRoleMappingWrite[],
    version: string | null,
  ): Observable<OidcMappingCatalog> {
    return this.http.put<OidcMappingCatalog>(
      `${API_URL}/oidc/mappings`,
      { mappings },
      { headers: ifMatch(version) },
    );
  }
}

/** The body of a GET with its version (ETag header). */
function versioned<T>(response: HttpResponse<T>): Versioned<T> {
  return { data: response.body as T, version: response.headers.get('ETag') };
}

/** If-Match header of a PUT that replaces a list read at ``version`` (none when unknown). */
function ifMatch(version: string | null): HttpHeaders {
  return version ? new HttpHeaders({ 'If-Match': version }) : new HttpHeaders();
}

/** Save a downloaded blob as a file (the API needs the bearer header, so no plain link). */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

/** Projects of a filter given as one name, several or none. */
function projectNames(project?: string | readonly string[]): string[] {
  return typeof project === 'string' ? [project] : [...(project ?? [])];
}
