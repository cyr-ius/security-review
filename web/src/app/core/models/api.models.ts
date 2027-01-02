import type * as Api from './api.generated';

/**
 * A generated type with more precise fields than the OpenAPI schema (a union instead of a
 * string...). A field that leaves the schema, or that no longer has a compatible type, fails
 * the build.
 */
type Refine<T, F extends { [K in keyof F]: K extends keyof T ? T[K] : never }> = Omit<T, keyof F> &
  F;

/** Severity of a finding, from the most to the least critical. */
export type Severity = Api.Severity;

/** Lifecycle status of a finding. */
export type FindingStatus = Api.FindingStatus;

/** Role of a bearer token: tokens are for machines, a person signs in with a web user. */
export type TokenRole = 'mcp' | 'admin' | 'ci' | 'api';
/** Role of the caller: the role of its token, or `user` for a web user, whose rights are the
 * permissions of its roles. */
export type Role = TokenRole | 'user';
/** Role of a token managed in the web interface. */
export type ProjectTokenRole = Exclude<TokenRole, 'admin'>;
/** Role of a personal token of a web user (My account). */
export type PersonalTokenRole = Extract<TokenRole, 'api' | 'mcp' | 'ci'>;

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

/** Higher is worse (same order as the server). */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

/**
 * A risk of this severity is accepted by a plain validation, with no reason and no expiry date:
 * it is less severe than ``minSeverity`` (SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY; null: never).
 */
export function plainAcceptance(severity: Severity, minSeverity: Severity | null): boolean {
  return minSeverity !== null && SEVERITY_RANK[severity] < SEVERITY_RANK[minSeverity];
}

/** Severities of the risks: an ``info`` finding is an observation, never counted as open. */
export const RISK_SEVERITIES: readonly Severity[] = SEVERITIES.filter((s) => s !== 'info');

/**
 * Whether ``status`` suits a finding of this severity (same rule as the server): an ``info``
 * finding is an observation, never accepted (raise its severity first), and only an
 * observation is acknowledged (seen).
 */
export function fitsSeverity(status: FindingStatus, severity: Severity): boolean {
  if (status === 'accepted') {
    return severity !== 'info';
  }
  return status !== 'acknowledged' || severity === 'info';
}

/**
 * Status filter of the finding lists: ``open`` keeps the open risks and ``unread`` the open
 * ``info`` findings (observations nobody has read yet), as on the server.
 */
export type FindingStatusFilter = Api.FindingStatusFilter;

/** Status filter of one finding: an open ``info`` finding is unread. */
export function statusFilterOf(finding: {
  status: FindingStatus;
  severity: Severity;
}): FindingStatusFilter {
  return finding.status === 'open' && finding.severity === 'info' ? 'unread' : finding.status;
}

/** Query parameters of the findings list showing the open findings of one severity (the open
 * ``info`` findings are listed under the ``unread`` status). */
export function openFindingsQuery(severity: Severity): {
  severity: Severity;
  status?: FindingStatusFilter;
} {
  return severity === 'info' ? { severity, status: 'unread' } : { severity };
}

/** Statuses an agent may propose. */
export const PROPOSABLE_STATUSES: readonly FindingStatus[] = [
  'fixed',
  'accepted',
  'false_positive',
];

export const FINDING_STATUSES: readonly FindingStatus[] = [
  'open',
  'fixed',
  'accepted',
  'false_positive',
  'acknowledged',
];

export const FINDING_STATUS_FILTERS: readonly FindingStatusFilter[] = [
  'open',
  'unread',
  'fixed',
  'accepted',
  'false_positive',
  'acknowledged',
];

/** Kind of review that produced a report: the MCP prompt used or the CLI scan. */
/** Side of a finding: the code of the project, or its dependencies (category ``dependency``, SCA). */
export type FindingDimension = Api.FindingDimension;
export const FINDING_DIMENSIONS: readonly FindingDimension[] = ['code', 'dependencies'];

export type ReviewType = Api.ReviewType;

export const REVIEW_TYPES: readonly ReviewType[] = [
  'security-review',
  'api-security-review',
  'configuration-review',
  'dependency-review',
  'codebase-review',
  'scan-codebase',
  'dependency-scan',
  'other',
];

/** Result of a checklist item in a review; not_covered is set by the server. */
export type ChecklistOutcome = Api.ChecklistOutcome;

/** Display order of the checklist outcomes, the ones that need attention first. */
export const CHECKLIST_OUTCOMES: readonly ChecklistOutcome[] = [
  'issue',
  'not_verifiable',
  'not_covered',
  'not_applicable',
  'ok',
];

/** One checklist item of the coverage of a report. */
export type ChecklistResult = Api.StoredChecklistResult;

/** One file of a scan report: a source file of a code scan (language, lines, matches) or not
 * scanned (reason), or a manifest of a dependency scan (ecosystem, components, matches). */
export type ScannedFile = Api.ScannedFile;

/** Counts of the files of a code or dependency scan. */
export type ScanSummary = Api.ScanSummary;

/** A file with leads of the code scan of a review that the agent did not read. */
export type UnreviewedLead = Api.UnreviewedLead;

/** Another report of the same codebase review (scans and review of the agent). */
export type RelatedReport = Api.RelatedReport;

/** Review types run by an agent with a review prompt: they declare their coverage. */
export const PROMPT_REVIEW_TYPES: readonly ReviewType[] = [
  'security-review',
  'api-security-review',
  'configuration-review',
  'dependency-review',
  'codebase-review',
];

/** Open findings counted by severity. */
export type SeverityCounts = Record<Severity, number>;

/** Permission a role may hold (access_control.Permission on the server). */
export type Permission = Api.Permission;

/** Each permission held, with its projects (null: every project). */
export type Grants = Partial<Record<Permission, string[] | null>>;

/** GET /api/v1/me */
export type Identity = Refine<Api.Identity, { role: Role; permissions: Grants }>;

/** GET /api/v1/about: version and links of the About page. */
export type About = Api.About;

/** GET /api/v1/about/update: latest release on GitHub (SECREVIEW_UPDATE_CHECK_ENABLED). */
export type UpdateStatus = Api.UpdateStatus;

/** Theme of the web interface; auto follows the system preference. */
export type ThemeChoice = 'light' | 'dark' | 'auto';

/** GET and PUT /api/v1/me/preferences: preferences of the logged-in web user. */
export type Preferences = Api.Preferences;

/** GET /api/v1/auth/config: login methods offered on the login page. */
export type AuthConfig = Api.AuthConfig;

/** Session returned by POST /api/v1/auth/login and PUT /api/v1/me/password. */
export type LoginSession = Api.LoginSession;

/** Source of a web user: local account (password) or OIDC account (OpenID Connect). */
export type AuthSource = 'local' | 'oidc';

/** A role of a web user. */
export type UserRoleRef = Api.UserRoleRef;

/** A project with the per-project permissions given there. */
export type UserProjectItem = Api.UserProjectItem;

/** What the mapping of a value of the roles claim of an OIDC user (last login) gives. */
export type UserOidcAccess = Api.UserOidcAccess;

/** A web user, local or OIDC; the password hash is never returned. */
export type WebUser = Api.WebUser;

/** A deleted OIDC user: a login never creates it again until the revocation is lifted. */
export type RevokedUser = Api.RevokedUser;

/** A web user just created or reset: ``password`` is set when it was generated (shown once). */
export type WebUserWithPassword = Api.WebUserWithPassword;

/**
 * Metadata of a token managed in the web interface (projects null: every project); the raw
 * secret is only returned at creation.
 */
export type ProjectToken = Refine<
  Api.ProjectToken,
  { role: ProjectTokenRole; project_permissions: Permission[] }
>;

/** Kind of an audit event. */
export type AuditAction = Api.AuditAction;

export const AUDIT_ACTIONS: readonly AuditAction[] = [
  'finding.status_changed',
  'finding.status_proposed',
  'finding.proposal_rejected',
  'finding.commented',
  'finding.severity_changed',
  'token.created',
  'token.rotated',
  'token.revoked',
  'token.projects_changed',
  'enrollment.requested',
  'enrollment.approved',
  'enrollment.rejected',
  'role.created',
  'role.updated',
  'role.deleted',
  'group.created',
  'group.updated',
  'group.deleted',
  'group.roles_changed',
  'group.members_changed',
  'user.groups_changed',
  'project.created',
  'project.deleted',
  'project.renamed',
  'project.joined',
  'project.autojoin_changed',
  'project.codebase_review_changed',
  'project.default_branch_changed',
  'project.profile_changed',
  'project.artifacts_changed',
  'policy.created',
  'policy.updated',
  'policy.deleted',
  'project.policy_changed',
  'project.policy_overridden',
  'fix_severity.changed',
  'user.roles_changed',
  'user.projects_changed',
  'oidc.mappings_changed',
  'access.denied',
  'user.login',
  'user.login_failed',
  'user.logout',
  'audit_syslog.changed',
  'controller_url.changed',
  'mcp_scan_delegation.changed',
  'scan_engine_fallback.changed',
  'agent_scans.changed',
  'osv_download.changed',
  'osv_ecosystems.changed',
  'finding.exported',
  'connector.target_changed',
  'connector.changed',
  'oauth.client_registered',
  'oauth.grant_approved',
  'oauth.grant_denied',
  'oauth.grant_revoked',
  'oauth.refresh_reused',
  'mcp_oauth.changed',
  'opengrep_rule.proposed',
  'opengrep_rule.approved',
  'opengrep_rule.rejected',
  'scan_ticket.issued',
  'scan_engine.enrolled',
  'scan_engine.revoked',
  'scan_engine.left',
  'scan_engine.expired',
];

/** One entry of the audit log (details never hold a secret). */
export type AuditEvent = Refine<Api.AuditEvent, { action: AuditAction }>;

/** One page of the audit log (total counts every matching event). */
export type AuditPage = Refine<Api.AuditPage, { events: AuditEvent[] }>;

/** Filters of the audit log. */
export interface AuditQuery {
  /** Any of these kinds of event (empty: every kind). */
  action?: readonly AuditAction[];
  project?: string | null;
  search?: string | null;
  sort_by?: 'created_at' | 'action' | 'actor' | 'target' | 'project';
  sort_direction?: 'asc' | 'desc';
  limit: number;
  offset: number;
}

/** A pending OAuth request of an MCP client, shown by the consent screen. */
/** Scope of an OAuth request or grant: MCP agent or editor. */
export type OAuthScope = 'mcp' | 'ide';

export type OAuthPendingRequest = Refine<Api.OAuthPendingRequest, { scope: OAuthScope }>;

/** Where the browser goes after a decision on an OAuth request. */
export type OAuthRedirect = Api.OAuthRedirect;

/** A registered MCP client (name and redirect URIs chosen by the client). */
export type OAuthClientAdmin = Api.OAuthClientAdmin;

/** A setting of the OAuth login: stored value, variable (it wins when set), effective value. */
export interface OAuthSetting<T> {
  value: T | null;
  env: T | null;
  env_set: boolean;
  effective: T | null;
}

/** Settings of the OAuth login of the MCP clients that the web interface may change. */
export type OAuthSettings = Api.OAuthSettings;

/**
 * Body of PUT /api/v1/oauth/settings: a field left out is unchanged, null deletes the stored
 * value.
 */
export type OAuthSettingsUpdate = Api.OAuthSettingsUpdate;

/** The OAuth login of the MCP clients: settings, clients and every grant. */
export type OAuthOverview = Refine<
  Api.OAuthOverview,
  { grants: (OAuthGrant & { username: string })[] }
>;

/** An MCP client approved by the logged-in user (never its tokens). */
export type OAuthGrant = Refine<Api.OAuthGrantPublic, { scope: OAuthScope }>;

/** Response returned once when a project-scoped token is created. */
export type ProjectTokenCreated = Refine<
  Api.ProjectTokenSecret,
  { role: ProjectTokenRole; project_permissions: Permission[] }
>;

/** A role an api token may hold (GET /api/v1/project-tokens/roles). */
export type TokenRoleChoice = Api.TokenRoleChoice;

/** Origin of a stored rule: shipped default (seeded on the first run) or custom. */
export type RuleOrigin = 'builtin' | 'custom';

/** A scan rule stored in the database (default or custom). */
export type CustomRule = Api.StoredRule;

/** GET /api/v1/rules */
export type CustomRuleCatalog = Api.RuleCatalog;

/** Input accepted by POST and PUT /api/v1/rules. */
export type CustomRuleWrite = Api.RuleWrite;

/** Summary returned after a rule change or a reload. */
export type RuleReloadResult = Api.RuleReload;

/** OpenGrep YAML rule file. */
export type OpenGrepRule = Api.OpenGrepRuleFile;

export type OpenGrepRuleCatalog = Api.OpenGrepRuleCatalog;

export type OpenGrepRuleWrite = Api.OpenGrepRuleWrite;

export type OpenGrepRuleValidation = Api.OpenGrepRuleValidation;

/** OpenGrep rule proposed by an agent during a review, waiting for a person. */
export type OpenGrepRuleProposal = Api.OpenGrepRuleProposalPublic;

export type OpenGrepRuleProposalList = Api.OpenGrepRuleProposalList;

/** Origin of a stored checklist item. */
export type ChecklistItemOrigin = 'builtin' | 'custom';

/** One stored verification point belonging to a checklist domain. */
export type ChecklistItem = Api.StoredChecklistItem;

/** GET /api/v1/checklists */
export type ChecklistCatalog = Api.ChecklistCatalog;

/** Input accepted by POST and PUT /api/v1/checklists. */
export type ChecklistItemWrite = Api.ChecklistItemWrite;

/** Summary returned after a checklist item change. */
export type ChecklistReloadResult = Api.ChecklistReload;

/** Sections of a rule pack exported by GET /api/v1/packs/rules. */
export type RulePackSection = 'rules' | 'checklist';

/** Skills folder of the Agent Skill exported by GET /api/v1/packs/skill. */
export type SkillTarget = 'agents' | 'atx' | 'kiro' | 'claude';

/** Answer of POST /api/v1/packs/rules: what the pack held, then the reloaded registry. */
export type RulePackImportResult = Api.RulePackImport;

/** Answer of POST /api/v1/packs/standards: the slugs created and replaced. */
export type StandardPackImportResult = Api.StandardPackImport;

/** One development standard as listed by GET /api/v1/standards (no content). */
export type DevStandardSummary = Api.StandardSummary;

/** GET /api/v1/standards/{slug}: a development standard with its Markdown content. */
export type DevStandard = Api.Standard;

/** GET /api/v1/standards */
export type DevStandardCatalog = Api.StandardCatalog;

/** A prompt of the MCP server, as an agent gets it without arguments. */
export type AgentPrompt = Api.AgentPrompt;

/** GET /api/v1/agent-guidance: what the MCP server tells every agent. */
export type AgentGuidance = Api.AgentGuidance;

/** Input accepted by POST and PUT /api/v1/standards. */
export type DevStandardWrite = Required<Api.StandardWrite>;

/** GET /api/v1/projects/pending: a project requested by the MCP agent of a user, waiting for an approval. */
export type PendingProject = Api.PendingProject;

/** POST /api/v1/projects/pending/{id}/approve: the requester, if any, got the reader role. */
export type PendingProjectApproved = Api.PendingProjectApproved;

/** GET /api/v1/projects */
export type ProjectSummary = Refine<
  Api.ProjectSummary,
  { open_findings_by_severity: SeverityCounts }
>;

/** GET and PUT /api/v1/projects/{project}/codebase-review: the review of the whole repository
 * asked of the MCP agent. */
export type CodebaseReviewState = Api.CodebaseReviewState;

/** Fields of the identity card of a project, in the order they are shown. */
export const PROFILE_FIELDS = [
  'reference',
  'description',
  'kinds',
  'exposure',
  'urls',
  'authentication',
  'sensitive_data',
  'business_criticality',
  'protections',
] as const;
export type ProfileField = (typeof PROFILE_FIELDS)[number];

/** One known field of the identity card. */
export type ProfileValue = Api.ProfileValue;

/** GET and PUT /api/v1/projects/{project}/profile: the identity card of a project. */
export type ProjectProfile = Api.ProjectProfile;

/** Body of PUT /api/v1/projects/{project}/profile: a null field is not confirmed. */
export interface ProjectProfileFacts {
  /** Identifier in the software inventory of the company, given by a person only. */
  reference: string | null;
  description: string | null;
  kinds: string[] | null;
  exposure: string | null;
  urls: string[] | null;
  authentication: string[] | null;
  sensitive_data: string[] | null;
  /** Cost of a compromise for the company, given by a person only. */
  business_criticality: string | null;
  protections: string[] | null;
}

/** Measure recommended in front of an exposed application. */
export type WafMeasure = Api.Measure;

/** GET /api/v1/projects/{project}/waf: the lists are empty unless recommended. */
export type WafRecommendations = Api.WafRecommendations;

/** Security frameworks of the summary of a project. */
export type FrameworkId = 'owasp-top10-2025' | 'cra-annex-1';

/** What the reviews of a project say about one requirement of a framework. */
export type RequirementStatus = Api.RequirementStatus;

/** Estimated inherent and residual risks of an application, with what explains them. */
export type ProjectRisk = Api.ProjectRisk;
export type RiskLevel = Api.RiskLevel;

/** One requirement of a framework: the findings that break it and the checks linked to it. */
export type FrameworkRequirement = Api.FrameworkRequirement;

/** GET /api/v1/projects/{project}/frameworks: a project against the security frameworks. */
export type ProjectFrameworks = Refine<
  Api.ProjectFrameworks,
  { frameworks: Refine<Api.FrameworkSummary, { id: FrameworkId }>[] }
>;

/** GET /api/v1/projects/{project}/frameworks/report: the summary with what the PDF report lists. */
export type ProjectFrameworksReport = Refine<
  Api.ProjectFrameworksReport,
  {
    frameworks: Refine<Api.FrameworkSummary, { id: FrameworkId }>[];
    open_findings_by_severity: Partial<Record<Severity, number>>;
    findings: Refine<
      Api.FrameworkReportFinding,
      { requirements: Partial<Record<FrameworkId, string[]>> }
    >[];
  }
>;

/** PUT /api/v1/projects/{project}/autojoin: whether the autojoin of a project is blocked. */
export type ProjectAutojoin = Api.ProjectAutojoin;

/** DELETE /api/v1/projects/{project}: what the deletion removed. */
export type ProjectDeleted = Api.ProjectDeleted;

/** POST /api/v1/projects/{project}/rename */
export type ProjectRenamed = Api.ProjectRenamed;

/** GET /api/v1/reports */
export type ReportSummary = Api.ReportSummary;

/** A finding of a report. */
export type Finding = Api.FindingPublic;

/** Kind of a connector: jira, servicenow or a third-party one. */
export type ConnectorKind = string;

/** GET /api/v1/connectors: an available connector. */
export type ConnectorSystem = Api.ConnectorSystem;

/** sending: request in progress; sent: the record exists; failed: the last attempt failed. */
export type ExportState = Api.ExportState;

/** Export of a finding: key and link of its record once it exists, short reason of the last failure. */
export type FindingExport = Api.FindingExportPublic;

/** GET /api/v1/connectors/destinations: a project and a system its findings can be sent to. */
export type ConnectorDestination = Api.ConnectorDestination;

/** Where the findings of a project go in one system, and its automatic sending. */
export type ConnectorTarget = Api.ConnectorTarget;

/** Body of PUT /api/v1/projects/{project}/connector-targets/{kind}. */
export type ConnectorTargetUpdate = Api.ConnectorTargetUpdate;

/** An application found in an import source, with its last version. */
export type ArtifactApplication = Api.ArtifactApplication;

/** An application of an import source linked to a project, and its last version imported. */
export type ArtifactLink = Api.ArtifactLinkPublic;

/** GET /api/v1/projects/{project}/artifacts */
export type ProjectArtifacts = Api.ProjectArtifacts;

/** A version delivered of an application. */
export type ArtifactVersion = Api.ArtifactVersion;

/** The report saved by an import. */
export type ArtifactImported = Api.ArtifactImported;

/** An application linked to no project, with a suggested project name. */
export type UnlinkedApplication = Api.UnlinkedApplication;
export type UnlinkedApplications = Api.UnlinkedApplications;
export type ArtifactRepositoryName = Api.ArtifactRepositoryName;

/** An application a member asks to link to its project. */
export type ArtifactRequest = Api.ArtifactRequestPublic;

/** Last version and version in production of an application of a project. */
export type ArtifactStatus = Api.ArtifactStatus;

/** A field declared by a connector: English texts, translated by language when it can. */
export type ConnectorFieldInfo = Api.ConnectorFieldInfo;

/** A field of a connection; secrets are '***' when set. */
export type ConnectorFieldState = Api.ConnectorFieldState;

/** A connector: its connection and what a project chooses. */
export type ConnectorInfo = Api.ConnectorInfo;

/** GET /api/v1/settings/connectors */
export type ConnectorSettings = Api.ConnectorSettings;

/** Body of PUT /api/v1/settings/connectors/{kind}: null or '' deletes the stored value. */
export type ConnectorUpdate = Record<string, string | null>;

/** POST /api/v1/settings/connectors/{kind}/test */
export type ConnectorTestResult = Api.ConnectorTestResult;

/** Statuses that need a reason and an expiry date, decided by a person only. */
export const DISMISSED_STATUSES: readonly FindingStatus[] = ['accepted', 'false_positive'];

/** Body of PATCH /api/v1/findings/{id}: a triage decision. */
export type FindingDecision = Api.FindingStatusUpdate;

/**
 * Body of PATCH /api/v1/findings/{id}/severity: a severity raised by a security analyst, above
 * the one of the report (or equal to it, to undo the escalation), with its justification.
 */
export type FindingSeverityChange = Api.FindingSeverityUpdate;

/** A finding of GET /api/v1/findings, with the context of its report. */
export type ProjectFinding = Api.ProjectFinding;

/** GET /api/v1/findings: one page of the findings of a project (null: every project). */
export type ProjectFindingPage = Api.ProjectFindingPage;

/** GET /api/v1/finding-counts: what waits for a person, by view of the Findings page. */
export type FindingViewCounts = Api.FindingViewCounts;

/** Badge colour of the accepted risks, after their nearest expiry: past, within 14 days, later. */
export function acceptancesColor(counts: FindingViewCounts): string {
  if (counts.acceptances_expired) {
    return 'text-bg-danger';
  }
  return counts.acceptances_due ? 'text-bg-warning' : 'text-bg-secondary';
}

/** State of a risk acceptance (``active``: in force, those that expire soon included). */
export type AcceptanceState = Api.AcceptanceState;
export const ACCEPTANCE_STATES: readonly AcceptanceState[] = ['active', 'expiring', 'expired'];

/** An accepted risk of GET /api/v1/risk-acceptances (an expired one counts as open again). */
export type RiskAcceptance = Api.RiskAcceptance;

/**
 * GET /api/v1/risk-acceptances: one page of the accepted risks (project null: every project or
 * several of them).
 */
export type RiskAcceptancePage = Api.RiskAcceptancePage;

/** Query of GET /api/v1/risk-acceptances. */
export interface RiskAcceptanceQuery {
  /** Omitted or empty: the acceptances of every project in the scope of the caller. */
  project?: string | readonly string[];
  /** Any of these states (empty: every state). */
  state: readonly AcceptanceState[];
  /** Any of these severities (empty: every severity). */
  severity: readonly Severity[];
  /** Text in the title, rule, file, project, approver or reason (omitted: no search). */
  search?: string;
  /** With (true) or without (false) an expiry date (omitted: both). */
  dated?: boolean;
  limit: number;
  offset: number;
}

/** GET /api/v1/findings/{id}/comments: a comment, never edited nor deleted. */
export type FindingComment = Api.FindingCommentPublic;

/** Columns GET /api/v1/findings can be sorted by. */
export type FindingSortKey = 'severity' | 'title' | 'project' | 'location' | 'reported';

/** Query of GET /api/v1/findings. */
export interface ProjectFindingQuery {
  /** Omitted or empty: the findings of every project in the scope of the caller. */
  project?: string | readonly string[];
  /** Any of these statuses (empty: open, the open risks). */
  status: readonly FindingStatusFilter[];
  /** Any of these severities (empty: every severity). */
  severity: readonly Severity[];
  /** Any of these review types (empty: every type). */
  reviewType: readonly ReviewType[];
  /** Text in the title, rule, CWE, file, description, project or branch (omitted: no search). */
  search?: string;
  /** The findings of this report only (omitted: every report). */
  reportId?: number;
  /** The findings with a status proposed by an agent only. */
  proposed?: boolean;
  /** Any of these proposed statuses (omitted or empty: every one). */
  proposedStatus?: readonly FindingStatus[];
  /** The findings of the code or of the dependencies only (omitted: both). */
  dimension?: FindingDimension;
  /** Order of the whole list (omitted: worst first). */
  sortBy?: FindingSortKey;
  sortDirection?: 'asc' | 'desc';
  limit: number;
  offset: number;
}

/** GET /api/v1/reports/{id} */
export type Report = Api.SecurityReportPublic;

/** Classification of a finding in one exact New Code comparison. */
export type NewCodeClassification = 'new' | 'existing' | 'indeterminate';

/** One location in an engine-neutral taint trace. */
export interface NewCodeTraceLocation {
  path: string;
  line: number;
  role: 'source' | 'intermediate' | 'sink';
}

/** One finding of a New Code comparison, with the taint trace of its engine. */
export type NewCodeFinding = Refine<
  Api.NewCodeClassification,
  {
    classification: NewCodeClassification;
    analysis_evidence: {
      schema_version: number;
      engine: string;
      trace: NewCodeTraceLocation[];
    } | null;
  }
>;

/** GET /api/v1/projects/{project}/new-code */
export type NewCodeEvaluation = Refine<
  Api.NewCodeEvaluationPublic,
  { classifications: NewCodeFinding[] }
>;

/** One period of GET /api/v1/trend */
export type TrendPeriod = Refine<Api.TrendPeriod, { open_at_end: SeverityCounts }>;

/** GET /api/v1/trend */
export type Trend = Refine<
  Api.Trend,
  { summary: Refine<Api.TrendSummary, { open_now: SeverityCounts }>; periods: TrendPeriod[] }
>;

/** Query parameters of the report list. */
export interface ReportQuery {
  /** Any of these projects (empty: every project in the scope). */
  project?: readonly string[];
  /** Any of these risk levels (empty: every level). */
  risk_level?: readonly Severity[];
  search?: string;
  sort_by?:
    'created_at' | 'project' | 'risk_level' | 'review_type' | 'branch' | 'submitted_by' | 'summary';
  sort_direction?: 'asc' | 'desc';
  limit: number;
  offset: number;
}

/** Body of PUT /api/v1/settings/proxy: a field left out is unchanged, null restores the variable. */
export type ProxyUpdate = Api.ProxyUpdate;

/**
 * Body of PUT /api/v1/settings/audit-syslog: a field left out is unchanged, null deletes the
 * stored value. Refused (422) when the variable of the field is set.
 */
export type AuditSyslogUpdate = Api.AuditSyslogUpdate;

/** GET /api/v1/settings/audit-syslog: syslog server of the audit log. */
export type AuditSyslogSettings = Api.AuditSyslogSettings;

/** GET /api/v1/settings (proxy passwords are replaced by ***) */
export type AppSettings = Api.AppSettings;

/** Outcome of one ecosystem in an OSV update. */
export interface AdvisoryEcosystemResult {
  downloaded_bytes?: number;
  read?: number;
  imported?: number;
  skipped?: number;
  error?: string;
}

/** One OSV update of the history. */
export type AdvisoryUpdate = Refine<Api.AdvisoryUpdate, { trigger: 'schedule' | 'cli' | 'web' }>;

/** GET /api/v1/advisories */
export type AdvisoryOverview = Refine<Api.AdvisoryOverview, { updates: AdvisoryUpdate[] }>;

/** GET /api/v1/notifications (named apart from the Notification of the browser). */
export type AppNotification = Api.Notification;
export type NotificationKind = Api.NotificationKind;

/** GET /api/v1/vulnerabilities: advisories found and the projects they affect. */
export type VulnerabilityPage = Api.VulnerabilityPage;
export type Vulnerability = Api.Vulnerability;

/** GET /api/v1/vulnerabilities/packages: vulnerable package versions used by the projects. */
export type VulnerablePackagePage = Api.VulnerablePackagePage;
export type VulnerablePackage = Api.VulnerablePackage;

export type AdvisorySortKey = 'published' | 'severity' | 'epss';
export type PackageSortKey = 'severity' | 'epss' | 'package' | 'projects';

/** Search, filter and sort of the vulnerabilities, by advisory or by package. */
export interface VulnerabilityQuery<K extends string = AdvisorySortKey> {
  /** Package, ``package@version`` or advisory id (none: what affects the projects). */
  search?: string;
  /** Any of these severities (empty: every one). */
  severity: readonly Severity[];
  /** Affecting any of these projects (empty: no filter). */
  project: readonly string[];
  /** Known to be exploited (CISA KEV) only. */
  exploited: boolean;
  sort_by: K;
  sort_direction: 'asc' | 'desc';
  limit: number;
  offset: number;
}

/** GET /api/v1/permissions: a permission and whether it can be limited to projects. */
export type PermissionInfo = Api.PermissionInfo;

/** A role: a named set of permissions, given to users and by OIDC mappings. */
export type AccessRole = Api.AccessRole;

/** Body of POST /api/v1/roles and PUT /api/v1/roles/{id}. */
export type AccessRoleWrite = Required<Api.RoleWrite>;

/** A known project given to a web user (body of the users routes). */
export type UserProjectBinding = UserProjectItem;

/** A list replaced whole by a PUT, with its version (ETag of the GET, sent back in If-Match
 * so that the PUT does not undo a change made since). */
export interface Versioned<T> {
  data: T;
  version: string | null;
}

/** A web user who has a project (GET/PUT /api/v1/access/projects/{project}/members). */
export type ProjectMember = Api.ProjectMember;

/** A value of the OIDC roles claim that gives roles, per-project permissions on every project
 * and projects with their permissions. */
export type OidcRoleMapping = Api.OidcRoleMapping;

/** An OIDC mapping as sent to PUT /api/v1/oidc/mappings. */
export type OidcRoleMappingWrite = Required<Api.OidcRoleMappingWrite>;

/** GET /api/v1/oidc/mappings */
export type OidcMappingCatalog = Api.OidcMappingCatalog;

/** GET /api/v1/access/projects: a known project. */
export type KnownProject = Api.KnownProject;

/** OIDC setting an administrator may change (GET/PUT /api/v1/oidc/settings). */
export type OidcSettingName = keyof Api.OidcSettingsUpdate;

/** One OIDC setting: stored in the web interface, variable, effective value. */
export type OidcSettingValue = Api.OidcSettingValue;

/** GET /api/v1/oidc/settings (a set client secret is replaced by ***) */
export type OidcSettings = Api.OidcSettings;

/** Body of PUT /api/v1/oidc/settings: a field left out is unchanged, null restores the variable. */
export type OidcSettingsUpdate = Partial<Record<OidcSettingName, string | boolean | null>>;

/** POST /api/v1/oidc/settings/test */
export type OidcTestResult = Api.OidcTestResult;

/** A scan engine enrolled with the Controller server (never its secret nor its token). */
export type ScanEngine = Api.ScanEnginePublic;

/** The enrolled scan engines (Scan engines page, settings.manage). */
export type ScanEngineList = Api.ScanEngineList;

/** A Controller or MCP server process with a recent database heartbeat. */
export type ServerInstance = Api.ServerInstancePublic;

/**
 * The code scans a Controller process runs itself (without scan engines, or when none scanned
 * the files): the most run at once since its previous heartbeat by pool, their files, and its
 * OpenGrep slots of each pool (0 without OpenGrep: the scans are then not limited).
 */
export type ControllerScans = Api.ControllerScansPublic;

/**
 * The most requests run at once since the previous heartbeat, by family: code scans
 * (scan_code, scan_codebase), dependency scans, reports and triage, reads (the other
 * tools, the prompts and the resources), and the scans sent by security-review-ci (Controller
 * server only).
 */
export type Processing = Api.ProcessingPublic;

/** An agent seen lately by an MCP server: an opaque key and its MCP client, never a person. */
export type AgentActivity = Api.AgentActivityPublic;

/** Open findings tolerated, or days they may stay open, by severity (null: no limit). */
export type SeverityLimits = Required<Api.SeverityCounts>;

/** Limits of one dimension of a security policy: the code or the dependencies. */
export type DimensionRules = Refine<
  Api.DimensionRules,
  { max_open: SeverityLimits; max_age_days: SeverityLimits }
>;

/** Rules of a security policy; a matching open finding of a blocked list always blocks. */
export type PolicyRules = Required<
  Refine<Api.PolicyRules, { code: DimensionRules; dependencies: DimensionRules }>
>;

/** GET and PUT /api/v1/policies/fix-severity: the findings to fix of the projects without a
 * security policy; unused while a default policy exists. */
export type FallbackFixSeverity = Api.FallbackFixSeverity;

/** GET /api/v1/policies: the risk a project may carry before its gate fails. */
/** A severity of a dimension that never fails the gate of a policy (a warning). */
export type UnblockedSeverity = Api.UnblockedSeverity;

export type SecurityPolicy = Refine<Api.SecurityPolicy, { rules: PolicyRules }>;

/** Body of POST and PUT /api/v1/policies. */
export type SecurityPolicyWrite = Required<Refine<Api.SecurityPolicyWrite, { rules: PolicyRules }>>;

/** A rule of the security policy (or the fail_on threshold) that the open findings break. */
export type PolicyViolation = Api.PolicyViolation;

/** GET /api/v1/projects/{project}/gate: the gate of a project, as the pipeline gets it. */
export type GateResult = Refine<Api.GateResult, { open_findings_by_severity: SeverityCounts }>;

/** GET /api/v1/projects/{project}/gate/findings: the findings that block the gate, worst first. */
export type GateFindings = Api.GateFindings;

/** GET /api/v1/projects/{project}/policy (assigned false: the default policy, or none). */
export type ProjectPolicySecurityPolicy = Refine<Api.PublicSecurityPolicy, { rules: PolicyRules }>;

export type ProjectPolicy = Refine<
  Api.PublicProjectPolicy,
  { policy: ProjectPolicySecurityPolicy | null; override: PolicyRules | null }
>;
