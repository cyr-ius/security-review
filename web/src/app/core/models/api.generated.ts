// Generated from the OpenAPI schema by scripts/generate_api_types.py: do not edit.
// Change the schemas of src/security_review/web_api/schemas/, then run:
//   uv run python scripts/generate_api_types.py

/** What the About page shows: version, links, Swagger and backend status. */
export interface About {
  version: string;
  documentation_url: string | null;
  repository_url: string | null;
  issues_url: string | null;
  swagger_url: string | null;
  health_url: string;
}

/**
 * State filter of the risk acceptances: ``active`` keeps those in force (the ones that
 * expire soon included), ``expiring`` those that expire soon, ``expired`` those that count as
 * open again.
 */
export type AcceptanceState = "active" | "expiring" | "expired";

/** A role: a named set of permissions, given to users and by OIDC mappings. */
export interface AccessRole {
  id: number;
  name: string;
  description: string;
  permissions: Array<Permission>;
  system: boolean;
  users: number;
  mappings: number;
  created_at: string;
  updated_at: string;
  created_by: string | null;
}

/** Size and freshness of the advisory database. */
export interface AdvisoryDatabase {
  loaded: boolean;
  advisories: number;
  by_ecosystem: Record<string, number>;
  last_imported_at: string | null;
  age_days: number | null;
  stale: boolean;
}

/** State of the advisory database and history of its updates. */
export interface AdvisoryOverview {
  database: AdvisoryDatabase;
  download_enabled: boolean;
  running: boolean;
  updates: Array<AdvisoryUpdate>;
}

/** A package covered by an advisory. */
export interface AdvisoryPackage {
  ecosystem: string;
  name: string;
  fixed_versions: Array<string>;
}

/** One OSV update of the history. */
export interface AdvisoryUpdate {
  id: number;
  trigger: string;
  triggered_by: string | null;
  status: string;
  source: string;
  started_at: string;
  finished_at: string | null;
  results: Record<string, unknown>;
}

/** Identifier of the OSV update started in the background. */
export interface AdvisoryUpdateStarted {
  id: number;
}

/** An agent seen lately by an MCP server: an opaque key and its MCP client, never a person. */
export interface AgentActivityPublic {
  id: string;
  client: string;
  client_version: string;
  last_seen: string;
  processing_fragments: number;
  processing: ProcessingPublic;
}

/**
 * Whether the agents may run security-review-ci on the workstation (scan_changes,
 * scan_codebase): stored value, variable, whether it is set (it then takes precedence),
 * effective value.
 */
export interface AgentCiClientSetting {
  value: boolean | null;
  env: boolean;
  env_set: boolean;
  effective: boolean;
}

/** What the MCP server tells every agent, before any development standard. */
export interface AgentGuidance {
  instructions: string;
  review_method: string;
  prompts: Array<AgentPrompt>;
}

/** A prompt of the MCP server, as an agent gets it without arguments. */
export interface AgentPrompt {
  name: string;
  title: string;
  description: string;
  content: string;
}

/** Scans the MCP server offers to the agents. */
export interface AgentScansSettings {
  ci_client_enabled: AgentCiClientSetting;
  scan_code_max_lines: ScanCodeMaxLinesSetting;
}

/**
 * Body of PUT /settings/agent-scans: scans the MCP server offers to the agents. A field left
 * out is unchanged, ``null`` removes the stored value. A value is refused (422) when its
 * variable is set (SECREVIEW_AGENT_CI_CLIENT_ENABLED, SECREVIEW_SCAN_CODE_MAX_LINES).
 */
export interface AgentScansUpdate {
  ci_client_enabled?: boolean | null;
  scan_code_max_lines?: number | null;
}

/** What the repository contains. */
export type AppKind = "api" | "web_app" | "library" | "cli" | "worker" | "mobile" | "infrastructure";

/** Settings of the web interface, their variables and their effective values. */
export interface AppSettings {
  report_language: ReportLanguageSetting;
  fix_min_severity: FixSeveritySetting;
  controller_url: ControllerUrlSetting;
  mcp_scan_delegation: McpScanDelegationSetting;
  agent_scans: AgentScansSettings;
  proxy: ProxySettings;
  osv: OsvSettings;
}

/**
 * An application found in a source: the folder of its versions, and the last one (``latest``
 * and ``path`` are empty for Harbor, which would need a request per application).
 */
export interface ArtifactApplication {
  application: string;
  latest: string;
  delivered_at: string;
  path: string;
}

/**
 * Body of POST /projects/{project}/artifacts/import: the path of the version in production
 * of each application linked to the project.
 */
export interface ArtifactImportRequest {
  versions: Array<string>;
}

/** The report saved by an import. */
export interface ArtifactImported {
  report_id: number;
  components: number;
  vulnerabilities: number;
}

/** Body of POST /projects/{project}/artifacts. */
export interface ArtifactLinkCreate {
  application: string;
  source?: "artifactory" | "harbor";
}

/** An application linked to a project, and the last version imported (``null``: none). */
export interface ArtifactLinkPublic {
  id: number;
  project: string;
  source: "artifactory" | "harbor";
  application: string;
  created_at: string;
  created_by: string | null;
  imported_path: string | null;
  imported_at: string | null;
  imported_by: string | null;
  production_rule: string | null;
}

/**
 * Body of PUT /projects/{project}/artifacts/{id}: how the version in production is
 * recognized (``latest``, a property ``key=value``, of Harbor a
 * label ``label=name``, or ``null``: a person chooses it).
 */
export interface ArtifactLinkUpdate {
  production_rule: string | null;
}

/** Body of POST /artifacts/repository-names: the last version of each application. */
export interface ArtifactNamesRequest {
  versions: Array<string>;
}

/** Name of the Git repository that built a version (``null``: not in its build-info). */
export interface ArtifactRepositoryName {
  path: string;
  repository: string | null;
}

/** An application a member asks to link to its project. */
export interface ArtifactRequestPublic {
  id: number;
  project: string;
  source: "artifactory" | "harbor";
  application: string;
  created_at: string;
  created_by: string | null;
}

/** A source switched on. */
export interface ArtifactSource {
  kind: "artifactory" | "harbor";
  name: string;
}

/**
 * Last version of an application and the one its rule designates; ``outdated``: another
 * version than the one imported is in production (or, without a rule, was delivered since).
 */
export interface ArtifactStatus {
  id: number;
  latest: ArtifactVersion | null;
  production: ArtifactVersion | null;
  outdated: boolean;
}

/** A version delivered: ``path`` is the file in its source, to send to the import. */
export interface ArtifactVersion {
  path: string;
  version: string;
  delivered_at: string;
  production: boolean;
}

/** Kinds of audit events (stored as text: a new kind needs no migration). */
export type AuditAction = "finding.status_changed" | "finding.status_proposed" | "finding.proposal_rejected" | "finding.commented" | "finding.severity_changed" | "token.created" | "token.rotated" | "token.revoked" | "token.projects_changed" | "enrollment.requested" | "enrollment.approved" | "enrollment.rejected" | "role.created" | "role.updated" | "role.deleted" | "group.created" | "group.updated" | "group.deleted" | "group.roles_changed" | "group.members_changed" | "user.groups_changed" | "project.created" | "project.deleted" | "project.renamed" | "project.joined" | "project.autojoin_changed" | "project.codebase_review_changed" | "project.default_branch_changed" | "project.profile_changed" | "project.artifacts_changed" | "user.roles_changed" | "user.projects_changed" | "oidc.mappings_changed" | "access.denied" | "user.login" | "user.login_failed" | "user.logout" | "audit_syslog.changed" | "controller_url.changed" | "mcp_scan_delegation.changed" | "scan_engine_fallback.changed" | "agent_scans.changed" | "osv_download.changed" | "osv_ecosystems.changed" | "finding.exported" | "connector.target_changed" | "connector.changed" | "oauth.client_registered" | "oauth.grant_approved" | "oauth.grant_denied" | "oauth.grant_revoked" | "oauth.refresh_reused" | "mcp_oauth.changed" | "opengrep_rule.proposed" | "opengrep_rule.approved" | "opengrep_rule.rejected" | "scan_ticket.issued" | "scan_engine.enrolled" | "scan_engine.revoked" | "scan_engine.left" | "scan_engine.expired" | "policy.created" | "policy.updated" | "policy.deleted" | "project.policy_changed" | "project.policy_overridden" | "fix_severity.changed";

/** One entry of the audit log (details never hold a secret). */
export interface AuditEvent {
  id: number;
  created_at: string;
  action: string;
  actor: string;
  target_type: string;
  target_id: string | null;
  project: string | null;
  details: Record<string, unknown>;
}

/** One page of the audit log (``total`` counts every matching event). */
export interface AuditPage {
  total: number;
  events: Array<AuditEvent>;
}

/** Syslog server of the audit log: stored values, variables and effective destination. */
export interface AuditSyslogSettings {
  address: SyslogValue;
  facility: SyslogValue;
  effective: SyslogEffective;
  facilities: Array<string>;
}

/**
 * Body of PUT /settings/audit-syslog: syslog server of the audit log.
 *
 * A field left out is unchanged, ``null`` (or an empty address) deletes the stored value. A
 * value whose variable is set (SECREVIEW_AUDIT_SYSLOG_ADDRESS, SECREVIEW_AUDIT_SYSLOG_FACILITY)
 * is refused: the variable takes precedence. Only udp://, tcp:// and tls:// addresses may be set
 * here.
 */
export interface AuditSyslogUpdate {
  address?: string | null;
  facility?: string | null;
}

/** Login methods offered by the login page (web users only: tokens are for the API). */
export interface AuthConfig {
  password: boolean;
  oidc: boolean;
  oidc_display_name: string | null;
}

/** How the callers authenticate. */
export type Authentication = "none" | "session" | "oidc" | "api_key" | "mtls";

/** What a compromise or an outage of the application would cost the company. */
export type BusinessCriticality = "low" | "moderate" | "high" | "critical";

/** Changed line ranges on both sides of a diff, with optional rename metadata. */
export interface ChangedRangeInput {
  path: string;
  start_line?: number | null;
  end_line?: number | null;
  previous_path?: string | null;
  old_start_line?: number | null;
  old_end_line?: number | null;
}

/** The stored checklist items and the diagnostics of the active registry. */
export interface ChecklistCatalog {
  checklist_items: Array<StoredChecklistItem>;
  load_errors: Array<string>;
}

/** A checklist item sent to the web API. */
export interface ChecklistItemWrite {
  domain: string;
  id: string;
  title: string;
  what_to_look_for: string;
  cwe?: string;
}

/** Result of one checklist item in a review. */
export type ChecklistOutcome = "ok" | "issue" | "not_applicable" | "not_verifiable" | "not_covered";

/** Summary returned after a checklist item change. */
export interface ChecklistReload {
  loaded_checklist_items: number;
  load_errors: Array<string>;
}

/** Result of one checklist item, as declared by the reviewer. */
export interface ChecklistResult {
  /** Checklist item id (PY-01...) */
  item_id: string;
  /** ok, issue, not_applicable or not_verifiable */
  outcome: ChecklistOutcome;
}

/** A line matched by a scan rule (secrets masked in the excerpt). */
export interface CodeMatch {
  rule_id: string;
  title: string;
  severity: Severity;
  cwe: string | null;
  line: number;
  excerpt: string;
  advice: string;
  flow: Array<string>;
}

/** Matches of one scanned file. */
export interface CodeScanFile {
  file: string;
  language: string;
  lines: number;
  matches: Array<CodeMatch>;
  suppressed: Array<CodeMatch>;
  truncated: boolean;
}

/** Files of a codebase listed and read by ``security-review-ci scan-codebase``. */
export interface CodeScanRequest {
  project: string;
  fail_on?: Severity | null;
  save?: boolean;
  repository?: string | null;
  branch?: string | null;
  commit_sha?: string | null;
  author?: string | null;
  exact?: boolean | null;
  root?: string;
  listing?: "git" | "walk";
  files: Array<ScanFile>;
  skipped?: Array<SkippedFile>;
  excluded?: number;
  unsupported?: number;
  excludes?: Array<string> | null;
  context?: Array<string>;
  sarif?: boolean;
}

/** Result of a code scan (leads to verify, not confirmed vulnerabilities). */
export interface CodeScanResult {
  fail_on: Severity | null;
  policy: PolicyRef | null;
  blocked: boolean;
  blocking_findings: number;
  violations: Array<PolicyViolation>;
  saved_report: SavedReport | null;
  root: string;
  listing: "git" | "walk";
  files_scanned: number;
  files_skipped: number;
  files_unsupported: number;
  context_files: number;
  lines_scanned: number;
  matches_count: number;
  suppressed_count: number;
  by_severity: Record<string, number>;
  files: Array<CodeScanFile>;
  skipped: Array<SkippedFile>;
  incomplete_rules: Array<IncompleteRule>;
  sarif: Record<string, unknown> | null;
}

/**
 * Review of the whole repository asked of the MCP agent on a project
 * (GET and PUT /projects/{project}/codebase-review).
 */
export interface CodebaseReviewState {
  project: string;
  default_branch: string | null;
  default_branch_pinned: boolean;
  requested: boolean;
  requested_at: string | null;
  interval_days: number | null;
  policy_interval_days: number | null;
  effective_interval_days: number | null;
  last_review_at: string | null;
  next_due_at: string | null;
  due: boolean;
  reasons: Array<"requested" | "interval">;
}

/** Ask (or no longer ask) the MCP agent for a codebase review, once and/or periodically. */
export interface CodebaseReviewUpdate {
  requested: boolean;
  interval_days?: number | null;
}

/** A project and a connector its findings can be sent to now. */
export interface ConnectorDestination {
  project: string;
  kind: string;
}

/**
 * Last notification a connector could not send (``project``: to the destination of this
 * project), until it is sent or what it announces is settled.
 */
export interface ConnectorFailure {
  error: string | null;
  project: string | null;
}

/**
 * A field declared by a connector: label, help and example in English, ``translations``
 * by language (``{"fr": {"label": ..., "help": ...}}``).
 */
export interface ConnectorFieldInfo {
  name: string;
  label: string;
  help: string;
  placeholder: string;
  secret: boolean;
  required: boolean;
  choices: Array<string>;
  translations: Record<string, Record<string, string>>;
}

/**
 * A field of a connection: its variable, stored value, variable value, whether the variable
 * is set (it then takes precedence), effective value. Secrets are ``***`` when set.
 */
export interface ConnectorFieldState {
  name: string;
  label: string;
  help: string;
  placeholder: string;
  secret: boolean;
  required: boolean;
  choices: Array<string>;
  translations: Record<string, Record<string, string>>;
  variable: string;
  value: string | null;
  env: string | null;
  env_set: boolean;
  effective: string | null;
}

/**
 * A connector: its connection and what a project chooses (``destination``). ``purpose``:
 * ``export`` sends findings, ``notify`` sends notifications, ``import`` reads
 * delivered applications (see connectors.imports).
 */
export interface ConnectorInfo {
  kind: string;
  name: string;
  purpose: "export" | "notify" | "import";
  builtin: boolean;
  configured: boolean;
  enabled: boolean;
  fields: Array<ConnectorFieldState>;
  destination: ConnectorFieldInfo;
  last_failure: ConnectorFailure | null;
}

/**
 * Connectors: SECREVIEW_CONNECTORS_ENABLED (``false``: every connector locked off), the
 * allowed third-party connectors (SECREVIEW_CONNECTORS_PLUGINS) and every available connector.
 */
export interface ConnectorSettings {
  enabled: boolean;
  interval_seconds: number;
  cafile: string | null;
  plugins: Array<string>;
  connectors: Array<ConnectorInfo>;
}

/** Body of PUT /settings/connectors/{kind}/enabled. */
export interface ConnectorSwitch {
  enabled: boolean;
}

/** A connector: kind and display name. */
export interface ConnectorSystem {
  kind: string;
  name: string;
}

/** Where the findings of a project go through one connector. */
export interface ConnectorTarget {
  project: string;
  kind: string;
  destination: string;
  auto_min_severity: Severity | null;
  auto_since: string | null;
  updated_at: string;
  updated_by: string | null;
}

/**
 * Body of PUT /projects/{project}/connector-targets/{kind}.
 *
 * ``destination`` is what the system asks for (Jira project key, ServiceNow assignment
 * group...). ``auto_min_severity`` sends automatically the new open findings at least that
 * severe; ``null``: only by hand.
 */
export interface ConnectorTargetUpdate {
  destination?: string;
  auto_min_severity?: Severity | null;
}

/**
 * Outcome of a connection test: ``error`` is a short code (auth, refused, unreachable...)
 * and ``message`` its detail, without secret.
 */
export interface ConnectorTestResult {
  ok: boolean;
  error: string | null;
  message: string | null;
}

/** A match of a fragment; an OpenGrep match also gives its last line and its message. */
export interface ContentMatch {
  rule_id: string;
  title: string;
  severity: Severity;
  cwe: string | null;
  line: number;
  excerpt: string;
  advice: string;
  flow: Array<string>;
  line_end: number | null;
  description: string | null;
}

/**
 * Fragment sent by the scan_code tool of the MCP server (see
 * app_settings.mcp_scan_controller_url).
 */
export interface ContentScanRequest {
  content: string;
  language: string;
}

/** Matches of a fragment (leads to verify, secrets masked), and the engines that ran. */
export interface ContentScanResult {
  language: string;
  lines_scanned: number;
  matches: Array<ContentMatch>;
  suppressed: Array<ContentMatch>;
  engines: Array<"rules" | "opengrep">;
}

/**
 * The code scans a Controller process runs itself (without scan engines, or when none
 * scanned the files): the most run at once since the previous heartbeat by pool, their files,
 * and its OpenGrep slots of each pool (0 without OpenGrep: the scans are then not limited).
 */
export interface ControllerScansPublic {
  codebase: number;
  fragment: number;
  files: number;
  codebase_slots: number;
  fragment_slots: number;
}

/**
 * Public root URL of the controller: stored value (set here or copied from the variable of the
 * controller at start), variable, whether it is set (it then takes precedence), effective
 * value.
 */
export interface ControllerUrlSetting {
  value: string | null;
  env: string | null;
  env_set: boolean;
  effective: string | null;
}

/**
 * Body of PUT /settings/controller-url: public root URL of the controller, whose web
 * interface (/ui) the MCP server gives to the clients without a valid token; null or ""
 * removes the stored value. Refused (422) when SECREVIEW_PUBLIC_URL is set on the
 * controller: the variable takes precedence.
 */
export interface ControllerUrlUpdate {
  value?: string | null;
}

/** A rule family of the OWASP Core Rule Set that filters attacks on open findings. */
export interface CrsFamily {
  id: number;
  open_findings: number;
}

/** A CWE among the open findings and its number of findings. */
export interface CweCount {
  cwe: string;
  count: number;
}

/** Pin the default branch of a project (None: unpin it, the MCP agent reports it again). */
export interface DefaultBranchUpdate {
  branch?: string | null;
}

/** Components added, removed or whose versions changed (for information, never judged). */
export interface DependencyChanges {
  added: number;
  removed: number;
  changed: number;
}

/** Scan of one dependency file (the list of components is not returned). */
export interface DependencyFileScan {
  file: string;
  file_type: string;
  ecosystem: string;
  is_lockfile: boolean;
  components_total: number;
  components_resolved: number;
  components_unresolved: number;
  vulnerability_check: string;
  vulnerabilities_count: number;
  vulnerabilities: Array<DependencyVulnerability>;
  hygiene_count: number;
  hygiene: Array<DependencyHygieneIssue>;
  advisory_database: AdvisoryDatabase;
  notes: Array<string>;
}

/** A hygiene issue of a dependency file (unpinned version, insecure source...). */
export interface DependencyHygieneIssue {
  rule_id: string;
  title: string;
  severity: Severity;
  cwe: string | null;
  message: string;
  line: number | null;
  file: string;
}

/** Manifests and lockfiles read by ``security-review-ci scan-deps``. */
export interface DependencyScanRequest {
  project: string;
  fail_on?: Severity | null;
  save?: boolean;
  repository?: string | null;
  branch?: string | null;
  commit_sha?: string | null;
  author?: string | null;
  exact?: boolean | null;
  files: Array<ScanFile>;
  require_database?: boolean;
}

/** Result of a dependency scan. */
export interface DependencyScanResult {
  fail_on: Severity | null;
  policy: PolicyRef | null;
  blocked: boolean;
  blocking_findings: number;
  violations: Array<PolicyViolation>;
  saved_report: SavedReport | null;
  files: Array<DependencyFileScan>;
}

/** A component version affected by an advisory. */
export interface DependencyVulnerability {
  advisory_id: string;
  aliases: Array<string>;
  also_known_as: Array<string>;
  summary: string | null;
  severity: Severity;
  severity_known: boolean;
  fixed_versions: Array<string>;
  recommended_upgrade: string | null;
  ecosystem: string;
  package: string;
  version: string;
  file: string;
  line: number | null;
}

/** Ancestors of a merge base, nearest first, among which to find a saved base snapshot. */
export interface DiffAwareBaseRequest {
  project: string;
  base_branch: string;
  candidates: Array<string>;
  scans?: Array<"code" | "deps">;
}

/** The nearest candidate with a saved scan on the base branch (None: none). */
export interface DiffAwareBaseResult {
  commit: string | null;
  report_id: number | null;
  excludes: Array<string> | null;
}

/** Exact base/head snapshots and changed ranges supplied by the CI checkout. */
export interface DiffAwareGateRequest {
  project: string;
  branch: string;
  base_branch: string;
  base_commit: string;
  head_commit: string;
  merge_base_commit?: string | null;
  changed_ranges: Array<ChangedRangeInput>;
  fail_on?: Severity | null;
  overall?: boolean;
  dependencies?: boolean;
}

/** Classification counts and gate verdict for a pull request (undeclared fields dropped). */
export interface DiffAwareGateResult {
  project: string;
  branch: string;
  base_branch: string;
  base_commit: string;
  merge_base_commit: string | null;
  base_fallback: boolean;
  head_commit: string;
  base_report_id: number | null;
  head_report_id: number | null;
  base_complete: boolean;
  head_complete: boolean;
  base_given_up_rules: number;
  head_given_up_rules: number;
  skipped_changed_files: Array<string>;
  exclusions_match: boolean;
  base_excludes: Array<string> | null;
  head_excludes: Array<string> | null;
  fail_on: Severity | null;
  policy: Record<string, unknown> | null;
  passed: boolean;
  new_code_passed: boolean;
  overall_evaluated: boolean;
  overall_passed: boolean | null;
  overall_blocking_findings: number | null;
  overall_violations: Array<Record<string, unknown>>;
  blocking_findings: number;
  new_findings: number;
  existing_findings: number;
  indeterminate_findings: number;
  dependencies_evaluated: boolean;
  dependency_base_report_id: number | null;
  dependency_head_report_id: number | null;
  dependency_base_complete: boolean | null;
  dependency_head_complete: boolean | null;
  dependency_new_findings: number | null;
  dependency_existing_findings: number | null;
  dependency_indeterminate_findings: number | null;
  dependency_changes: DependencyChanges | null;
  resolved_advisories: number | null;
  violations: Array<Record<string, unknown>>;
  changed_ranges: Array<ChangedRangeInput>;
  changed_ranges_total: number | null;
  classifications: Array<NewCodeClassification>;
}

/** Limits of one dimension of a policy (the code or the dependencies). */
export interface DimensionRules {
  max_open?: SeverityCounts;
  max_age_days?: SeverityDays;
}

/** Matching findings of the code and of the dependencies (SCA), the dimension filter aside. */
export interface DimensionTotals {
  code: number;
  dependencies: number;
}

/**
 * Free OpenGrep slots of an engine (codebase scans, scan_code fragments), its capacity and
 * what it did since it started (Scan engines page).
 *
 * The capacity and the counters default to 0: an older engine sends only its free slots.
 */
export interface EngineHeartbeat {
  free_codebase_slots: number;
  free_fragment_slots: number;
  codebase_slots?: number;
  fragment_slots?: number;
  codebase_scans?: number;
  fragment_scans?: number;
  scanned_files?: number;
  processing_files?: number;
  processing_codebase_scans?: number;
  processing_fragment_scans?: number;
  failed_scans?: number;
  busy_refusals?: number;
}

/** An active internal rule, as in a TOML pack (validated again by the engine). */
export interface EngineRule {
  id: string;
  title: string;
  severity: Severity;
  cwe: string;
  languages: Array<string>;
  pattern: string;
  advice: string;
  ignore_case: boolean;
}

/** The active internal rules of the controller (disabled rules left out). */
export interface EngineRuleSet {
  rules: Array<EngineRule>;
}

/** State of the export of a finding to a connector. */
export type ExportState = "sending" | "sent" | "failed";

/** From where the application is reached (the widest one when it has several parts). */
export type Exposure = "internet" | "partner" | "internal" | "not_deployed" | "unknown";

/**
 * Lowest severity the agent must fix in the projects without a security policy: stored
 * value, variable (which takes precedence when set), effective value ("": no instruction),
 * and the default policy, whose own setting then applies to every project instead.
 */
export interface FallbackFixSeverity {
  value: string | null;
  env: string;
  env_set: boolean;
  effective: string;
  default_policy: string | null;
}

/**
 * Body of PATCH /findings: the same triage decision for several findings, all or nothing.
 *
 * At most MAX_BULK_FINDINGS ids in the body.
 */
export interface FindingBulkStatusUpdate {
  status: FindingStatus;
  reason?: string | null;
  expires_on?: string | null;
  finding_ids: Array<number>;
}

/** Body of POST /findings/{id}/comments: a comment, which can never be edited. */
export interface FindingCommentCreate {
  body: string;
}

/** Comment of a finding as returned to the web interface. */
export interface FindingCommentPublic {
  id: number;
  finding_id: number;
  author: string;
  body: string;
  created_at: string;
}

/** Finding as submitted by the host (no id, no status). */
export interface FindingCreate {
  /** Short name of the issue */
  title: string;
  /** critical, high, medium, low or info */
  severity: Severity;
  /** Scanner rule or advisory id (example: PY-004, ACME-001, GHSA-xxxx) */
  rule_id?: string | null;
  /** code, configuration, dependency, secret, api, infrastructure... */
  category?: string;
  /** Example: CWE-89 */
  cwe?: string | null;
  /** Example: A03:2021 */
  owasp?: string | null;
  file_path?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  /** What is wrong and why it matters */
  description: string;
  /** Relevant code excerpt (secrets masked) */
  evidence?: string | null;
  /** Versioned engine evidence containing repository-relative taint locations only */
  analysis_evidence?: Record<string, unknown> | null;
  /** How to fix it */
  recommendation?: string | null;
}

/** Side of a finding: the code of the project, or its dependencies (SCA). */
export type FindingDimension = "code" | "dependencies";

/** Export of a finding as returned to the host and the web interface. */
export interface FindingExportPublic {
  kind: string;
  state: ExportState;
  external_key: string | null;
  url: string | null;
  error: string | null;
  created_at: string;
  updated_at: string;
}

/** Finding as returned to the host. */
export interface FindingPublic {
  /** Short name of the issue */
  title: string;
  /** critical, high, medium, low or info */
  severity: Severity;
  /** Scanner rule or advisory id (example: PY-004, ACME-001, GHSA-xxxx) */
  rule_id: string | null;
  /** code, configuration, dependency, secret, api, infrastructure... */
  category: string;
  /** Example: CWE-89 */
  cwe: string | null;
  /** Example: A03:2021 */
  owasp: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  /** What is wrong and why it matters */
  description: string;
  /** Relevant code excerpt (secrets masked) */
  evidence: string | null;
  /** Versioned engine evidence containing repository-relative taint locations only */
  analysis_evidence: Record<string, unknown> | null;
  /** How to fix it */
  recommendation: string | null;
  id: number;
  report_id: number;
  status: FindingStatus;
  status_changed_at: string | null;
  status_reason: string | null;
  status_approver: string | null;
  status_expires_at: string | null;
  proposed_status: FindingStatus | null;
  proposed_reason: string | null;
  proposed_by: string | null;
  proposed_at: string | null;
  original_severity: Severity | null;
  severity_reason: string | null;
  severity_changed_by: string | null;
  severity_changed_at: string | null;
  superseded_by: number | null;
  first_seen_at: string | null;
  exports: Array<FindingExportPublic>;
}

/**
 * Body of PATCH /findings/{id}/severity: a severity raised by a security analyst.
 *
 * The severity must be above the one given by the report, or equal to it to undo an
 * escalation; the justification is required.
 */
export interface FindingSeverityUpdate {
  severity: Severity;
  reason: string;
}

/** Lifecycle status of a finding. */
export type FindingStatus = "open" | "fixed" | "accepted" | "false_positive" | "acknowledged";

/**
 * Status filter of the finding lists: a status, where ``open`` keeps the open risks and
 * ``unread`` the open ``info`` findings (observations nobody has read yet).
 */
export type FindingStatusFilter = "open" | "unread" | "fixed" | "accepted" | "false_positive" | "acknowledged";

/**
 * Body of PATCH /findings/{id}: a triage decision.
 *
 * ``accepted`` needs a reason and an expiry date (the finding counts as open again from that
 * day, 00:00 UTC), unless SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED is on for the date. A false
 * positive needs no expiry date and its reason is optional. Reason
 * and expiry are optional to accept a finding less severe than
 * SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY.
 */
export interface FindingStatusUpdate {
  status: FindingStatus;
  reason?: string | null;
  expires_on?: string | null;
}

/**
 * What waits for a person in the scope of the caller: a count per view of the Findings
 * page. ``code`` and ``dependencies`` (SCA) are open risks. ``acceptances`` are the
 * accepted risks with an expiry date, of which ``acceptances_expired`` have expired and
 * ``acceptances_due`` have expired or expire soon.
 */
export interface FindingViewCounts {
  code: number;
  dependencies: number;
  proposed: number;
  acceptances: number;
  acceptances_expired: number;
  acceptances_due: number;
}

/**
 * Lowest severity the agent must fix: stored value, variable, whether the variable is set (it
 * then takes precedence over the stored value), effective value ("": no instruction).
 */
export interface FixSeveritySetting {
  value: string | null;
  env: string;
  env_set: boolean;
  effective: string;
}

/**
 * Body of PUT /settings/fix-severity: lowest severity of the findings the agent must fix,
 * "" for no instruction, null removes the stored value. Refused (422) when
 * SECREVIEW_FIX_MIN_SEVERITY is set: the variable takes precedence.
 */
export interface FixSeverityUpdate {
  value?: "" | "critical" | "high" | "medium" | "low" | "info" | null;
}

/**
 * A finding listed in the report given to an auditor: neither code, location, reason of a
 * decision nor person.
 */
export interface FrameworkReportFinding {
  id: number;
  title: string;
  severity: Severity;
  cwe: string | null;
  dependency: boolean;
  component: VulnerableComponent | null;
  status: FindingStatus;
  first_seen_at: string;
  accepted_until: string | null;
  requirements: Record<string, Array<string>>;
}

/** What the reviews of a project say about one requirement of a framework. */
export interface FrameworkRequirement {
  id: string;
  status: RequirementStatus;
  open_findings: number;
  worst_severity: Severity | null;
  accepted_findings: number;
  top_cwes: Array<string>;
  checks_done: number;
  checks_total: number;
}

/** A project against one security framework. */
export interface FrameworkSummary {
  id: string;
  url: string;
  unclassified_findings: number;
  requirements: Array<FrameworkRequirement>;
}

/**
 * The findings that block the gate of a project, the worst first (``total`` counts every
 * one of them).
 */
export interface GateFindings {
  project: string;
  total: number;
  findings: Array<ProjectFinding>;
}

/**
 * Security gate of a project: ``passed`` is false while its open findings break its
 * security policy or reach ``fail_on``.
 */
export interface GateResult {
  project: string;
  report_id: number | null;
  branch: string | null;
  new_since: string | null;
  fail_on: Severity | null;
  policy: PolicyRef | null;
  passed: boolean;
  blocking_findings: number;
  review_required: boolean;
  review_report_id: number | null;
  violations: Array<PolicyViolation>;
  open_findings_by_severity: Record<string, number>;
  expiring_soon: number;
  expiry_warning_days: number;
}

export interface HTTPValidationError {
  detail?: Array<ValidationError>;
}

/** Answer of the liveness probes. */
export interface HealthStatus {
  status: "ok";
}

/**
 * A branch of the reports of a project: the date and commit of its latest report (the
 * latest one with a commit) and the date of its first one, for an editor to find in its git
 * history the branch it was created from.
 */
export interface IdeBranch {
  branch: string;
  commit_sha: string | null;
  last_report_at: string;
  first_report_at: string;
}

/** The branches of the reports of a project, the latest report first. */
export interface IdeBranches {
  project: string;
  branches: Array<IdeBranch>;
}

/** An open finding as an editor shows it: where it is, what to do, and its page. */
export interface IdeFinding {
  id: number;
  rule_id: string | null;
  title: string;
  severity: Severity;
  category: string;
  status: FindingStatus;
  cwe: string | null;
  owasp: string | null;
  description: string;
  evidence: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  recommendation: string | null;
  report_id: number;
  branch: string | null;
  commit_sha: string | null;
  report_created_at: string;
  url: string;
  fixed_on_branch_at: string | null;
}

/** A page of the open findings of a project (``total`` counts every matching one). */
export interface IdeFindingsPage {
  project: string;
  branch: string | null;
  base: string | null;
  unbranched: UnbranchedReports;
  file: string | null;
  total: number;
  other_branches: number;
  limit: number;
  offset: number;
  findings: Array<IdeFinding>;
}

/**
 * One file of the editor to scan, never saved: its path in the workspace (a label, its
 * language is detected from it) and its content (at most SECREVIEW_MAX_SCAN_FILE_CHARS).
 */
export interface IdeScanRequest {
  project: string;
  path: string;
  content: string;
  fail_on?: Severity | null;
}

/** Who is calling and what they may do. */
export interface Identity {
  client: string;
  role: Role;
  can_triage: boolean;
  auth_enabled: boolean;
  projects: Array<string> | null;
  permissions: Record<string, Array<string> | null>;
  local_account: boolean;
  auth_source: "local" | "oidc" | null;
  must_change_password: boolean;
  permanent_acceptance: boolean;
  risk_acceptance_min_severity: Severity | null;
  personal_mcp_tokens: boolean;
  personal_tokens_enabled: boolean;
  mcp_oauth: boolean;
  token_max_days: number;
  version: string;
}

/** A rule OpenGrep gave up during a code scan: its findings may be missing. */
export interface IncompleteRule {
  reason: "out_of_memory" | "timeout";
  rule_id: string;
  /** Times the rule was given up (once per file or project) */
  count: number;
}

/** A known project (GET /access/projects), to give roles on it. */
export interface KnownProject {
  name: string;
}

/** Session opened by a password login, sent back as a bearer token. */
export interface LoginSession {
  session: string;
  expires_in: number;
  username: string;
  must_change_password: boolean;
}

/**
 * Delegation of scan_code to the controller: whether it is turned on, the URL used (None
 * while off or while the URL is unknown), and whether SECREVIEW_SCANCODE_DELEGATED sets it (the
 * web interface then cannot change it).
 */
export interface McpScanDelegationSetting {
  enabled: boolean;
  url: string | null;
  env_set: boolean;
}

/**
 * Body of PUT /settings/mcp-scan-delegation: delegate scan_code of the MCP server to the
 * public URL of the controller (the MCP server relays the token of its callers there). Refused
 * (422) when turned on while that URL is unknown, or while SECREVIEW_SCANCODE_DELEGATED is set.
 */
export interface McpScanDelegationUpdate {
  enabled: boolean;
}

/** A measure to take in front of the application (translated by the web interface). */
export type Measure = "add_waf" | "check_waf" | "detect_then_block" | "origin_lockdown" | "api_schema" | "rate_limit_login" | "rate_limit_routes" | "restrict_admin" | "body_limits" | "mask_logs";

/** How one open head finding relates to the base snapshot, and why. */
export interface NewCodeClassification {
  kind: "code" | "dependency";
  finding_id: number | null;
  fingerprint: string | null;
  classification: string;
  method: string;
  reason: string;
  file_path: string | null;
  line_start: number | null;
  analysis_evidence: Record<string, unknown> | null;
  package: string | null;
  version: string | null;
  ecosystem: string | null;
  advisory_id: string | null;
  base_versions: Array<string>;
}

/** Persisted New Code comparison returned to authorized web users. */
export interface NewCodeEvaluationPublic {
  project: string;
  branch: string;
  base_branch: string;
  base_commit: string;
  merge_base_commit: string | null;
  base_fallback: boolean;
  head_commit: string;
  base_report_id: number | null;
  head_report_id: number | null;
  base_complete: boolean;
  head_complete: boolean;
  base_given_up_rules: number;
  head_given_up_rules: number;
  skipped_changed_files: Array<string>;
  exclusions_match: boolean;
  base_excludes: Array<string> | null;
  head_excludes: Array<string> | null;
  fail_on: Severity | null;
  policy: Record<string, unknown> | null;
  passed: boolean;
  new_code_passed: boolean;
  overall_evaluated: boolean;
  overall_passed: boolean | null;
  overall_blocking_findings: number | null;
  overall_violations: Array<Record<string, unknown>>;
  blocking_findings: number;
  new_findings: number;
  existing_findings: number;
  indeterminate_findings: number;
  dependencies_evaluated: boolean;
  dependency_base_report_id: number | null;
  dependency_head_report_id: number | null;
  dependency_base_complete: boolean | null;
  dependency_head_complete: boolean | null;
  dependency_new_findings: number | null;
  dependency_existing_findings: number | null;
  dependency_indeterminate_findings: number | null;
  dependency_changes: DependencyChanges | null;
  resolved_advisories: number | null;
  violations: Array<Record<string, unknown>>;
  changed_ranges: Array<ChangedRangeInput>;
  changed_ranges_total: number | null;
  classifications: Array<NewCodeClassification>;
  id: number;
  created_at: string;
}

/** Something that deserves the attention of the caller. */
export interface Notification {
  kind: NotificationKind;
  level: NotificationLevel;
  count: number;
  at: string | null;
  version: string | null;
  project: string | null;
}

/** What a notification is about; the web interface holds its text and its link. */
export type NotificationKind = "exploited_vulnerabilities" | "new_vulnerabilities" | "security_update" | "new_version" | "advisories_failed" | "advisories_partial" | "advisories_stale" | "scan_engines_offline" | "exports_failed" | "notifications_failed" | "tokens_expiring" | "project_requests" | "rule_proposals" | "artifact_requests" | "status_proposals" | "acceptances_due";

/** How urgent a notification is, the most urgent first. */
export type NotificationLevel = "danger" | "warning" | "info";

/** Body of POST /notifications/read. */
export interface NotificationsRead {
  until: string;
}

/** A registered MCP client (its name and redirect URIs are chosen by the client). */
export interface OAuthClientAdmin {
  client_id: string;
  client_name: string | null;
  redirect_uris: Array<string>;
  created_at: string;
  grants: number;
}

/**
 * Whether the OAuth login is on: stored value, variable, whether it is set (it then takes
 * precedence), effective value.
 */
export interface OAuthEnabledSetting {
  value: boolean | null;
  env: boolean;
  env_set: boolean;
  effective: boolean;
}

/** An MCP client approved by a web user. */
export interface OAuthGrantAdmin {
  id: string;
  client_id: string;
  client_name: string | null;
  scope: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string;
  username: string;
}

/** An MCP client approved by the logged-in user (never its tokens). */
export interface OAuthGrantPublic {
  id: string;
  client_id: string;
  client_name: string | null;
  scope: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string;
}

/** Outcome of DELETE /oauth/grants: how many grants were revoked. */
export interface OAuthGrantsRevoked {
  revoked: number;
}

/**
 * The OAuth login of the MCP clients: its settings, the registered clients and every grant
 * (never a token).
 */
export interface OAuthOverview {
  enabled: boolean;
  mcp_url: string | null;
  settings: OAuthSettings;
  redirect_hosts: Array<string>;
  redirect_schemes: Array<string>;
  access_minutes: number;
  refresh_days: number;
  max_clients: number;
  clients: Array<OAuthClientAdmin>;
  grants: Array<OAuthGrantAdmin>;
}

/**
 * A pending OAuth request, shown by the consent screen: the MCP client (its name is chosen
 * by the client itself) and the host it goes back to.
 */
export interface OAuthPendingRequest {
  client_id: string;
  client_name: string | null;
  scope: string;
  redirect_host: string;
  expires_at: string;
}

/** Where the browser goes after a decision: the client, with a code or an error. */
export interface OAuthRedirect {
  redirect_url: string;
}

/**
 * Body of the consent routes: the handle of a pending OAuth request, from the URL of the
 * consent screen.
 */
export interface OAuthRequestRef {
  request: string;
}

/** Settings of the OAuth login of the MCP clients that the web interface may change. */
export interface OAuthSettings {
  enabled: OAuthEnabledSetting;
  mcp_url: OAuthUrlSetting;
}

/**
 * Body of PUT /oauth/settings: OAuth login of the MCP clients.
 *
 * A field left out is unchanged, ``null`` (or an empty URL) removes the stored value. A value
 * whose variable is set (SECREVIEW_MCP_OAUTH_ENABLED, SECREVIEW_MCP_URL) is refused: the
 * variable takes precedence. The login needs the URL of the MCP endpoint and that of the
 * controller; turning it off suspends the grants without revoking them.
 */
export interface OAuthSettingsUpdate {
  enabled?: boolean | null;
  mcp_url?: string | null;
}

/**
 * URL of the MCP endpoint: stored value, variable, whether it is set (it then takes
 * precedence), effective value.
 */
export interface OAuthUrlSetting {
  value: string | null;
  env: string | null;
  env_set: boolean;
  effective: string | null;
}

/** The OIDC mappings and the OIDC settings that use them. */
export interface OidcMappingCatalog {
  oidc_enabled: boolean;
  roles_claim: string;
  admin_groups: Array<string>;
  mappings: Array<OidcRoleMapping>;
}

/** Body of PUT /oidc/mappings: every OIDC mapping. */
export interface OidcMappingsUpdate {
  mappings: Array<OidcRoleMappingWrite>;
}

/**
 * A value of the OIDC roles claim that gives roles, per-project permissions on every
 * project and projects with their permissions (a project not known yet is ignored until it is
 * created).
 */
export interface OidcRoleMapping {
  id: number;
  claim: string;
  role_ids: Array<number>;
  roles: Array<string>;
  all_projects_permissions: Array<Permission>;
  projects: Array<UserProjectItem>;
  created_at: string;
  created_by: string | null;
}

/**
 * An OIDC mapping: a value of the roles claim, the roles, the per-project permissions on
 * every project and the projects with their permissions it gives.
 */
export interface OidcRoleMappingWrite {
  claim: string;
  role_ids?: Array<number>;
  all_projects_permissions?: Array<Permission>;
  projects?: Array<UserProjectBinding>;
}

/**
 * One OIDC setting: stored value, variable, whether the variable is set (it then takes
 * precedence over the stored value), effective value.
 */
export interface OidcSettingValue {
  value: boolean | string | null;
  env: boolean | string | null;
  env_set: boolean;
  effective: boolean | string | null;
}

/** OIDC settings of the controller (a set client secret is replaced by ``***``). */
export interface OidcSettings {
  fields: Record<string, OidcSettingValue>;
  cafile: string | null;
  callback_path: string;
  active: boolean;
}

/**
 * Body of PUT /oidc/settings and POST /oidc/settings/test.
 *
 * A field left out is unchanged, ``null`` removes the stored value. A value is refused (422)
 * when its ``SECREVIEW_OIDC_*`` variable is set: the variable takes precedence. A client
 * secret sent back as returned by the API (``***``) keeps the stored one; ``""`` makes the
 * client public.
 */
export interface OidcSettingsUpdate {
  enabled?: boolean | null;
  issuer?: string | null;
  client_id?: string | null;
  client_secret?: string | null;
  redirect_uri?: string | null;
  scope?: string | null;
  roles_claim?: string | null;
  username_claim?: string | null;
  admin_groups?: string | null;
  auto_create_users?: boolean | null;
  display_name?: string | null;
}

/** Outcome of the test of an identity provider. */
export interface OidcTestResult {
  success: boolean;
  steps: Array<OidcTestStep>;
}

/** One step of the test of an identity provider. */
export interface OidcTestStep {
  name: string;
  ok: boolean;
  detail: string;
}

/**
 * Body of POST /opengrep/proposals/{id}/approve: the YAML rule as corrected by the
 * approver (default: as proposed); the rule id does not change.
 */
export interface OpenGrepRuleApproval {
  content?: string | null;
}

/** The YAML rules available to OpenGrep. */
export interface OpenGrepRuleCatalog {
  rules: Array<OpenGrepRuleFile>;
}

/** A stored YAML rule file. */
export interface OpenGrepRuleFile {
  id: string;
  content: string;
  updated_at: string;
}

/** OpenGrep rules proposed by agents, newest first. */
export interface OpenGrepRuleProposalList {
  proposals: Array<OpenGrepRuleProposalPublic>;
  total: number;
}

/** An OpenGrep rule proposed by an agent during a review (see opengrep_proposals). */
export interface OpenGrepRuleProposalPublic {
  id: number;
  rule_id: string;
  content: string;
  reason: string;
  test_code: string | null;
  test_passed: boolean;
  project: string;
  status: RuleProposalStatus;
  proposed_by: string;
  proposed_at: string;
  decided_by: string | null;
  decided_at: string | null;
  decision_reason: string | null;
}

/** Body of POST /opengrep/proposals/{id}/reject: an optional reason. */
export interface OpenGrepRuleRejection {
  reason?: string | null;
}

/** Validation result from the OpenGrep CLI. */
export interface OpenGrepRuleValidation {
  valid: boolean;
  message: string;
}

/** One YAML rule file submitted by an administrator. */
export interface OpenGrepRuleWrite {
  id: string;
  content: string;
}

/**
 * The OSV download, or the one of the exploitation data, turned on or off in the web
 * interface (None: never set) and whether its variable is set (it then takes precedence).
 */
export interface OsvBoolSetting {
  value: boolean | null;
  env_set: boolean;
}

/**
 * Body of PUT /settings/osv-download: turn on or off the OSV download of the controller, set
 * its interval in hours, and download the exploitation data (CISA KEV, EPSS) with each update;
 * a field left out is unchanged.
 *
 * Refused (422) when the variable of a given field is set (SECREVIEW_OSV_AUTO_UPDATE,
 * SECREVIEW_OSV_UPDATE_INTERVAL_HOURS, SECREVIEW_EXPLOIT_DATA_ENABLED), or when the download
 * settings are invalid.
 */
export interface OsvDownloadUpdate {
  enabled?: boolean | null;
  update_interval_hours?: number | null;
  exploit_data?: boolean | null;
}

/**
 * Ecosystems of the OSV download: stored value, variable, whether the variable is set (it
 * then takes precedence over the stored value), effective value (comma separated) and the
 * ecosystems that can be chosen.
 */
export interface OsvEcosystemsSetting {
  value: Array<string> | null;
  env: string;
  env_set: boolean;
  effective: string;
  supported: Array<string>;
}

/**
 * Body of PUT /settings/osv-ecosystems: ecosystems downloaded by the controller.
 *
 * ``null`` removes the stored value (SECREVIEW_OSV_ECOSYSTEMS, or its default, applies again).
 * Refused (422) when the variable is set, the list is empty or holds an unsupported ecosystem.
 */
export interface OsvEcosystemsUpdate {
  ecosystems: Array<string> | null;
}

/**
 * Interval of the OSV download set in the web interface (None: never set) and whether
 * SECREVIEW_OSV_UPDATE_INTERVAL_HOURS is set (it then takes precedence).
 */
export interface OsvIntervalSetting {
  value: number | null;
  env_set: boolean;
}

/**
 * Download of the OSV advisories: effective state and interval (``download`` and
 * ``interval`` give the values of the web interface; those and the ecosystems may be changed
 * there while their variable is not set), source and limits (variables only).
 */
export interface OsvSettings {
  download_enabled: boolean;
  update_interval_hours: number;
  download: OsvBoolSetting;
  interval: OsvIntervalSetting;
  exploit_data_enabled: boolean;
  exploit_data: OsvBoolSetting;
  url: string;
  ecosystems: OsvEcosystemsSetting;
  cafile: string | null;
  max_download_mb: number;
}

/** A TOML pack (rules and checklists, or development standards) uploaded for import. */
export interface PackUpload {
  name?: string;
  content: string;
}

/** An advisory that affects a package version (its aliases are merged). */
export interface PackageAdvisory {
  advisory_id: string;
  aliases: Array<string>;
  summary: string;
  severity: Severity;
  severity_known: boolean;
  exploited_since: string | null;
  epss: number | null;
  recommended_upgrade: string | null;
}

/** A file of a project that uses a package version, in its last dependency scan. */
export interface PackageUse {
  project: string;
  file: string;
  branch: string | null;
  report_id: number;
  scanned_at: string;
}

/** Body of PUT /me/password: the current password and the new one. */
export interface PasswordChange {
  current_password: string;
  new_password: string;
}

/** Body of POST /auth/login. */
export interface PasswordLogin {
  username: string;
  password: string;
}

/** New password of a web user, set by an administrator (null: generate one). */
export interface PasswordReset {
  password?: string | null;
}

/** A project requested by an enrollment, waiting for an approval (GET /projects/pending). */
export interface PendingProject {
  id: number;
  project: string;
  existing: boolean;
  requested_by: string | null;
  requested_from: string | null;
  requested_with: string | null;
  created_at: string;
  expires_at: string;
}

/**
 * An approved project (created when new): the requesting user, if any, got the ``reader``
 * role on it.
 */
export interface PendingProjectApproved {
  id: number;
  project: string;
  existing: boolean;
  requested_by: string | null;
  requested_from: string | null;
  requested_with: string | null;
  created_at: string;
  expires_at: string;
  granted_to: string | null;
}

/** What a role allows in the web interface and the REST API. */
export type Permission = "reports.read" | "reports.write" | "findings.triage" | "rules.read" | "rules.manage" | "standards.read" | "standards.manage" | "tokens.manage" | "settings.manage" | "users.manage" | "audit.read" | "projects.create" | "projects.delete" | "projects.autojoin" | "policies.manage";

/** A permission a role may hold, and whether it can be limited to projects. */
export interface PermissionInfo {
  name: Permission;
  scoped: boolean;
}

/**
 * Body of POST /me/tokens: a personal token of the logged-in user, ``api`` (REST API, with
 * the rights of the user), ``mcp`` (MCP agent) or ``ci`` (security-review-ci on a workstation),
 * the last two on the projects the user may read.
 */
export interface PersonalTokenCreate {
  label: string;
  role?: "api" | "mcp" | "ci";
  expires_in_days?: number | null;
}

/** The policy that judged a gate or a scan. */
export interface PolicyRef {
  id: number;
  name: string;
  overridden: boolean;
}

/** What a policy tolerates: an empty policy blocks nothing. */
export interface PolicyRules {
  code?: DimensionRules;
  dependencies?: DimensionRules;
  blocked_categories?: Array<string>;
  blocked_cwes?: Array<string>;
  blocked_rule_ids?: Array<string>;
  fix_min_severity?: Severity | null;
  codebase_review_interval_days?: number | null;
  block_incomplete_scans?: boolean;
}

/**
 * One rule of the policy (or the ``fail_on`` threshold) that the open findings, or the
 * latest code scan, break.
 */
export interface PolicyViolation {
  rule: "fail_on" | "max_open" | "max_age" | "blocked_category" | "blocked_cwe" | "blocked_rule" | "incomplete_scan";
  dimension: "code" | "dependencies" | null;
  severity: Severity | null;
  limit: number | null;
  value: string | null;
  count: number;
  message: string;
}

/** Preferences of a web user in the web interface; body of PUT /me/preferences. */
export interface Preferences {
  theme: "light" | "dark" | "auto";
}

/**
 * The most requests a process or an agent ran at once since the previous heartbeat, by
 * family: code scans, dependency scans, reports and triage, reads (tools, prompts, resources),
 * and the scans sent by security-review-ci (Controller server only).
 */
export interface ProcessingPublic {
  code: number;
  deps: number;
  reports: number;
  reads: number;
  pipeline: number;
}

/** Identity card as a person confirms it, with what no code shows. */
export interface ProfileConfirmation {
  /** What the application does and for whom, in one or two plain sentences, in the report language: no secret, host name nor weakness */
  description?: string | null;
  kinds?: Array<AppKind> | null;
  /** Widest exposure of the application, from its deployment files */
  exposure?: Exposure | null;
  /** Production URLs or domain names, never an example */
  urls?: Array<string> | null;
  authentication?: Array<Authentication> | null;
  sensitive_data?: Array<SensitiveData> | null;
  /** What stands in front of the application */
  protections?: Array<Protection> | null;
  /** Identifier in the software inventory of the company */
  reference?: string | null;
  /** What a compromise or an outage would cost the company */
  business_criticality?: BusinessCriticality | null;
}

/** One known field of the identity card of a project. */
export interface ProfileValue {
  value: string | Array<string>;
  source: "person" | "agent";
  evidence: string | null;
  reported_value: string | Array<string> | null;
}

/**
 * Applications of a project and its pending requests; ``importable``: the caller may import
 * a version, or request an application, now.
 */
export interface ProjectArtifacts {
  importable: boolean;
  sources: Array<ArtifactSource>;
  applications: Array<ArtifactLinkPublic>;
  requests: Array<ArtifactRequestPublic>;
}

/** Whether the autojoin of a project is blocked (PUT /projects/{project}/autojoin). */
export interface ProjectAutojoin {
  project: string;
  autojoin_blocked: boolean;
}

/** Block (true) or allow again (false) the autojoin of a project. */
export interface ProjectAutojoinUpdate {
  blocked: boolean;
}

/** Name of a new project (POST /projects), normalized. */
export interface ProjectCreate {
  project: string;
}

/** What the deletion of a project removed (DELETE /projects/{project}). */
export interface ProjectDeleted {
  project: string;
  reports: number;
  findings: number;
  members_removed: number;
  mappings_changed: Array<string>;
  tokens_revoked: number;
  tokens_changed: number;
}

/** A finding of a project, with the context of its report. */
export interface ProjectFinding {
  /** Short name of the issue */
  title: string;
  /** critical, high, medium, low or info */
  severity: Severity;
  /** Scanner rule or advisory id (example: PY-004, ACME-001, GHSA-xxxx) */
  rule_id: string | null;
  /** code, configuration, dependency, secret, api, infrastructure... */
  category: string;
  /** Example: CWE-89 */
  cwe: string | null;
  /** Example: A03:2021 */
  owasp: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  /** What is wrong and why it matters */
  description: string;
  /** Relevant code excerpt (secrets masked) */
  evidence: string | null;
  /** Versioned engine evidence containing repository-relative taint locations only */
  analysis_evidence: Record<string, unknown> | null;
  /** How to fix it */
  recommendation: string | null;
  id: number;
  report_id: number;
  status: FindingStatus;
  status_changed_at: string | null;
  status_reason: string | null;
  status_approver: string | null;
  status_expires_at: string | null;
  proposed_status: FindingStatus | null;
  proposed_reason: string | null;
  proposed_by: string | null;
  proposed_at: string | null;
  original_severity: Severity | null;
  severity_reason: string | null;
  severity_changed_by: string | null;
  severity_changed_at: string | null;
  superseded_by: number | null;
  first_seen_at: string | null;
  exports: Array<FindingExportPublic>;
  project: string;
  branch: string | null;
  commit_sha: string | null;
  review_type: ReviewType | null;
  report_created_at: string;
}

/**
 * One page of the findings of a project, or of every project in the scope of the caller
 * (``project`` None; ``total`` counts every matching finding).
 */
export interface ProjectFindingPage {
  project: string | null;
  total: number;
  dimension_totals: DimensionTotals;
  findings: Array<ProjectFinding>;
}

/** A project against the security frameworks (GET /projects/{project}/frameworks). */
export interface ProjectFrameworks {
  project: string;
  branch: string | null;
  last_codebase_review_at: string | null;
  last_dependency_scan_at: string | null;
  frameworks: Array<FrameworkSummary>;
  risk: ProjectRisk;
}

/**
 * The summary with what the report given to an auditor lists
 * (GET /projects/{project}/frameworks/report).
 */
export interface ProjectFrameworksReport {
  project: string;
  branch: string | null;
  last_codebase_review_at: string | null;
  last_dependency_scan_at: string | null;
  frameworks: Array<FrameworkSummary>;
  risk: ProjectRisk;
  generated_at: string;
  last_codebase_review_commit: string | null;
  open_findings_by_severity: Record<string, number>;
  accepted_findings_total: number;
  findings: Array<FrameworkReportFinding>;
  checks: Array<StoredChecklistResult>;
}

/** A vulnerable component version used by a project, in its last dependency scan. */
export interface ProjectImpact {
  project: string;
  ecosystem: string;
  package: string;
  version: string;
  file: string;
  recommended_upgrade: string | null;
  branch: string | null;
  report_id: number;
  scanned_at: string;
}

/**
 * A web user who has the project, with its per-project permissions given there (empty
 * when it only has every project) and those it holds on every project (read only here).
 */
export interface ProjectMember {
  user_id: number;
  username: string;
  auth_source: "local" | "oidc";
  permissions: Array<Permission>;
  all_projects_permissions: Array<Permission>;
}

/** A web user given the project, with its per-project permissions there. */
export interface ProjectMemberBinding {
  user_id: number;
  permissions?: Array<Permission>;
}

/** Body of PUT /access/projects/{project}/members: every user who has the project. */
export interface ProjectMembersUpdate {
  members: Array<ProjectMemberBinding>;
}

/**
 * Policy of a project: its own (``assigned``), else the default one, else none, with its
 * rules overridden for this project alone (None: the rules of the policy apply).
 */
export interface ProjectPolicy {
  project: string;
  assigned: boolean;
  policy: SecurityPolicy | null;
  override: PolicyRules | null;
}

/** Rules of the policy of a project overridden for that project alone. */
export interface ProjectPolicyOverride {
  rules: PolicyRules;
}

/** Policy given to a project (None: the default one). */
export interface ProjectPolicyUpdate {
  policy_id?: number | null;
}

/** Open findings of a project across all its reports. */
export interface ProjectPosture {
  project: string;
  reports_total: number;
  open_findings_total: number;
  open_findings_by_severity: Record<string, number>;
  worst_open_severity: Severity | null;
  open_observations: number;
}

/** Identity card of a project (GET and PUT /projects/{project}/profile). */
export interface ProjectProfile {
  project: string;
  fields: Partial<Record<"reference" | "business_criticality" | "description" | "kinds" | "exposure" | "urls" | "authentication" | "sensitive_data" | "protections", ProfileValue>>;
  internet_exposed: boolean;
  to_confirm: boolean;
  missing: Array<"reference" | "business_criticality" | "description" | "kinds" | "exposure" | "urls" | "authentication" | "sensitive_data" | "protections">;
  reported_at: string | null;
  confirmed_at: string | null;
}

/** New name of a project (POST /projects/{project}/rename), normalized. */
export interface ProjectRename {
  name: string;
}

/** What the renaming of a project changed (POST /projects/{project}/rename). */
export interface ProjectRenamed {
  project: string;
  previous_name: string;
  reports: number;
  findings: number;
  tokens_changed: number;
  mappings_changed: Array<string>;
}

/** Estimated risks of an application: neither a risk assessment nor a part of the gate. */
export interface ProjectRisk {
  inherent: RiskLevel | null;
  residual: RiskLevel | null;
  missing: Array<"reference" | "business_criticality" | "description" | "kinds" | "exposure" | "urls" | "authentication" | "sensitive_data" | "protections">;
  serious_findings: number;
  proofs: Array<RiskProof>;
}

/** One project with its open findings. */
export interface ProjectSummary {
  project: string;
  reports_total: number;
  last_report_at: string | null;
  open_findings_total: number;
  open_findings_by_severity: Record<string, number>;
  worst_open_severity: Severity | null;
  open_observations: number;
  autojoin_blocked: boolean;
  codebase_review_due: boolean;
  internet_exposed: boolean;
  profile_to_confirm: boolean;
  gate_passed: boolean;
  gate_blocking_findings: number;
  gate_policy: string | null;
  gate_fail_on: Severity | null;
}

/** Metadata of a token managed in the web interface, never its hash. */
export interface ProjectToken {
  id: string;
  label: string;
  role: Role;
  project: string | null;
  projects: Array<string> | null;
  created_at: string;
  expires_at: string | null;
  expired: boolean;
  rotated_at: string | null;
  grace_until: string | null;
  access_role_id: number | null;
  project_permissions: Array<string>;
  personal: boolean;
}

/** A role-specific token scoped to one or several projects, or to every project. */
export interface ProjectTokenCreate {
  label: string;
  role?: "mcp" | "ci" | "api";
  projects: Array<string> | null;
  expires_in_days?: number | null;
  access_role_id?: number | null;
  project_permissions?: Array<Permission>;
}

/** Body of PUT /project-tokens/{id}/projects. */
export interface ProjectTokenProjects {
  projects: Array<string> | null;
}

/** Body of POST /project-tokens/{id}/rotate. */
export interface ProjectTokenRotation {
  grace_hours?: number;
  expires_in_days?: number | null;
}

/** A token just created or rotated: ``token`` is its secret, returned exactly once. */
export interface ProjectTokenSecret {
  id: string;
  label: string;
  role: Role;
  project: string | null;
  projects: Array<string> | null;
  created_at: string;
  expires_at: string | null;
  expired: boolean;
  rotated_at: string | null;
  grace_until: string | null;
  access_role_id: number | null;
  project_permissions: Array<string>;
  personal: boolean;
  token: string;
}

/** What may lower the inherent risk. */
export type Proof = "code_review" | "dependency_scan" | "no_serious_finding" | "authentication" | "waf";

/** Whether something is proved, else why it is not. */
export type ProofState = "met" | "missing" | "stale" | "incomplete" | "unconfirmed";

/** What stands in front of the application. */
export type Protection = "none" | "waf" | "cdn" | "api_gateway";

/** Proxy actually used and where it comes from. */
export interface ProxyEffective {
  url: string | null;
  no_proxy: string | null;
  source: "web" | "environment" | "none";
}

/** Proxy of the outgoing connections of the controller (passwords replaced by ``***``). */
export interface ProxySettings {
  url: ProxyValue;
  no_proxy: ProxyValue;
  effective: ProxyEffective;
}

/**
 * Body of PUT /settings/proxy: proxy of the outgoing connections of the controller.
 *
 * A field left out is unchanged, ``null`` removes the stored value. A value is refused (422)
 * when its variable is set (HTTPS_PROXY or HTTP_PROXY, NO_PROXY): the variable takes
 * precedence. ``url`` ``""`` connects directly; a password sent back as returned by the API
 * (``***``) keeps the stored one.
 */
export interface ProxyUpdate {
  url?: string | null;
  no_proxy?: string | null;
}

/**
 * A proxy setting: stored in the web interface, variable, and whether the variable is set
 * (it then takes precedence over the stored value).
 */
export interface ProxyValue {
  value: string | null;
  env: string | null;
  env_set: boolean;
}

/** Project-policy response exposed to callers that can read the project. */
export interface PublicProjectPolicy {
  project: string;
  assigned: boolean;
  policy: PublicSecurityPolicy | null;
  override: PolicyRules | null;
}

/** Fields of a policy exposed on the public project-policy route. */
export interface PublicSecurityPolicy {
  id: number;
  name: string;
  description: string;
  is_default: boolean;
  rules: PolicyRules;
}

/** Another report of the same review group (see SecurityReportBase.review_group). */
export interface RelatedReport {
  id: number;
  review_type: ReviewType | null;
  risk_level: Severity;
  created_at: string;
  scan_summary: ScanSummary | null;
}

/** Time to remediate the findings of one severity, in days. */
export interface RemediationTime {
  count: number;
  mean_days: number;
  median_days: number;
}

/**
 * Language of the reports: stored value, variable, whether the variable is set (it then
 * takes precedence over the stored value), effective value.
 */
export interface ReportLanguageSetting {
  value: string | null;
  env: string;
  env_set: boolean;
  effective: string;
}

/**
 * Body of PUT /settings/report-language: "" lets the agent choose, null removes the stored
 * value. Refused (422) when SECREVIEW_REPORT_LANGUAGE is set: the variable takes precedence.
 */
export interface ReportLanguageUpdate {
  value?: string | null;
}

/** One line of the report list. */
export interface ReportSummary {
  report_id: number;
  project: string;
  branch: string | null;
  commit_sha: string | null;
  review_type: ReviewType | null;
  risk_level: Severity;
  reviewer: string | null;
  author: string | null;
  submitted_by: string | null;
  created_at: string;
  findings_total: number;
  findings_open: number;
  summary: string;
}

/** What the reviews of the project say about one requirement. */
export type RequirementStatus = "findings" | "reviewed" | "partial" | "not_assessed" | "manual";

/** Coverage of a review, checked against the active checklists and rules. */
export interface ReviewCoverage {
  checklist_by_outcome: Record<string, number>;
  not_covered: Array<string>;
  scan_rules: number;
  files_reviewed: number;
}

/**
 * A whole review sent by ``security-review-ci report``, for an agent that cannot call the
 * MCP tool save_security_report (an Agent Skill, see clients.skill_bundle): the same fields,
 * bounded the same way (texts by SECREVIEW_MAX_CONTENT_CHARS, findings by
 * SECREVIEW_MAX_FINDINGS_PER_REPORT, both checked by services.save_report).
 */
export interface ReviewReportRequest {
  project: string;
  summary: string;
  findings?: Array<FindingCreate>;
  repository?: string | null;
  branch?: string | null;
  commit_sha?: string | null;
  reviewer?: string | null;
  scope?: string | null;
  risk_level?: Severity | null;
  review_type?: "security-review" | "api-security-review" | "configuration-review" | "dependency-review" | "codebase-review" | "other";
  author?: string | null;
  checklist_results?: Array<ChecklistResult>;
  scan_rules?: Array<string>;
  files_reviewed?: Array<string> | null;
}

/**
 * Report stored by ``security-review-ci report``, with its coverage and the warnings
 * (unknown checklist items or rules, which are not stored).
 */
export interface ReviewReportSaved {
  report_id: number;
  project: string;
  review_type: ReviewType | null;
  author: string | null;
  risk_level: Severity;
  findings_count: number;
  findings_by_severity: Record<string, number>;
  recurring_findings: number;
  carried_decisions: number;
  dismissed_findings: number;
  kept_severities: number;
  coverage: ReviewCoverage | null;
  warnings: Array<string>;
}

/** Kind of review that produced a report (the MCP prompt or the CLI command). */
export type ReviewType = "security-review" | "api-security-review" | "configuration-review" | "dependency-review" | "codebase-review" | "scan-codebase" | "dependency-scan" | "other";

/** A deleted OIDC user: a login never creates it again until the revocation is lifted. */
export interface RevokedUser {
  username: string;
  revoked_at: string | null;
  revoked_by: string | null;
}

/**
 * An accepted risk: the finding, the context of its report, whether the acceptance has
 * expired (the finding counts as open again) or expires soon, and its number of comments.
 */
export interface RiskAcceptance {
  /** Short name of the issue */
  title: string;
  /** critical, high, medium, low or info */
  severity: Severity;
  /** Scanner rule or advisory id (example: PY-004, ACME-001, GHSA-xxxx) */
  rule_id: string | null;
  /** code, configuration, dependency, secret, api, infrastructure... */
  category: string;
  /** Example: CWE-89 */
  cwe: string | null;
  /** Example: A03:2021 */
  owasp: string | null;
  file_path: string | null;
  line_start: number | null;
  line_end: number | null;
  /** What is wrong and why it matters */
  description: string;
  /** Relevant code excerpt (secrets masked) */
  evidence: string | null;
  /** Versioned engine evidence containing repository-relative taint locations only */
  analysis_evidence: Record<string, unknown> | null;
  /** How to fix it */
  recommendation: string | null;
  id: number;
  report_id: number;
  status: FindingStatus;
  status_changed_at: string | null;
  status_reason: string | null;
  status_approver: string | null;
  status_expires_at: string | null;
  proposed_status: FindingStatus | null;
  proposed_reason: string | null;
  proposed_by: string | null;
  proposed_at: string | null;
  original_severity: Severity | null;
  severity_reason: string | null;
  severity_changed_by: string | null;
  severity_changed_at: string | null;
  superseded_by: number | null;
  first_seen_at: string | null;
  exports: Array<FindingExportPublic>;
  project: string;
  branch: string | null;
  commit_sha: string | null;
  review_type: ReviewType | null;
  report_created_at: string;
  expired: boolean;
  expiring_soon: boolean;
  comments_total: number;
}

/**
 * One page of the accepted risks of a project, or of every project in the scope of the
 * caller (``project`` None; ``total`` counts every matching acceptance).
 */
export interface RiskAcceptancePage {
  project: string | null;
  total: number;
  acceptances: Array<RiskAcceptance>;
}

/** Level of a risk, from the lowest. */
export type RiskLevel = "low" | "moderate" | "high" | "critical";

/** Something that may lower the inherent risk of an application. */
export interface RiskProof {
  id: Proof;
  state: ProofState;
}

/**
 * What a bearer credential may do.
 *
 * Tokens (TOKEN_ROLES): ``mcp`` (default) only reaches the MCP endpoint; ``admin`` reaches
 * both MCP and the web API; ``api`` only reaches the web API (Swagger, scripts), with the
 * permissions of its owner (personal token) or of its role (role token, see token_store);
 * ``ci`` (always restricted to projects) only reaches the pipeline
 * routes of the web API (gate, SARIF, trend, and the code and dependency scans, which store
 * reports); ``metrics`` (never restricted to projects) only reaches the Prometheus endpoint of
 * the controller.
 *
 * ``user`` is never the role of a token: it marks a web session, whose rights are the
 * permissions of its roles (see access_control.user_grants), checked by each route.
 * ``engine`` is never the role of a stored token either: it marks the OAuth access token of an
 * enrolled scan engine (see auth.engine_clients), which only reaches ENGINE_API_PREFIX.
 * ``ide`` is never the role of a stored token: it marks the OAuth access token of an editor
 * (scope ``ide``, see auth.oauth_server), which only reaches IDE_PREFIX.
 */
export type Role = "mcp" | "api" | "user" | "admin" | "ci" | "metrics" | "engine" | "ide";

/** A custom role: a name and the permissions it holds. */
export interface RoleWrite {
  name: string;
  description?: string;
  permissions: Array<Permission>;
}

/** The stored rules and the diagnostics of the active registry. */
export interface RuleCatalog {
  rules: Array<StoredRule>;
  load_errors: Array<string>;
}

/** Content of the OpenGrep rules asked for (a rule deleted meanwhile is missing). */
export interface RuleContents {
  rules: Record<string, string>;
}

/** Enabled state of a custom scan rule. */
export interface RuleEnabledUpdate {
  enabled: boolean;
}

/** OpenGrep rules an engine asks for. */
export interface RuleFetch {
  ids: Array<string>;
}

/** SHA-256 of each OpenGrep rule of the controller, by rule id. */
export interface RuleManifest {
  rules: Record<string, string>;
}

/** Outcome of a rule pack import and the diagnostics of the reloaded registry. */
export interface RulePackImport {
  files: Array<string>;
  rules: number;
  checklist_items: number;
  disabled_rules: number;
  replaced: boolean;
  loaded_rules: number;
  loaded_checklist_items: number;
  load_errors: Array<string>;
}

/** State of an OpenGrep rule proposed by an agent (see rules.opengrep_proposals). */
export type RuleProposalStatus = "pending" | "approved" | "rejected";

/** Summary returned after a rule change or a reload. */
export interface RuleReload {
  loaded_rules: number;
  load_errors: Array<string>;
}

/** OpenGrep rule an agent is about to propose, with its test code (propose_opengrep_rule). */
export interface RuleTestRequest {
  rule_id: string;
  content: string;
  test_code: string;
}

/** Outcome of the test of a proposed rule; ``detail`` names lines, never the code. */
export interface RuleTestResult {
  status: "passed" | "failed" | "untested";
  detail: string;
}

/** A custom scan rule sent to the web API. */
export interface RuleWrite {
  id: string;
  title: string;
  severity: Severity;
  cwe?: string;
  languages: Array<string>;
  pattern: string;
  advice?: string;
  ignore_case?: boolean;
}

/** Report stored by a scan. */
export interface SavedReport {
  report_id: number;
  project: string;
  review_type: ReviewType | null;
  author: string | null;
  risk_level: Severity;
  findings_count: number;
  findings_by_severity: Record<string, number>;
  recurring_findings: number;
  carried_decisions: number;
  dismissed_findings: number;
}

/**
 * Lines of the single file an agent scans with scan_code (0: never first): stored value,
 * variable, whether it is set (it then takes precedence), effective value.
 */
export interface ScanCodeMaxLinesSetting {
  value: number | null;
  env: number;
  env_set: boolean;
  effective: number;
}

/**
 * Body of PUT /scan-engines/fallback: what the controller does when no scan engine scanned
 * the files. Refused (422) while SECREVIEW_SCAN_ENGINE_FALLBACK is set.
 */
export interface ScanEngineFallbackUpdate {
  fallback: "refuse" | "local";
}

/** The enrolled scan engines and how the controller uses them. */
export interface ScanEngineList {
  enabled: boolean;
  fallback: "refuse" | "local";
  fallback_locked: boolean;
  networks: Array<string>;
  access_token_minutes: number;
  retention_days: number;
  controllers: Array<ServerInstancePublic>;
  mcp_servers: Array<ServerInstancePublic>;
  engines: Array<ScanEnginePublic>;
}

/** A scan engine enrolled with the controller (never its secret nor its token). */
export interface ScanEnginePublic {
  id: string;
  name: string;
  version: string;
  address: string | null;
  url: string;
  active: boolean;
  free_codebase_slots: number;
  free_fragment_slots: number;
  codebase_slots: number;
  fragment_slots: number;
  codebase_scans: number;
  fragment_scans: number;
  scanned_files: number;
  processing_files: number;
  processing_codebase_scans: number;
  processing_fragment_scans: number;
  failed_scans: number;
  busy_refusals: number;
  enrolled_at: string;
  last_seen_at: string;
  heartbeat_at: string | null;
}

/**
 * A file sent for a scan: its path relative to the scanned directory (a label, never read
 * on the controller) and its content.
 */
export interface ScanFile {
  path: string;
  content: string;
}

/** A place in the queue of the code scans. */
export interface ScanQueuePlace {
  place: string;
  ready: boolean;
  position: number;
  retry_after: number;
}

/** A place in the queue of the code scans, asked for before sending the files. */
export interface ScanQueueRequest {
  project: string;
  place?: string | null;
}

/**
 * Counts of the files of a code or dependency scan, stored with its report so that the
 * reports linked to it show them without reading its list of files.
 */
export interface ScanSummary {
  /** Files scanned */
  files: number;
  /** Files with leads or findings */
  with_matches: number;
  /** Files not scanned (code scan) */
  skipped: number;
  /** Files whose vulnerability check did not run (dependency scan) */
  unchecked: number;
  /** Scanned tree checked to be exactly the commit of the report */
  exact: boolean | null;
  /** Exclusion globs of the scan */
  excludes: Array<string> | null;
  /** Rules OpenGrep gave up for lack of memory or time (code scan; None: none, or not known) */
  incomplete_rules: Array<IncompleteRule> | null;
}

/** Project of a codebase scan started by the MCP tool scan_codebase. */
export interface ScanTicketRequest {
  project: string;
  scope?: "all" | "code" | "deps";
}

/** Single-use ticket of a codebase scan (shown once), and where security-review-ci sends it. */
export interface ScanTicketResult {
  ticket: string;
  project: string;
  expires_at: string;
  review_group: string;
  controller_url: string | null;
  client_download: boolean;
}

/**
 * A file of a scan report: a source file of a code scan (language, lines, matches) or not
 * scanned (reason), or a manifest of a dependency scan (ecosystem, components, matches and
 * whether the vulnerability check ran).
 */
export interface ScannedFile {
  path: string;
  language: string | null;
  lines: number | null;
  matches: number;
  /** Why the file was not scanned */
  reason: string | null;
  ecosystem: string | null;
  components: number | null;
  /** performed, or why the vulnerability check did not run */
  vulnerability_check: string | null;
}

/** A security policy, with the projects it judges. */
export interface SecurityPolicy {
  id: number;
  name: string;
  description: string;
  is_default: boolean;
  rules: PolicyRules;
  unblocked: Array<UnblockedSeverity>;
  projects: Array<string>;
  created_at: string;
  created_by: string | null;
  updated_at: string;
  updated_by: string | null;
}

/** Creation or replacement of a security policy. */
export interface SecurityPolicyWrite {
  name: string;
  description?: string;
  is_default?: boolean;
  rules?: PolicyRules;
}

/** Report as returned to the host (with its findings). */
export interface SecurityReportPublic {
  project: string;
  repository: string | null;
  branch: string | null;
  commit_sha: string | null;
  /** Agent or person */
  reviewer: string | null;
  /** Username of the developer whose work was reviewed (git user, login name) */
  author: string | null;
  /** What was reviewed (files, MR, diff...) */
  scope: string | null;
  /** Kind of review: the prompt used (security-review...) or the CLI scan */
  review_type: ReviewType | null;
  /** Executive summary of the review */
  summary: string;
  review_group: string | null;
  id: number;
  risk_level: Severity;
  created_at: string;
  submitted_by: string | null;
  duration_ms: number | null;
  checklist_results: Array<StoredChecklistResult>;
  scan_rules: Array<string>;
  scanned_files: Array<ScannedFile>;
  scan_summary: ScanSummary | null;
  files_reviewed: Array<string>;
  unreviewed_leads: Array<UnreviewedLead>;
  related_reports: Array<RelatedReport>;
  findings: Array<FindingPublic>;
}

/** Urgent vulnerabilities of the running version that the latest release fixes. */
export interface SecurityUpdate {
  severity: "critical" | "high";
  advisory_url: string;
}

/** Sensitive data the application handles. */
export type SensitiveData = "none" | "personal" | "payment" | "health";

/** A Controller or MCP server process whose heartbeat is recent. */
export interface ServerInstancePublic {
  id: string;
  name: string;
  version: string;
  started_at: string;
  heartbeat_at: string;
  delegated: boolean;
  processing_fragments: number;
  processing: ProcessingPublic;
  scans: ControllerScansPublic;
  agents: Array<AgentActivityPublic>;
}

/** Finding severity, ordered from the most to the least critical. */
export type Severity = "critical" | "high" | "medium" | "low" | "info";

/** Most open findings tolerated for each severity (None: no limit, 0: none). */
export interface SeverityCounts {
  critical?: number | null;
  high?: number | null;
  medium?: number | null;
  low?: number | null;
  info?: number | null;
}

/** Most days a finding of each severity may stay open (None: no deadline). */
export interface SeverityDays {
  critical?: number | null;
  high?: number | null;
  medium?: number | null;
  low?: number | null;
  info?: number | null;
}

/** A file that was not scanned, with the reason. */
export interface SkippedFile {
  file: string;
  reason: string;
}

/** A development standard with its Markdown content. */
export interface Standard {
  slug: string;
  title: string;
  description: string;
  technologies: Array<string>;
  file_patterns: Array<string>;
  enabled: boolean;
  content_chars: number;
  updated_at: string;
  updated_by: string | null;
  content: string;
  created_at: string;
}

/** The development standards, disabled ones included. */
export interface StandardCatalog {
  standards: Array<StandardSummary>;
}

/** Outcome of a development standards import: slugs created and replaced. */
export interface StandardPackImport {
  file: string;
  created: Array<string>;
  updated: Array<string>;
}

/** A development standard without its content. */
export interface StandardSummary {
  slug: string;
  title: string;
  description: string;
  technologies: Array<string>;
  file_patterns: Array<string>;
  enabled: boolean;
  content_chars: number;
  updated_at: string;
  updated_by: string | null;
}

/** A development standard sent to the web API (validated again by standards.normalize). */
export interface StandardWrite {
  slug: string;
  title: string;
  description?: string;
  technologies?: Array<string>;
  file_patterns?: Array<string>;
  content: string;
  enabled?: boolean;
}

/** A checklist item stored in the database. */
export interface StoredChecklistItem {
  domain: string;
  id: string;
  title: string;
  what_to_look_for: string;
  cwe: string;
  origin: "builtin" | "custom";
  modified: boolean;
}

/** A checklist result as stored: the server adds the item title and domain at save time. */
export interface StoredChecklistResult {
  /** Checklist item id (PY-01...) */
  item_id: string;
  /** ok, issue, not_applicable or not_verifiable */
  outcome: ChecklistOutcome;
  title: string;
  domain: string;
}

/** A scan rule stored in the database (default or custom). */
export interface StoredRule {
  id: string;
  title: string;
  severity: Severity;
  cwe: string;
  languages: Array<string>;
  pattern: string;
  advice: string;
  ignore_case: boolean;
  origin: "builtin" | "custom";
  modified: boolean;
  enabled: boolean;
  updated_at: string;
}

/** Syslog server actually used and where it comes from. */
export interface SyslogEffective {
  address: string | null;
  facility: string;
  source: "web" | "environment" | "none";
}

/**
 * A syslog setting: stored in the web interface, variable, and whether the variable is set
 * (it then takes precedence and the stored value is ignored).
 */
export interface SyslogValue {
  value: string | null;
  env: string | null;
  env_set: boolean;
}

/** A role an api token may hold (GET /project-tokens/roles). */
export interface TokenRoleChoice {
  id: number;
  name: string;
  permissions: Array<Permission>;
}

/** Evolution of the security posture of a project (see trends.get_trend). */
export interface Trend {
  project: string;
  window_days: number;
  granularity: "day" | "week" | "month";
  generated_at: string;
  direction: "improving" | "worsening" | "stable" | "insufficient_data";
  summary: TrendSummary;
  periods: Array<TrendPeriod>;
  notes: Array<string>;
  risk_score_weights: Record<string, number>;
}

/** One period of the trend of a project. */
export interface TrendPeriod {
  period: string;
  reports: number;
  worst_report_risk: Severity | null;
  new: Record<string, number>;
  new_total: number;
  fixed_total: number;
  dismissed_total: number;
  open_at_end: Record<string, number>;
  open_total: number;
  risk_score: number;
}

/** Totals of the trend window and the backlog open now. */
export interface TrendSummary {
  reports_total: number;
  reports_in_window: number;
  new_findings: number;
  fixed_findings: number;
  dismissed_findings: number;
  open_now: Record<string, number>;
  open_now_total: number;
  risk_score_now: number;
  oldest_open_days: Record<string, number>;
  top_open_cwes: Array<CweCount>;
  mttr_days: Record<string, RemediationTime>;
}

/** A severity of a dimension that never fails the gate of the policy (a warning). */
export interface UnblockedSeverity {
  dimension: "code" | "dependencies";
  severity: "critical" | "high";
}

/**
 * What a branch filter does with the reports stored without a branch (a dependency scan
 * or an older report): left out, added to the reports of the branch, or kept alone.
 */
export type UnbranchedReports = "exclude" | "include" | "only";

/** An application linked to no project, and the name suggested for its project. */
export interface UnlinkedApplication {
  application: string;
  latest: string;
  delivered_at: string;
  path: string;
  suggested_project: string;
}

/** Applications linked to no project; ``truncated``: more exist than returned. */
export interface UnlinkedApplications {
  applications: Array<UnlinkedApplication>;
  truncated: boolean;
}

/** A file with leads of the code scan of a review that the agent did not declare it read. */
export interface UnreviewedLead {
  path: string;
  matches: number;
}

/** Latest release on GitHub against the running version (SECREVIEW_UPDATE_CHECK_ENABLED). */
export interface UpdateStatus {
  enabled: boolean;
  current: string;
  latest: string | null;
  update_available: boolean;
  release_url: string | null;
  security_update: SecurityUpdate | null;
  checked_at: string | null;
  error: "unreachable" | "invalid" | null;
}

/**
 * What the mapping of a value of the roles claim of an OIDC user (last login) gives: roles,
 * per-project permissions on every project, projects with their permissions.
 */
export interface UserOidcAccess {
  claim: string;
  roles: Array<string>;
  all_projects_permissions: Array<Permission>;
  projects: Array<UserProjectItem>;
  kept_since?: string | null;
}

/** A known project given to a web user, with its per-project permissions there. */
export interface UserProjectBinding {
  project: string;
  permissions?: Array<Permission>;
}

/** A project of a web user, with its per-project permissions there. */
export interface UserProjectItem {
  project: string;
  permissions: Array<Permission>;
}

/** A role of a web user. */
export interface UserRoleRef {
  role_id: number;
  name: string;
}

export interface ValidationError {
  loc: Array<string | number>;
  msg: string;
  type: string;
  input?: unknown;
  ctx?: Record<string, unknown>;
}

/** An advisory of the database and the projects it affects. */
export interface Vulnerability {
  advisory_id: string;
  aliases: Array<string>;
  summary: string;
  severity: Severity;
  severity_known: boolean;
  cvss_score: number | null;
  exploited_since: string | null;
  epss: number | null;
  published: string | null;
  modified: string | null;
  packages: Array<AdvisoryPackage>;
  packages_total: number;
  projects_affected: number;
  impacts: Array<ProjectImpact>;
  impacts_total: number;
}

/** Advisories found, among the projects the caller reads. */
export interface VulnerabilityPage {
  projects_checked: number;
  projects_unchecked: Array<string>;
  last_imported_at: string | null;
  stale: boolean;
  total: number;
  advisories: Array<Vulnerability>;
}

/**
 * The component of a finding of a dependency scan, with what the vulnerability database
 * says of its advisory.
 */
export interface VulnerableComponent {
  package: string | null;
  version: string | null;
  ecosystem: string | null;
  advisory_id: string;
  cves: Array<string>;
  cvss_score: number | null;
  fixed_version: string | null;
}

/** A vulnerable package version used by the projects. */
export interface VulnerablePackage {
  ecosystem: string;
  name: string;
  version: string;
  severity: Severity;
  exploited_since: string | null;
  epss: number | null;
  upgrade: string | null;
  unresolved: number;
  advisories: Array<PackageAdvisory>;
  advisories_total: number;
  projects_affected: number;
  uses: Array<PackageUse>;
  uses_total: number;
}

/** Vulnerable package versions, among the projects the caller reads. */
export interface VulnerablePackagePage {
  projects_checked: number;
  projects_unchecked: Array<string>;
  last_imported_at: string | null;
  stale: boolean;
  total: number;
  packages: Array<VulnerablePackage>;
}

/**
 * WAF recommendations of a project (GET /projects/{project}/waf); the lists are empty
 * unless ``status`` is ``recommended``.
 */
export interface WafRecommendations {
  project: string;
  status: "recommended" | "not_exposed" | "no_http" | "unknown";
  paranoia_level: number | null;
  crs_families: Array<CrsFamily>;
  unfiltered_findings: number;
  measures: Array<Measure>;
}

/** A web user, local or OIDC; never its password hash nor its subject. */
export interface WebUser {
  id: number;
  username: string;
  auth_source: "local" | "oidc";
  roles: Array<UserRoleRef>;
  all_projects_permissions: Array<Permission>;
  projects: Array<UserProjectItem>;
  oidc: Array<UserOidcAccess>;
  permissions: Record<string, Array<string> | null>;
  sso_linked: boolean;
  created_at: string | null;
  updated_at: string | null;
  password_changed_at: string | null;
  must_change_password: boolean;
  last_login_at: string | null;
  created_by: string | null;
}

/**
 * A web user with its roles, its per-project permissions on every project and its projects
 * with their permissions, the only source of its permissions. A local one without
 * ``password`` gets a random one, returned once; an OIDC one (``auth_source="oidc"``) has no
 * password and also gets those of its OIDC mappings at each login.
 */
export interface WebUserCreate {
  username: string;
  auth_source?: "local" | "oidc";
  password?: string | null;
  role_ids?: Array<number>;
  all_projects_permissions?: Array<Permission>;
  projects?: Array<UserProjectBinding>;
}

/**
 * Roles and projects an administrator gives to a web user (those of its OIDC mappings are
 * kept); a missing field is left unchanged.
 */
export interface WebUserUpdate {
  role_ids?: Array<number> | null;
  all_projects_permissions?: Array<Permission> | null;
  projects?: Array<UserProjectBinding> | null;
}

/** A web user just created or reset: ``password`` is set when it was generated (once). */
export interface WebUserWithPassword {
  id: number;
  username: string;
  auth_source: "local" | "oidc";
  roles: Array<UserRoleRef>;
  all_projects_permissions: Array<Permission>;
  projects: Array<UserProjectItem>;
  oidc: Array<UserOidcAccess>;
  permissions: Record<string, Array<string> | null>;
  sso_linked: boolean;
  created_at: string | null;
  updated_at: string | null;
  password_changed_at: string | null;
  must_change_password?: boolean;
  last_login_at: string | null;
  created_by: string | null;
  password?: string | null;
}
