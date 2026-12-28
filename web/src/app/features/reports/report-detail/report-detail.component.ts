import { DatePipe, JsonPipe, NgTemplateOutlet } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import {
  Component,
  afterRenderEffect,
  computed,
  inject,
  input,
  linkedSignal,
  signal,
  WritableSignal,
} from '@angular/core';
import { rxResource, toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { catchError, firstValueFrom, of, throwError } from 'rxjs';
import {
  CHECKLIST_OUTCOME_META,
  REVIEW_TYPE_META,
  SEVERITY_META,
  STATUS_FILTER_META,
} from '../../../core/constants/labels';
import {
  CHECKLIST_OUTCOMES,
  FINDING_STATUS_FILTERS,
  FindingStatusFilter,
  statusFilterOf,
  Finding,
  FindingStatus,
  PROMPT_REVIEW_TYPES,
  SEVERITIES,
  SEVERITY_RANK,
  Severity,
  ConnectorKind,
  NewCodeClassification,
} from '../../../core/models/api.models';
import { I18nService, Message } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { AuthService } from '../../../core/services/auth.service';
import { ExportService, kindsByProject, systemNames } from '../../../core/services/export.service';
import { TriageChange, TriageService } from '../../../core/services/triage.service';
import { ApiService, saveBlob } from '../../../core/services/api.service';
import { FindingCardComponent } from '../../../shared/components/finding-card/finding-card.component';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';
import {
  TableControlMultiFilter,
  TableControlMultiFilterChange,
  TableControlsComponent,
  knownValues,
  matchesFilter,
} from '../../../shared/components/table-controls/table-controls.component';
import { formatDuration } from '../../../shared/utils/duration';
import { PackageGroup, groupByPackage } from '../../../shared/utils/package-groups';

/** One report: metadata, summary and findings, with triage for triagers. */
@Component({
  selector: 'app-report-detail',
  imports: [
    RouterLink,
    DatePipe,
    JsonPipe,
    FindingCardComponent,
    NgTemplateOutlet,
    SeverityBadgeComponent,
    TableControlsComponent,
    TranslatePipe,
  ],
  templateUrl: './report-detail.component.html',
  styleUrl: './report-detail.component.css',
})
export class ReportDetailComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  readonly auth = inject(AuthService);
  readonly triage = inject(TriageService);
  readonly exports = inject(ExportService);

  /** Route parameter :id */
  readonly id = input.required<string>();

  readonly reviewTypeMeta = REVIEW_TYPE_META;
  readonly outcomeMeta = CHECKLIST_OUTCOME_META;

  readonly reportId = computed(() => Number.parseInt(this.id(), 10));

  readonly report = rxResource({
    params: () => ({ id: this.reportId() }),
    stream: ({ params }) => this.api.report(params.id),
  });

  /** Duration of the review or scan; null when unknown (older reports). */
  readonly duration = computed(() => {
    const elapsed = this.report.value()?.duration_ms;
    return elapsed == null ? null : formatDuration(elapsed);
  });

  /** New Code is contextual to this report's exact branch and commit, never to the finding globally. */
  readonly newCodeEvaluation = rxResource({
    params: () => {
      const report = this.report.value();
      return {
        project: report?.project ?? '',
        branch: report?.branch ?? '',
        headCommit: report?.commit_sha ?? '',
      };
    },
    stream: ({ params }) =>
      params.project && params.branch && params.headCommit
        ? this.api.newCodeEvaluation(params.project, params.branch, params.headCommit).pipe(
            // No saved New Code evaluation exists yet for this branch and commit.
            catchError((error: HttpErrorResponse) =>
              error.status === 404 ? of(null) : throwError(() => error),
            ),
          )
        : of(null),
  });

  /** The optional endpoint may be unavailable or fail; neither case should break report filters. */
  readonly newCodeData = computed(() =>
    this.newCodeEvaluation.hasValue() ? this.newCodeEvaluation.value() : null,
  );

  readonly newCodeClassifications = computed(
    () =>
      new Map((this.newCodeData()?.classifications ?? []).map((item) => [item.finding_id, item])),
  );
  readonly newCodeFilter = signal<NewCodeClassification[]>([]);

  classificationOf(findingId: number) {
    return this.newCodeClassifications().get(findingId);
  }

  classificationLabel(classification: NewCodeClassification): Message {
    return {
      key:
        classification === 'new'
          ? 'report.newCode.new'
          : classification === 'existing'
            ? 'report.newCode.existing'
            : 'report.newCode.indeterminate',
    };
  }

  newCodeBadgeClass(classification: NewCodeClassification): string {
    return classification === 'new'
      ? 'text-bg-danger'
      : classification === 'existing'
        ? 'text-bg-secondary'
        : 'text-bg-warning';
  }

  /** Names of the connectors, to label the exports. */
  readonly systems = rxResource({ stream: () => this.api.connectorSystems() });
  readonly systemNames = computed(() => systemNames(this.systems.value() ?? []));

  /** Systems the user may send findings to, by project (none without findings.triage). */
  readonly destinations = rxResource({
    params: () => ({ triage: this.auth.canTriage() }),
    stream: ({ params }) => (params.triage ? this.api.connectorDestinations() : of([])),
  });

  /** Systems the findings of this report may be sent to. */
  readonly exportKinds = computed<readonly ConnectorKind[]>(() => {
    const project = this.report.value()?.project;
    const destinations = this.destinations.value() ?? [];
    return project ? (kindsByProject(destinations).get(project) ?? []) : [];
  });

  /** Local copy of the findings, updated in place after a triage decision. */
  readonly findings = linkedSignal<Finding[]>(() => this.report.value()?.findings ?? []);

  /** Query parameter ?search= (set by the search of the top bar: ``text #report:<id>``). */
  readonly search = input<string>();
  /** Text searched in the findings of the report (title, rule, CWE, file, description...). */
  readonly searchInput = linkedSignal(() => this.search() ?? '');

  readonly severityFilter = signal<Severity[]>([]);
  readonly statusFilter = signal<FindingStatusFilter[]>([]);

  /** Filters of the findings of the report (ids report-findings-filter-severity and -status). */
  readonly filters = computed<TableControlMultiFilter[]>(() => [
    {
      key: 'severity',
      label: this.i18n.translate('report.filterSeverity'),
      allLabel: this.i18n.translate('report.allSeverities'),
      values: this.severityFilter(),
      options: SEVERITIES.map((severity) => ({
        value: severity,
        label: this.i18n.translate(SEVERITY_META[severity].label),
      })),
    },
    {
      key: 'status',
      label: this.i18n.translate('report.filterStatus'),
      allLabel: this.i18n.translate('report.allStatuses'),
      values: this.statusFilter(),
      options: FINDING_STATUS_FILTERS.map((status) => ({
        value: status,
        label: this.i18n.translate(STATUS_FILTER_META[status].label),
      })),
    },
    ...(this.newCodeData()
      ? [
          {
            key: 'newCode',
            label: this.i18n.translate('report.newCode.filter'),
            allLabel: this.i18n.translate('report.newCode.all'),
            values: this.newCodeFilter(),
            options: (['new', 'existing', 'indeterminate'] as const).map((classification) => ({
              value: classification,
              label: this.i18n.translate(`report.newCode.${classification}`),
            })),
          },
        ]
      : []),
  ]);

  /** Last triage error. */
  readonly triageError = signal<Message | null>(null);

  readonly notFound = computed(() => {
    const error = this.report.error();
    return error instanceof HttpErrorResponse && error.status === 404;
  });

  readonly visibleFindings = computed(() =>
    this.findings()
      .filter((f) => matchesFilter(this.severityFilter(), f.severity))
      .filter((f) => matchesFilter(this.statusFilter(), statusFilterOf(f)))
      .filter((f) => {
        const selected = this.newCodeFilter();
        const classification = this.newCodeClassifications().get(f.id)?.classification;
        return !selected.length || (!!classification && selected.includes(classification));
      })
      .filter((f) => matches(f, this.searchInput()))
      .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.id - b.id),
  );

  /** Visible findings, the advisories of one vulnerable package gathered in a group. */
  readonly entries = computed(() => groupByPackage(this.visibleFindings()));

  /** A group opens by itself when a link points to one of its findings. */
  containsTarget(group: PackageGroup<Finding>): boolean {
    const id = this.targetId();
    return id !== null && group.findings.some((f) => f.id === id);
  }

  /** Declared coverage: checklist items by outcome (attention first) and the scan leads. */
  readonly coverage = computed(() => {
    const data = this.report.value();
    if (!data) {
      return null;
    }
    const items = [...data.checklist_results].sort(
      (a, b) =>
        CHECKLIST_OUTCOMES.indexOf(a.outcome) - CHECKLIST_OUTCOMES.indexOf(b.outcome) ||
        a.item_id.localeCompare(b.item_id),
    );
    const counts = CHECKLIST_OUTCOMES.map((outcome) => ({
      outcome,
      count: items.filter((r) => r.outcome === outcome).length,
    })).filter((entry) => entry.count > 0);
    const cited = new Set(data.findings.map((f) => f.rule_id?.trim().toUpperCase()));
    const leads = data.scan_rules.map((rule) => ({ rule, dismissed: !cited.has(rule) }));
    // Scans of the same codebase review (their counts), the files the agent read and the
    // files with leads it did not read
    const scans = data.related_reports.filter((r) => r.scan_summary);
    const filesReviewed = data.files_reviewed;
    const unreviewed = data.unreviewed_leads;
    const declared = items.length > 0 || leads.length > 0 || filesReviewed.length > 0;
    const expected = !!data.review_type && PROMPT_REVIEW_TYPES.includes(data.review_type);
    return declared || expected
      ? { items, counts, leads, declared, scans, filesReviewed, unreviewed }
      : null;
  });
  /** The rows of the files read and of the unread leads are only rendered once opened. */
  readonly filesReviewedOpen = signal(false);
  readonly unreviewedOpen = signal(false);

  /** Follow the open state of a ``details`` whose rows are rendered lazily. */
  onDetailsToggle(event: Event, opened: WritableSignal<boolean>): void {
    opened.set((event.target as HTMLDetailsElement).open);
  }

  /** Files of a code or dependency scan, with their counts. */
  readonly scannedFiles = computed(() => {
    const files = this.report.value()?.scanned_files ?? [];
    if (!files.length) {
      return null;
    }
    const skipped = files.filter((f) => f.reason).length;
    const withLeads = files.filter((f) => (f.matches ?? 0) > 0).length;
    // A dependency scan lists manifests: ecosystem and components instead of language and lines
    const dependencies = files.some((f) => f.components != null);
    const unchecked = files.filter(
      (f) => f.vulnerability_check && f.vulnerability_check !== 'performed',
    ).length;
    // "rule ×2, other ×1": the rules OpenGrep gave up, '' for a complete scan
    const incompleteRules = (this.report.value()?.scan_summary?.incomplete_rules ?? [])
      .map((rule) => `${rule.rule_id || '?'} ×${rule.count}`)
      .join(', ');
    return {
      files,
      scanned: files.length - skipped,
      skipped,
      withLeads,
      dependencies,
      unchecked,
      incompleteRules,
    };
  });
  /** The rows of the scanned files are only rendered once their section is opened. */
  readonly scannedFilesOpen = signal(false);

  /** Open risks of the report (the unread observations are not open findings). */
  readonly openCount = computed(
    () => this.findings().filter((f) => statusFilterOf(f) === 'open').length,
  );

  /** Finding a link points to, from the URL fragment ``#finding-<id>``. */
  private readonly fragment = toSignal(inject(ActivatedRoute).fragment);
  readonly targetId = computed(() => {
    const match = /^finding-(\d+)$/.exec(this.fragment() ?? '');
    return match ? Number(match[1]) : null;
  });
  /** Finding already scrolled to: a later triage update does not move the page again. */
  private scrolledTo: number | null = null;

  constructor() {
    // The findings arrive after the navigation: scroll once their card is rendered
    afterRenderEffect(() => {
      const id = this.targetId();
      if (
        id === null ||
        id === this.scrolledTo ||
        !this.visibleFindings().some((f) => f.id === id)
      ) {
        return;
      }
      const card = document.getElementById(`finding-${id}`);
      if (card) {
        card.scrollIntoView({ block: 'start' });
        this.scrolledTo = id;
      }
    });
  }

  onFilter({ key, values }: TableControlMultiFilterChange): void {
    if (key === 'severity') {
      this.severityFilter.set(knownValues(values, SEVERITIES));
    } else if (key === 'status') {
      this.statusFilter.set(knownValues(values, FINDING_STATUS_FILTERS));
    } else if (key === 'newCode') {
      this.newCodeFilter.set(knownValues(values, ['new', 'existing', 'indeterminate'] as const));
    }
  }

  /** Save the triage decision of a finding card (``null``: reject the agent proposal). */
  async decide(finding: Finding, decision: TriageChange | null): Promise<void> {
    this.triageError.set(null);
    const result = await this.triage.decide(finding, decision);
    if ('error' in result) {
      this.triageError.set(result.error);
    } else if (decision && 'severity' in decision) {
      // A raised severity may raise the risk level of the report too
      this.report.reload();
    } else {
      this.onUpdated(result.finding);
    }
  }

  /** Send a finding through a connector and show its record. */
  async exportFinding(finding: Finding, kind: ConnectorKind): Promise<void> {
    this.triageError.set(null);
    const result = await this.exports.send(finding, kind);
    if ('error' in result) {
      this.triageError.set(result.error);
      // A failure is stored on the finding: show it
      this.report.reload();
    } else {
      this.onUpdated(result.finding);
    }
  }

  /** Keep the triage decision saved by a finding card. */
  onUpdated(updated: Finding): void {
    this.triageError.set(null);
    this.findings.update((all) => all.map((f) => (f.id === updated.id ? updated : f)));
  }

  async downloadMarkdown(): Promise<void> {
    const id = this.reportId();
    saveBlob(await firstValueFrom(this.api.reportMarkdown(id)), `report-${id}.md`);
  }

  async downloadSarif(): Promise<void> {
    const id = this.reportId();
    saveBlob(await firstValueFrom(this.api.sarif({ report_id: id })), `report-${id}.sarif`);
  }
}

/** True when the finding contains the text (case-insensitive; no text: every finding). */
function matches(finding: Finding, search: string): boolean {
  const text = search.trim().toLowerCase();
  if (!text) {
    return true;
  }
  return [
    finding.title,
    finding.rule_id,
    finding.cwe,
    finding.owasp,
    finding.category,
    finding.file_path,
    finding.description,
    finding.evidence,
    finding.recommendation,
  ].some((value) => value?.toLowerCase().includes(text));
}
