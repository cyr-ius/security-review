import { DatePipe, NgTemplateOutlet } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import {
  Component,
  DestroyRef,
  Injector,
  TemplateRef,
  afterNextRender,
  computed,
  inject,
  input,
  linkedSignal,
  output,
  signal,
  viewChild,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { firstValueFrom, of } from 'rxjs';
import {
  REVIEW_TYPE_META,
  SEVERITY_META,
  STATUS_FILTER_META,
  STATUS_META,
} from '../../../core/constants/labels';
import { MessageKey } from '../../../core/i18n/messages';
import { I18nService, Message } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  DISMISSED_STATUSES,
  FINDING_DIMENSIONS,
  FINDING_STATUS_FILTERS,
  FindingDimension,
  FindingStatusFilter,
  statusFilterOf,
  Finding,
  FindingDecision,
  FindingStatus,
  ProjectFinding,
  PROPOSABLE_STATUSES,
  ProjectFindingQuery,
  FindingSortKey,
  REVIEW_TYPES,
  ReviewType,
  SEVERITIES,
  Severity,
  ConnectorKind,
  plainAcceptance,
} from '../../../core/models/api.models';
import { AuthService } from '../../../core/services/auth.service';
import { ExportService, kindsByProject, systemNames } from '../../../core/services/export.service';
import { TriageChange, TriageService } from '../../../core/services/triage.service';
import { ApiService } from '../../../core/services/api.service';
import { PendingCountsService } from '../../../core/services/pending-counts.service';
import { StatusBadgeComponent } from '../../../shared/components/status-badge/status-badge.component';
import { FindingCardComponent } from '../../../shared/components/finding-card/finding-card.component';
import { MultiSelectOption } from '../../../shared/components/multi-select-dropdown/multi-select-dropdown.component';
import {
  TableControlMultiFilter,
  TableControlMultiFilterChange,
  TableControlsComponent,
} from '../../../shared/components/table-controls/table-controls.component';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import { RowNavigationDirective } from '../../../shared/directives/row-navigation.directive';
import { BulkTriageComponent } from './bulk-triage/bulk-triage.component';
import { reloadOnReturn } from '../../../shared/utils/reload-on-return';
import { reportSearch } from '../../../layout/global-search/search-query';
import { PackageGroup, groupByPackage } from '../../../shared/utils/package-groups';
import { SortHeaderComponent } from '../../../shared/components/sort-header/sort-header.component';
import { TableSort } from '../../../shared/utils/table-sort';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';

/** Views of the Findings page shown by this list. */
export type FindingsListView = 'todo' | 'dependencies' | 'proposals';

const DIMENSION_LABELS: Record<FindingDimension, MessageKey> = {
  code: 'projectFindings.tabCode',
  dependencies: 'projectFindings.tabDependencies',
};

/** What each view lists (none: the code and the dependencies, chosen by a filter). */
const VIEW_DIMENSION: Partial<Record<FindingsListView, FindingDimension>> = {
  todo: 'code',
  dependencies: 'dependencies',
};

/** Findings loaded per request (the server caps it with SECREVIEW_MAX_LIST_LIMIT). */
const PAGE_SIZE = 50;

/** Pause after the last key stroke before the search reloads the list. */
const SEARCH_DELAY_MS = 300;

/** Statuses listed at first by each view (none: every status). */
const DEFAULT_STATUSES: Record<FindingsListView, readonly FindingStatusFilter[]> = {
  todo: ['open'],
  dependencies: ['open'],
  proposals: [],
};

/**
 * List of the Findings page: every open finding of the code of a project (or of every project), across all
 * reports, worst first (view ``todo``), those of its dependencies (view ``dependencies``, SCA), or those with a status proposed by an agent (view
 * ``proposals``). One compact row per finding, which unfolds its card to read and triage it.
 * Other statuses can be listed to re-check past decisions.
 */
@Component({
  selector: 'app-project-findings',
  imports: [
    BulkTriageComponent,
    RouterLink,
    DatePipe,
    FindingCardComponent,
    NgTemplateOutlet,
    RefreshButtonComponent,
    RowNavigationDirective,
    SeverityBadgeComponent,
    SortHeaderComponent,
    StatusBadgeComponent,
    TableControlsComponent,
    TranslatePipe,
  ],
  templateUrl: './project-findings.component.html',
  styleUrl: './project-findings.component.css',
})
export class ProjectFindingsComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  private readonly pendingCounts = inject(PendingCountsService);
  private readonly injector = inject(Injector);
  readonly auth = inject(AuthService);
  readonly triage = inject(TriageService);
  readonly exports = inject(ExportService);

  readonly view = input.required<FindingsListView>();

  /** Count and refresh button, then search and filters: placed by the page above the list. */
  readonly headerActions = viewChild<TemplateRef<unknown>>('headerActions');
  readonly controls = viewChild<TemplateRef<unknown>>('controls');

  /** The project of the page (undefined at /findings: every project in the scope). */
  readonly project = input<string>();

  /** Projects listed (empty: every project in the scope) and the filter that chooses them. */
  readonly projects = input<readonly string[]>([]);
  readonly projectControl = input<TableControlMultiFilter | null>(null);
  readonly projectFilterChange = output<string[]>();

  readonly reviewTypeMeta = REVIEW_TYPE_META;
  readonly statusMeta = STATUS_META;

  /** Query parameters ?status=&severity= (set by the search of the top bar, may be repeated). */
  readonly status = input<string | string[]>();
  readonly severity = input<string | string[]>();

  /** Selected values of each filter (none: no filter, every status for the status). */
  readonly statusFilter = linkedSignal<FindingStatusFilter[]>(() => {
    const statuses = known(this.status(), FINDING_STATUS_FILTERS);
    return statuses.length ? statuses : [...DEFAULT_STATUSES[this.view()]];
  });
  readonly severityFilter = linkedSignal<Severity[]>(() => known(this.severity(), SEVERITIES));
  readonly reviewTypeFilter = signal<ReviewType[]>([]);

  /** Query parameter ?dimension= (code or dependencies), and the ones chosen (none: both). */
  readonly dimension = input<string | string[]>();
  readonly dimensionFilter = linkedSignal<FindingDimension[]>(() =>
    this.view() === 'proposals' ? known(this.dimension(), FINDING_DIMENSIONS) : [],
  );

  /** Statuses proposed by the agents to list, in their view (none: every proposal). */
  readonly proposedFilter = linkedSignal<FindingsListView, FindingStatus[]>({
    source: this.view,
    computation: () => [],
  });

  /** Query parameter ?search= (set by the search field of the top bar). */
  readonly search = input<string>();

  /** Text typed in the search field, and the search applied once typing pauses. */
  readonly searchInput = linkedSignal(() => this.search() ?? '');
  readonly appliedSearch = linkedSignal(() => (this.search() ?? '').trim());
  private searchTimer?: ReturnType<typeof setTimeout>;

  /** Applied search split into ``#report:<number>`` (the findings of that report) and text. */
  private readonly searchQuery = computed(() => {
    const { reportId, text } = reportSearch(this.appliedSearch());
    return { reportId, search: text || undefined };
  });

  /** Statuses listed: the selected ones, or all of them. */
  private readonly statuses = computed(() =>
    this.statusFilter().length ? this.statusFilter() : FINDING_STATUS_FILTERS,
  );

  readonly statusOptions = computed<MultiSelectOption[]>(() =>
    FINDING_STATUS_FILTERS.map((status) => ({
      value: status,
      label: this.i18n.translate(STATUS_FILTER_META[status].label),
    })),
  );
  readonly severityOptions = computed<MultiSelectOption[]>(() =>
    SEVERITIES.map((severity) => ({
      value: severity,
      label: this.i18n.translate(SEVERITY_META[severity].label),
    })),
  );
  readonly reviewTypeOptions = computed<MultiSelectOption[]>(() =>
    REVIEW_TYPES.map((reviewType) => ({
      value: reviewType,
      label: this.i18n.translate(REVIEW_TYPE_META[reviewType].label),
    })),
  );

  /** Code and dependencies (SCA), with their findings that match the other filters. */
  readonly dimensionOptions = computed<MultiSelectOption[]>(() => {
    const totals = this.dimensionTotals();
    return FINDING_DIMENSIONS.map((dimension) => {
      const label = this.i18n.translate(DIMENSION_LABELS[dimension]);
      return { value: dimension, label: totals ? `${label} (${totals[dimension]})` : label };
    });
  });

  /** Filters of the list (ids findings-filter-<key>). */
  readonly filters = computed<TableControlMultiFilter[]>(() => [
    ...(this.projectControl() ? [this.projectControl()!] : []),
    // The code and the dependencies have each their view
    ...(this.view() !== 'proposals'
      ? []
      : [
          {
            key: 'proposed-status',
            label: this.i18n.translate('projectFindings.filterProposal'),
            allLabel: this.i18n.translate('projectFindings.allProposals'),
            values: this.proposedFilter(),
            options: PROPOSABLE_STATUSES.map((status) => ({
              value: status,
              label: this.i18n.translate(STATUS_META[status].label),
            })),
          },
          {
            key: 'dimension',
            label: this.i18n.translate('projectFindings.filterDimension'),
            allLabel: this.i18n.translate('projectFindings.allDimensions'),
            values: this.dimensionFilter(),
            options: this.dimensionOptions(),
          },
        ]),
    {
      key: 'status',
      label: this.i18n.translate('report.filterStatus'),
      allLabel: this.i18n.translate('report.allStatuses'),
      values: this.statusFilter(),
      options: this.statusOptions(),
    },
    {
      key: 'severity',
      label: this.i18n.translate('report.filterSeverity'),
      allLabel: this.i18n.translate('report.allSeverities'),
      values: this.severityFilter(),
      options: this.severityOptions(),
    },
    {
      key: 'review-type',
      label: this.i18n.translate('report.filterReviewType'),
      allLabel: this.i18n.translate('report.allReviewTypes'),
      values: this.reviewTypeFilter(),
      options: this.reviewTypeOptions(),
    },
  ]);

  /** No filter but the default ones of the view. */
  readonly defaultFilters = computed(
    () =>
      this.statusFilter().join() === DEFAULT_STATUSES[this.view()].join() &&
      !this.severityFilter().length &&
      !this.reviewTypeFilter().length &&
      !this.dimensionFilter().length &&
      !this.proposedFilter().length &&
      (!!this.project() || !this.projects().length) &&
      !this.appliedSearch(),
  );

  /** Sort of the columns, done by the server: it covers the findings not loaded yet. */
  readonly sort = new TableSort<FindingSortKey>(
    'findings',
    ['severity', 'title', 'project', 'location', 'reported'],
    'severity',
    'desc',
  );

  /** Findings asked to the server for the current filters, from ``offset``. */
  private query(offset: number): ProjectFindingQuery {
    const own = VIEW_DIMENSION[this.view()];
    const dimensions = own ? [own] : this.dimensionFilter();
    return {
      project: this.projects(),
      status: this.statuses(),
      severity: this.severityFilter(),
      reviewType: this.reviewTypeFilter(),
      ...this.searchQuery(),
      proposed: this.view() === 'proposals',
      proposedStatus: this.proposedFilter(),
      // Both dimensions chosen: no filter
      dimension: dimensions.length === 1 ? dimensions[0] : undefined,
      sortBy: this.sort.key(),
      sortDirection: this.sort.direction(),
      limit: PAGE_SIZE,
      offset,
    };
  }

  /** First page for the current filters. */
  readonly firstPage = rxResource({
    params: () => this.query(0),
    stream: ({ params }) => this.api.projectFindings(params),
  });

  /** Names of the connectors, to label the exports. */
  readonly systems = rxResource({ stream: () => this.api.connectorSystems() });
  readonly systemNames = computed(() => systemNames(this.systems.value() ?? []));

  /** Systems the user may send findings to, by project (none without findings.triage). */
  readonly destinations = rxResource({
    params: () => ({ triage: this.auth.canTriage() }),
    stream: ({ params }) => (params.triage ? this.api.connectorDestinations() : of([])),
  });
  readonly exportKinds = computed(() => kindsByProject(this.destinations.value() ?? []));
  readonly noKinds: readonly ConnectorKind[] = [];

  /** Loaded findings: the first page, then the pages added by "load more" and triage updates. */
  readonly findings = linkedSignal<ProjectFinding[]>(() => this.firstPage.value()?.findings ?? []);
  readonly total = computed(() => this.firstPage.value()?.total ?? 0);

  /** Findings of the code and of the dependencies, kept while the next page loads (filter counts). */
  readonly dimensionTotals = linkedSignal<
    Record<FindingDimension, number> | undefined,
    Record<FindingDimension, number> | null
  >({
    source: () => this.firstPage.value()?.dimension_totals,
    computation: (totals, previous) => totals ?? previous?.value ?? null,
  });

  /** Findings that match the same filters in the other view (code or dependencies). */
  readonly elsewhere = computed(() => {
    const own = VIEW_DIMENSION[this.view()];
    const totals = this.dimensionTotals();
    if (!own || !totals) {
      return null;
    }
    const other: FindingsListView = own === 'code' ? 'dependencies' : 'todo';
    const count = own === 'code' ? totals.dependencies : totals.code;
    return count ? { view: other, count } : null;
  });

  /** The search of the link that opened the page only matches findings of the other view. */
  readonly onlyElsewhere = computed(
    () =>
      !!this.search() &&
      this.appliedSearch() === this.search()?.trim() &&
      this.firstPage.hasValue() &&
      this.total() === 0 &&
      !!this.elsewhere(),
  );

  /** The filters of the list, for the link to the other view. */
  readonly elsewhereParams = computed(() => ({
    view: this.elsewhere()?.view,
    search: this.appliedSearch() || undefined,
    status: this.statusFilter(),
    severity: this.severityFilter(),
  }));

  /** Type the context of the row template (``let-`` variables are not typed). */
  asFinding(finding: ProjectFinding): ProjectFinding {
    return finding;
  }

  /** Loaded findings, the advisories of one vulnerable package gathered in a group. */
  readonly entries = computed(() => groupByPackage(this.findings()));
  readonly hasMore = computed(() => this.findings().length < this.total());

  readonly loadingMore = signal(false);
  readonly loadMoreFailed = signal(false);
  readonly triageError = signal<Message | null>(null);

  /** Key of the group whose shared proposal waits for a reason or an expiry date (null: none). */
  readonly groupDecisionKey = signal<string | null>(null);

  /** A decision (one finding or several) is being saved. */
  readonly savingAny = computed(() => this.triage.savingMany() || this.triage.saving() !== null);

  /** Findings decided on this page (they stay listed until the next reload). */
  readonly triagedCount = computed(
    () =>
      this.findings().filter(
        (f) =>
          !this.statuses().includes(statusFilterOf(f)) ||
          (this.view() === 'proposals' && !f.proposed_status),
      ).length,
  );

  /** Columns of the table (the box and the project are not always shown). */
  readonly columns = computed(() => 5 + (this.auth.canTriage() ? 1 : 0) + (this.project() ? 0 : 1));

  /**
   * Rows unfolded at first: the findings of the code. The dependencies, many and alike, stay
   * folded, but a row listed alone (opened by a link) is unfolded.
   */
  private readonly unfoldedAtFirst = computed<ReadonlySet<number | string>>(() => {
    const entries = this.entries();
    return new Set(
      entries.flatMap((entry): (number | string)[] => {
        if (entry.kind === 'package') {
          return entries.length === 1 ? [entry.group.key] : [];
        }
        const { id, category } = entry.finding;
        return entries.length === 1 || category !== 'dependency' ? [id] : [];
      }),
    );
  });

  /** Every row folded or unfolded by the button of the header (null: not used yet). */
  private readonly allRows = signal<boolean | null>(null);

  /** Rows the user folded or unfolded one by one: ids of findings and keys of packages. */
  private readonly chosenRows = signal<ReadonlyMap<number | string, boolean>>(new Map());

  /** Ids picked for a bulk decision (cleared when the filters change or the list reloads). */
  readonly selectedIds = linkedSignal<unknown, ReadonlySet<number>>({
    source: () => this.firstPage.value(),
    computation: () => new Set(),
  });

  /** Loaded findings a decision applies to (a finding reported again is triaged on its latest). */
  readonly triageable = computed(() => this.findings().filter((f) => f.superseded_by === null));

  /** Loaded findings picked for a bulk decision. */
  readonly selectedFindings = computed(() =>
    this.triageable().filter((f) => this.selectedIds().has(f.id)),
  );

  /** Every loaded finding that can be triaged is picked. */
  readonly allSelected = computed(
    () =>
      this.triageable().length > 0 && this.selectedFindings().length === this.triageable().length,
  );

  constructor() {
    inject(DestroyRef).onDestroy(() => clearTimeout(this.searchTimer));
    // Not after "load more" or a triage: the reload would drop those rows
    reloadOnReturn(
      () => this.firstPage.reload(),
      () => this.findings().length <= PAGE_SIZE && !this.triagedCount(),
    );
  }

  readonly forbidden = computed(() => {
    const error = this.firstPage.error();
    return error instanceof HttpErrorResponse && error.status === 404;
  });

  onFilter({ key, values }: TableControlMultiFilterChange): void {
    if (key === 'project') {
      this.projectFilterChange.emit([...values]);
    } else if (key === 'dimension') {
      this.dimensionFilter.set(FINDING_DIMENSIONS.filter((item) => values.includes(item)));
    } else if (key === 'proposed-status') {
      this.proposedFilter.set(PROPOSABLE_STATUSES.filter((status) => values.includes(status)));
    } else if (key === 'status') {
      this.statusFilter.set(FINDING_STATUS_FILTERS.filter((status) => values.includes(status)));
    } else if (key === 'severity') {
      this.severityFilter.set(SEVERITIES.filter((severity) => values.includes(severity)));
    } else if (key === 'review-type') {
      this.reviewTypeFilter.set(REVIEW_TYPES.filter((reviewType) => values.includes(reviewType)));
    }
  }

  /** Keep the typed text and search it once typing pauses. */
  onSearch(value: string): void {
    this.searchInput.set(value);
    clearTimeout(this.searchTimer);
    this.searchTimer = setTimeout(() => this.appliedSearch.set(value.trim()), SEARCH_DELAY_MS);
  }

  /** Append the next page to the list. */
  async loadMore(): Promise<void> {
    this.loadingMore.set(true);
    this.loadMoreFailed.set(false);
    // Triaged findings left the filtered set on the server: skipping them in the offset
    // keeps the next page from jumping over findings not yet seen
    const request = this.api.projectFindings(
      this.query(this.findings().length - this.triagedCount()),
    );
    try {
      const page = await firstValueFrom(request);
      const known = new Set(this.findings().map((f) => f.id));
      this.findings.update((all) => [...all, ...page.findings.filter((f) => !known.has(f.id))]);
    } catch {
      this.loadMoreFailed.set(true);
    } finally {
      this.loadingMore.set(false);
    }
  }

  /** Save the triage decision of a finding card (``null``: reject the agent proposal). */
  async decide(finding: Finding, decision: TriageChange | null): Promise<void> {
    this.triageError.set(null);
    const result = await this.triage.decide(finding, decision);
    if ('error' in result) {
      this.triageError.set(result.error);
    } else {
      this.onUpdated(result.finding);
    }
  }

  /** Pick or leave a finding for a bulk decision; its row folds once picked, unfolds once left. */
  select(finding: Finding, event: Event): void {
    const picked = (event.target as HTMLInputElement).checked;
    this.selectedIds.update((ids) => {
      const next = new Set(ids);
      if (picked) {
        next.add(finding.id);
      } else {
        next.delete(finding.id);
      }
      return next;
    });
    this.setUnfolded(finding.id, !picked);
  }

  /** Findings of a group a decision applies to (a finding reported again is triaged on its latest). */
  groupTriageable(group: PackageGroup<ProjectFinding>): ProjectFinding[] {
    return group.findings.filter((f) => f.superseded_by === null);
  }

  /** Every finding of a group that can be triaged is picked. */
  groupSelected(group: PackageGroup<ProjectFinding>): boolean {
    const findings = this.groupTriageable(group);
    return findings.length > 0 && findings.every((f) => this.selectedIds().has(f.id));
  }

  /** Some, but not every, finding of a group is picked. */
  groupPartlySelected(group: PackageGroup<ProjectFinding>): boolean {
    return (
      !this.groupSelected(group) &&
      this.groupTriageable(group).some((f) => this.selectedIds().has(f.id))
    );
  }

  /** Pick or leave every finding of a group for a bulk decision; its row folds or unfolds too. */
  selectGroup(group: PackageGroup<ProjectFinding>, event: Event): void {
    const picked = (event.target as HTMLInputElement).checked;
    this.selectedIds.update((ids) => {
      const next = new Set(ids);
      for (const finding of this.groupTriageable(group)) {
        if (picked) {
          next.add(finding.id);
        } else {
          next.delete(finding.id);
        }
      }
      return next;
    });
    this.setUnfolded(group.key, !picked);
  }

  private setUnfolded(row: number | string, unfolded: boolean): void {
    this.chosenRows.update((rows) => new Map(rows).set(row, unfolded));
  }

  /** The finding (id) or the package (key) is unfolded. */
  isUnfolded(row: number | string): boolean {
    return this.chosenRows().get(row) ?? this.allRows() ?? this.unfoldedAtFirst().has(row);
  }

  toggleRow(row: number | string): void {
    this.setUnfolded(row, !this.isUnfolded(row));
  }

  /** Every loaded finding, and every package, is unfolded. */
  readonly allExpanded = computed(
    () =>
      this.findings().every((f) => this.isUnfolded(f.id)) &&
      this.entries().every((entry) => entry.kind !== 'package' || this.isUnfolded(entry.group.key)),
  );

  /** Unfold every finding and package, or fold them all (those loaded later too). */
  toggleAll(): void {
    this.allRows.set(!this.allExpanded());
    this.chosenRows.set(new Map());
  }

  /** Shown when nothing is left in the view. */
  readonly emptyMessage = computed<MessageKey>(() =>
    this.view() === 'proposals' ? 'projectFindings.noneProposed' : 'projectFindings.none',
  );

  /** Load the list again, and the counts of the views. */
  refresh(): void {
    this.firstPage.reload();
    this.pendingCounts.changed();
  }

  /**
   * A click on a row folds or unfolds it, unless it hits one of its controls or selects its text. Nothing
   * is returned: Angular cancels the click (a box stays unticked) when a listener returns false.
   */
  onRowClick(row: number | string, event: MouseEvent): void {
    if (this.isRowClick(event)) {
      this.toggleRow(row);
    }
  }

  /**
   * The right arrow, on a row, goes to the triage of its finding, unfolded first if needed: the
   * button that raises the severity, then the status (``onTriageKey``).
   */
  toTriage(finding: ProjectFinding, event: Event): void {
    if (!this.auth.canTriage() || finding.superseded_by !== null) {
      return;
    }
    event.preventDefault();
    const row = (event.target as HTMLElement).closest('tr');
    const focus = () => triageControls(row?.nextElementSibling)[0]?.focus();
    if (this.isUnfolded(finding.id)) {
      focus();
    } else {
      this.toggleRow(finding.id);
      afterNextRender(focus, { injector: this.injector });
    }
  }

  /**
   * The left and right arrows go from one triage control of a finding to the other, and back to its
   * row. On the status, the browser would use them to change it, which saves a decision.
   */
  onTriageKey(event: Event, step: 1 | -1): void {
    const details = event.currentTarget as HTMLElement;
    const controls = triageControls(details);
    const index = controls.indexOf(event.target as HTMLElement);
    if (index < 0) {
      return;
    }
    event.preventDefault();
    if (index + step < 0) {
      details.previousElementSibling?.querySelector<HTMLElement>('[data-row-link]')?.focus();
    } else {
      controls[index + step]?.focus();
    }
  }

  private isRowClick(event: MouseEvent): boolean {
    return (
      !(event.target as HTMLElement).closest('a, button, input, label') &&
      !window.getSelection()?.toString()
    );
  }

  /** ":10-12", after the path of the file (nothing without a line). */
  lines(finding: Finding): string {
    const { line_start: start, line_end: end } = finding;
    return start ? `:${start}${end && end !== start ? `-${end}` : ''}` : '';
  }

  /** The acceptance or false positive has expired: the finding counts as open again. */
  isExpired(finding: Finding): boolean {
    return (
      finding.status === 'open' &&
      !!finding.status_expires_at &&
      new Date(finding.status_expires_at).getTime() <= Date.now()
    );
  }

  /** Pick every loaded finding that can be triaged, or none; their rows fold or unfold too. */
  selectAll(event: Event): void {
    const picked = (event.target as HTMLInputElement).checked;
    this.selectedIds.set(new Set(picked ? this.triageable().map((f) => f.id) : []));
    this.chosenRows.update((rows) => {
      const next = new Map(rows);
      for (const entry of this.entries()) {
        // As with the box of each row: a row without a box stays as it is
        if (entry.kind === 'package') {
          if (this.groupTriageable(entry.group).length) {
            next.set(entry.group.key, !picked);
          }
        } else if (entry.finding.superseded_by === null) {
          next.set(entry.finding.id, !picked);
        }
      }
      return next;
    });
  }

  clearSelection(): void {
    this.selectedIds.set(new Set());
  }

  /** Save the same decision on every picked finding (all or nothing), then clear the pick. */
  async decideMany(decision: FindingDecision): Promise<void> {
    if (await this.saveMany(this.selectedFindings(), decision)) {
      this.clearSelection();
    }
  }

  /**
   * Apply the status proposed in the same terms on every finding of a group, as a finding card
   * does: at once, or after a reason and an expiry date when the decision needs them.
   */
  async applyGroupProposal(group: PackageGroup<ProjectFinding>): Promise<void> {
    const status = group.proposal?.status;
    const findings = this.groupTriageable(group);
    if (!status || !findings.length) {
      return;
    }
    const plain =
      status === 'accepted' &&
      findings.every((f) => plainAcceptance(f.severity, this.auth.riskAcceptanceMinSeverity()));
    if (DISMISSED_STATUSES.includes(status) && !plain) {
      this.groupDecisionKey.set(group.key);
    } else {
      await this.saveMany(findings, { status });
    }
  }

  /** Save the decision completed in the form of a group (all or nothing), then close it. */
  async decideGroup(group: PackageGroup<ProjectFinding>, decision: FindingDecision): Promise<void> {
    if (await this.saveMany(this.groupTriageable(group), decision)) {
      this.groupDecisionKey.set(null);
    }
  }

  /** Reject the proposal of every finding of a group, one after the other (stops at a refusal). */
  async rejectGroupProposal(group: PackageGroup<ProjectFinding>): Promise<void> {
    this.triageError.set(null);
    this.groupDecisionKey.set(null);
    for (const finding of this.groupTriageable(group)) {
      if (!finding.proposed_status) {
        continue;
      }
      const result = await this.triage.decide(finding, null);
      if ('error' in result) {
        this.triageError.set(result.error);
        return;
      }
      this.onUpdated(result.finding);
    }
  }

  /** Save one decision on ``findings`` (all or nothing) and keep the saved rows. */
  private async saveMany(
    findings: readonly ProjectFinding[],
    decision: FindingDecision,
  ): Promise<boolean> {
    this.triageError.set(null);
    const result = await this.triage.decideMany(findings, decision);
    if ('error' in result) {
      this.triageError.set(result.error);
      return false;
    }
    const saved = new Map(result.findings.map((f) => [f.id, f]));
    this.findings.update((all) =>
      all.map((f) => {
        const updated = saved.get(f.id);
        return updated ? { ...f, ...updated } : f;
      }),
    );
    return true;
  }

  /** Send a finding through a connector and show its record. */
  async exportFinding(finding: ProjectFinding, kind: ConnectorKind): Promise<void> {
    this.triageError.set(null);
    const result = await this.exports.send(finding, kind);
    if ('error' in result) {
      this.triageError.set(result.error);
    } else {
      this.onUpdated(result.finding);
    }
  }

  /** Keep the triage decision saved by a finding card, and the report context of the row. */
  onUpdated(updated: Finding): void {
    this.triageError.set(null);
    this.findings.update((all) => all.map((f) => (f.id === updated.id ? { ...f, ...updated } : f)));
  }
}

/** Controls of the triage of a finding card that can be used, in their order. */
function triageControls(details: Element | null | undefined): HTMLElement[] {
  return Array.from(
    details?.querySelectorAll<HTMLElement>('[data-triage-control]:not(:disabled)') ?? [],
  );
}

/** Known values of a query parameter given once or repeated, in their usual order. */
function known<T extends string>(value: string | string[] | undefined, values: readonly T[]): T[] {
  const given = Array.isArray(value) ? value : [value ?? ''];
  return values.filter((item) => given.includes(item));
}
