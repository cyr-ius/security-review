import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import {
  Component,
  DestroyRef,
  TemplateRef,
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
import { firstValueFrom } from 'rxjs';
import { SEVERITY_META } from '../../../core/constants/labels';
import { MessageKey } from '../../../core/i18n/messages';
import { I18nService, Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  ACCEPTANCE_STATES,
  AcceptanceState,
  Finding,
  RiskAcceptance,
  RiskAcceptanceQuery,
  SEVERITIES,
  SEVERITY_RANK,
  Severity,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { PendingCountsService } from '../../../core/services/pending-counts.service';
import { AuthService } from '../../../core/services/auth.service';
import { RowNavigationDirective } from '../../../shared/directives/row-navigation.directive';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';
import { SortHeaderComponent } from '../../../shared/components/sort-header/sort-header.component';
import {
  TableControlMultiFilter,
  TableControlMultiFilterChange,
  TableControlsComponent,
} from '../../../shared/components/table-controls/table-controls.component';
import { TableSort } from '../../../shared/utils/table-sort';
import { filterAndSortRows } from '../../../shared/utils/table-utils';
import { RiskAcceptanceDetailComponent } from '../risk-acceptance-detail/risk-acceptance-detail.component';

/** Pause after the last key stroke before the search reloads the list. */
const SEARCH_DELAY_MS = 300;

/** An acceptance expires soon within this delay (DISMISSAL_EXPIRY_WARNING of the server). */
const EXPIRY_WARNING_MS = 14 * 24 * 3600 * 1000;

/** Acceptances loaded per request (the server caps it with SECREVIEW_MAX_LIST_LIMIT). */
const PAGE_SIZE = 100;

type SortKey = 'severity' | 'title' | 'project' | 'approver' | 'accepted' | 'expires' | 'comments';

/** Whether an acceptance has an expiry date. */
type ExpiryFilter = 'dated' | 'undated';
const EXPIRY_FILTERS: readonly ExpiryFilter[] = ['dated', 'undated'];

/**
 * List of the Findings page, view "Accepted risks": every risk acceptance of a project (or of
 * every project), nearest expiry first, expired ones included. A triager reads and adds comments,
 * changes the expiry date or removes the acceptance in the details of a row.
 */
@Component({
  selector: 'app-risk-acceptance-list',
  imports: [
    RowNavigationDirective,
    DatePipe,
    RouterLink,
    RefreshButtonComponent,
    RiskAcceptanceDetailComponent,
    SeverityBadgeComponent,
    SortHeaderComponent,
    TableControlsComponent,
    TranslatePipe,
  ],
  templateUrl: './risk-acceptance-list.component.html',
  styleUrl: './risk-acceptance-list.component.css',
})
export class RiskAcceptanceListComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  private readonly pendingCounts = inject(PendingCountsService);
  readonly auth = inject(AuthService);

  /** Count and refresh button, then search and filters: placed by the page above the list. */
  readonly headerActions = viewChild<TemplateRef<unknown>>('headerActions');
  readonly controls = viewChild<TemplateRef<unknown>>('controls');

  /** The project of the page (undefined at /findings: every project in the scope). */
  readonly project = input<string>();

  /** Projects listed (empty: every project in the scope) and the filter that chooses them. */
  readonly projects = input<readonly string[]>([]);
  readonly projectControl = input<TableControlMultiFilter | null>(null);
  readonly projectFilterChange = output<string[]>();

  readonly stateFilter = signal<AcceptanceState[]>([]);
  readonly severityFilter = signal<Severity[]>([]);
  /** With or without an expiry date (none or both: every acceptance); only those to renew first. */
  readonly expiryFilter = signal<ExpiryFilter[]>(['dated']);

  /** Text typed in the search field, and the search applied once typing pauses. */
  readonly search = signal('');
  private readonly appliedSearch = signal('');
  private searchTimer?: ReturnType<typeof setTimeout>;

  /** Acceptances asked to the server, which applies every filter, from ``offset``. */
  private query(offset: number): RiskAcceptanceQuery {
    return {
      project: this.projects(),
      state: this.stateFilter(),
      severity: this.severityFilter(),
      search: this.appliedSearch() || undefined,
      dated: this.expiryFilter().length === 1 ? this.expiryFilter()[0] === 'dated' : undefined,
      limit: PAGE_SIZE,
      offset,
    };
  }

  readonly firstPage = rxResource({
    params: () => this.query(0),
    stream: ({ params }) => this.api.riskAcceptances(params),
  });

  /** Loaded acceptances: the first page, then the pages added by "load more" and the changes. */
  readonly acceptances = linkedSignal<RiskAcceptance[]>(
    () => this.firstPage.value()?.acceptances ?? [],
  );
  readonly total = computed(() => this.firstPage.value()?.total ?? 0);
  /** Acceptances removed on this page (they left the list on the server). */
  readonly removedCount = linkedSignal<unknown, number>({
    source: () => this.firstPage.value(),
    computation: () => 0,
  });
  readonly hasMore = computed(() => this.acceptances().length + this.removedCount() < this.total());
  readonly loadingMore = signal(false);
  readonly loadMoreFailed = signal(false);
  readonly notice = signal<Message | null>(null);

  /** Id of the acceptance whose details are open. */
  readonly selectedId = signal<number | null>(null);

  readonly forbidden = computed(() => {
    const error = this.firstPage.error();
    return error instanceof HttpErrorResponse && error.status === 404;
  });

  readonly sort = new TableSort<SortKey>(
    'risk-acceptances',
    ['severity', 'title', 'project', 'approver', 'accepted', 'expires', 'comments'],
    'expires',
    'asc',
  );
  readonly filters = computed<TableControlMultiFilter[]>(() => [
    ...(this.projectControl() ? [this.projectControl()!] : []),
    {
      key: 'expiry',
      label: this.i18n.translate('acceptances.expiryFilter'),
      allLabel: this.i18n.translate('acceptances.expiryAny'),
      values: this.expiryFilter(),
      options: [
        { value: 'dated', label: this.i18n.translate('acceptances.dated') },
        { value: 'undated', label: this.i18n.translate('acceptances.undated') },
      ],
    },
    {
      key: 'state',
      label: this.i18n.translate('acceptances.state'),
      allLabel: this.i18n.translate('acceptances.allStates'),
      values: this.stateFilter(),
      options: [
        { value: 'active', label: this.i18n.translate('acceptances.active') },
        { value: 'expiring', label: this.i18n.translate('acceptances.expiringSoon') },
        { value: 'expired', label: this.i18n.translate('acceptances.expired') },
      ],
    },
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
  ]);

  /** A filter is applied: an empty list does not mean that no risk is accepted. */
  readonly filtered = computed(
    () =>
      !!this.appliedSearch() ||
      this.stateFilter().length > 0 ||
      this.severityFilter().length > 0 ||
      (!this.project() && this.projects().length > 0),
  );

  /** The acceptances without an expiry date are left out: the page says so. */
  readonly onlyDated = computed(() => this.expiryFilter().join() === 'dated');

  /** Shown when the list is empty without any filter but the expiry date. */
  readonly emptyMessage = computed<MessageKey>(() => {
    if (this.expiryFilter().length !== 1) {
      return 'acceptances.none';
    }
    return this.expiryFilter()[0] === 'dated' ? 'acceptances.noneDated' : 'acceptances.noneUndated';
  });

  /** Sorted acceptances. */
  readonly visible = computed(() => {
    const key = this.sort.key();
    return filterAndSortRows(
      this.acceptances(),
      '',
      this.sort.direction(),
      () => '',
      (a, b) => compare(a, b, key),
    );
  });

  constructor() {
    inject(DestroyRef).onDestroy(() => clearTimeout(this.searchTimer));
  }

  /** Keep the typed text and search it once typing pauses. */
  onSearch(value: string): void {
    this.search.set(value);
    clearTimeout(this.searchTimer);
    this.searchTimer = setTimeout(() => this.appliedSearch.set(value.trim()), SEARCH_DELAY_MS);
  }

  onFilter(change: TableControlMultiFilterChange): void {
    if (change.key === 'project') {
      this.projectFilterChange.emit([...change.values]);
    } else if (change.key === 'expiry') {
      this.expiryFilter.set(EXPIRY_FILTERS.filter((value) => change.values.includes(value)));
    } else if (change.key === 'state') {
      this.stateFilter.set(ACCEPTANCE_STATES.filter((state) => change.values.includes(state)));
    } else if (change.key === 'severity') {
      this.severityFilter.set(SEVERITIES.filter((severity) => change.values.includes(severity)));
    }
  }

  refresh(): void {
    this.notice.set(null);
    this.firstPage.reload();
    this.pendingCounts.changed();
  }

  toggle(id: number): void {
    this.selectedId.update((current) => (current === id ? null : id));
  }

  /**
   * A click anywhere on a row folds or unfolds it, except on its own links and buttons (the
   * title button already toggles it) and when the click ends a text selection.
   */
  onRowClick(event: MouseEvent, id: number): void {
    const target = event.target as HTMLElement | null;
    if (target?.closest('a, button, input, select, textarea, label')) {
      return;
    }
    if (window.getSelection()?.toString()) {
      return;
    }
    this.toggle(id);
  }

  /** Append the next page to the list. */
  async loadMore(): Promise<void> {
    this.loadingMore.set(true);
    this.loadMoreFailed.set(false);
    try {
      const page = await firstValueFrom(
        // The removed acceptances left the list on the server as on the page
        this.api.riskAcceptances(this.query(this.acceptances().length)),
      );
      const known = new Set(this.acceptances().map((row) => row.id));
      this.acceptances.update((all) => [
        ...all,
        ...page.acceptances.filter((row) => !known.has(row.id)),
      ]);
    } catch {
      this.loadMoreFailed.set(true);
    } finally {
      this.loadingMore.set(false);
    }
  }

  /** Keep the new expiry date of an acceptance. */
  onChanged(updated: Finding): void {
    const left = updated.status_expires_at
      ? new Date(updated.status_expires_at).getTime() - Date.now()
      : Infinity;
    const state = { expired: left <= 0, expiring_soon: left > 0 && left <= EXPIRY_WARNING_MS };
    this.acceptances.update((all) =>
      all.map((row) => (row.id === updated.id ? { ...row, ...updated, ...state } : row)),
    );
    this.pendingCounts.changed();
  }

  /** Drop a removed acceptance from the list. */
  onRemoved(removed: Finding): void {
    this.acceptances.update((all) => all.filter((row) => row.id !== removed.id));
    this.removedCount.update((count) => count + 1);
    this.selectedId.set(null);
    this.notice.set(msg('acceptances.removed', { id: removed.id }));
    this.pendingCounts.changed();
  }

  /** Count the comment added to an acceptance. */
  onCommented(id: number): void {
    this.acceptances.update((all) =>
      all.map((row) => (row.id === id ? { ...row, comments_total: row.comments_total + 1 } : row)),
    );
  }
}

/** Order of two acceptances on a column (no expiry date: after every date). */
function compare(a: RiskAcceptance, b: RiskAcceptance, key: SortKey): number {
  const text = (left: string | null, right: string | null) =>
    (left ?? '').localeCompare(right ?? '', undefined, { numeric: true, sensitivity: 'base' });
  switch (key) {
    case 'severity':
      return SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    case 'title':
      return text(a.title, b.title);
    case 'project':
      return text(a.project, b.project);
    case 'approver':
      return text(a.status_approver, b.status_approver);
    case 'accepted':
      return text(a.status_changed_at, b.status_changed_at);
    case 'comments':
      return a.comments_total - b.comments_total;
    case 'expires':
      return text(a.status_expires_at ?? '9999', b.status_expires_at ?? '9999');
  }
}
