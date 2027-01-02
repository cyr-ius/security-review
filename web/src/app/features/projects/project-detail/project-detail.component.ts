import { DatePipe, DecimalPipe } from '@angular/common';
import {
  Component,
  ElementRef,
  afterRenderEffect,
  computed,
  inject,
  input,
  linkedSignal,
  signal,
  viewChild,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Router, RouterLink } from '@angular/router';
import { DIRECTION_META, SEVERITY_META, STATUS_META } from '../../../core/constants/labels';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ProjectFinding, SEVERITIES, Severity, Trend } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { ProjectArtifactsComponent } from '../project-artifacts/project-artifacts.component';
import { ProjectCodebaseReviewComponent } from '../project-codebase-review/project-codebase-review.component';
import { ProjectGateComponent } from '../project-gate/project-gate.component';
import { ProjectProfileComponent } from '../project-profile/project-profile.component';
import { ProjectPolicyComponent } from '../project-policy/project-policy.component';
import { ProjectReviewRequestComponent } from '../project-review-request/project-review-request.component';
import { ProjectMembersComponent } from '../project-members/project-members.component';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';
import { SeverityCountsComponent } from '../../../shared/components/severity-counts/severity-counts.component';
import { CweCount, CwePieComponent } from '../../../shared/components/cwe-pie/cwe-pie.component';
import { TrendChartComponent } from '../../../shared/components/trend-chart/trend-chart.component';
import { PackageGroup, groupByPackage, packageSearch } from '../../../shared/utils/package-groups';

interface TrendWindow {
  days: number;
  granularity: Trend['granularity'];
  label: MessageKey;
}

/** Time windows offered for the trend (each stays well under the server bucket limit). */
const WINDOWS: readonly TrendWindow[] = [
  { days: 30, granularity: 'day', label: 'project.window30' },
  { days: 90, granularity: 'week', label: 'project.window90' },
  { days: 180, granularity: 'week', label: 'project.window180' },
  { days: 365, granularity: 'month', label: 'project.window365' },
];

/** Most frequent CWEs of the open findings, shown next to the gate. */
interface OpenCwes {
  project: string;
  cwes: CweCount[];
  total: number;
}

/** A row of the blocking findings: a finding (member of an unfolded package or not) or a package. */
type BlockingRow =
  | { kind: 'finding'; key: string; finding: ProjectFinding; member: boolean }
  | { kind: 'package'; key: string; group: PackageGroup<ProjectFinding>; expanded: boolean };

/** Blocking findings listed on the page (every open one is at /projects/:project/findings). */
const TOP_BLOCKING_FINDINGS = 20;

/**
 * One project: open findings, trend and the worst open findings. A finding whose status an agent
 * proposed shows a blinking icon, for the triager to review the proposal; the header counts all
 * the pending proposals, those of findings that do not block the gate included.
 */
@Component({
  selector: 'app-project-detail',
  imports: [
    RouterLink,
    DatePipe,
    DecimalPipe,
    ProjectArtifactsComponent,
    ProjectCodebaseReviewComponent,
    ProjectGateComponent,
    ProjectPolicyComponent,
    ProjectProfileComponent,
    ProjectReviewRequestComponent,
    ProjectMembersComponent,
    CwePieComponent,
    RefreshButtonComponent,
    SeverityBadgeComponent,
    SeverityCountsComponent,
    TrendChartComponent,
    TranslatePipe,
  ],
  templateUrl: './project-detail.component.html',
  styleUrl: './project-detail.component.css',
})
export class ProjectDetailComponent {
  private readonly api = inject(ApiService);
  private readonly router = inject(Router);
  /** Gives the members of the project to a holder of users.manage. */
  readonly auth = inject(AuthService);

  /** Route parameter :project */
  readonly project = input.required<string>();

  private readonly reviewLink = viewChild<ElementRef<HTMLAnchorElement>>('reviewLink');

  constructor() {
    // Enter, right after a project is opened, goes on to its open findings (after the render: a
    // link takes the focus only once it has its address)
    afterRenderEffect(() => {
      this.project();
      this.reviewLink()?.nativeElement.focus({ preventScroll: true });
    });
  }

  readonly statusMeta = STATUS_META;
  readonly windows = WINDOWS;
  readonly window = signal<TrendWindow>(WINDOWS[1]);

  readonly trend = rxResource({
    params: () => ({ project: this.project(), window: this.window() }),
    stream: ({ params }) =>
      this.api.trend(params.project, params.window.days, params.window.granularity),
  });

  /**
   * CWEs shown next to the gate (null: none). They do not depend on the window of the trend: kept
   * while another one loads, so that the gate does not change width.
   */
  readonly openCwes = linkedSignal<
    { project: string; trend: Trend | null; loading: boolean },
    OpenCwes | null
  >({
    source: () => ({
      project: this.project(),
      trend: this.trend.hasValue() ? this.trend.value() : null,
      loading: this.trend.isLoading(),
    }),
    computation: ({ project, trend, loading }, previous) => {
      if (!trend) {
        const shown = previous?.value;
        return loading && shown?.project === project ? shown : null;
      }
      const { top_open_cwes: cwes, open_now_total: total } = trend.summary;
      return cwes.length > 0 ? { project, cwes, total } : null;
    },
  });

  /** Open risks of the project, only counted: the button of the header shows their number. */
  readonly openFindings = rxResource({
    params: () => ({
      project: this.project(),
      status: ['open' as const],
      severity: [],
      reviewType: [],
      limit: 1,
      offset: 0,
    }),
    stream: ({ params }) => this.api.projectFindings(params),
  });

  /** Counts of what waits for a person: the header shows the proposals of the agents. */
  readonly pendingCounts = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.findingCounts(params),
  });

  /** Findings that block the security gate, the worst first. */
  readonly blocking = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.gateFindings(params, TOP_BLOCKING_FINDINGS),
  });

  /** Whether the card of the blocking findings has something to show: a finding or an error. */
  private readonly blockingToShow = computed(
    () => !!this.blocking.error() || (this.blocking.hasValue() && this.blocking.value().total > 0),
  );
  /**
   * Folded while nothing blocks the gate. A person folds or unfolds the card until that changes:
   * a refresh with the same answer keeps their choice.
   */
  readonly blockingExpanded = linkedSignal(this.blockingToShow);

  toggleBlocking(): void {
    this.blockingExpanded.update((expanded) => !expanded);
  }

  /**
   * Rows of the blocking findings: the advisories of one vulnerable package fold in one row,
   * followed by their own rows once unfolded.
   */
  readonly blockingRows = computed<BlockingRow[]>(() => {
    const expanded = this.expanded();
    const rows: BlockingRow[] = [];
    for (const entry of groupByPackage(
      this.blocking.hasValue() ? this.blocking.value().findings : [],
    )) {
      if (entry.kind === 'finding') {
        rows.push({ kind: 'finding', key: entry.key, finding: entry.finding, member: false });
        continue;
      }
      const open = expanded.has(entry.group.key);
      rows.push({ kind: 'package', key: entry.key, group: entry.group, expanded: open });
      if (open) {
        for (const finding of entry.group.findings) {
          rows.push({ kind: 'finding', key: `finding-${finding.id}`, finding, member: true });
        }
      }
    }
    return rows;
  });
  private readonly expanded = signal<ReadonlySet<string>>(new Set());

  /** Search of the findings page that lists the advisories of a group. */
  readonly packageSearch = packageSearch;

  toggleGroup(key: string): void {
    this.expanded.update((keys) => {
      const next = new Set(keys);
      if (!next.delete(key)) {
        next.add(key);
      }
      return next;
    });
  }

  /**
   * A click on a row opens its finding among the findings of the project, as its number does
   * (the number stays the link for the keyboard); a link or button of the row keeps its own.
   */
  onFindingRowClick(findingId: number, event: MouseEvent): void {
    if (!this.clickedControl(event)) {
      void this.router.navigate(['/projects', this.project(), 'findings'], {
        queryParams: { search: `finding:${findingId}` },
      });
    }
  }

  /** A click on the row of a package unfolds or folds it, as its arrow does. */
  onGroupRowClick(key: string, event: MouseEvent): void {
    if (!this.clickedControl(event)) {
      this.toggleGroup(key);
    }
  }

  private clickedControl(event: MouseEvent): boolean {
    return !!(event.target as HTMLElement).closest('a, button, input, label');
  }

  readonly direction = computed(() => {
    const direction = this.trend.value()?.direction ?? 'insufficient_data';
    return DIRECTION_META[direction] ?? DIRECTION_META['insufficient_data'];
  });

  /** Remediation times, worst severity first. */
  readonly mttr = computed(() => {
    const mttr = this.trend.value()?.summary.mttr_days ?? {};
    return SEVERITIES.filter((s) => mttr[s]).map((s) => ({
      severity: s,
      label: SEVERITY_META[s].label,
      ...mttr[s],
    }));
  });

  readonly oldest = computed(() => {
    const oldest = this.trend.value()?.summary.oldest_open_days ?? {};
    return SEVERITIES.filter((s) => oldest[s] !== undefined).map((s) => ({
      label: SEVERITY_META[s].label,
      days: oldest[s as Severity] ?? 0,
    }));
  });

  /** Reload the trend and the findings. */
  reload(): void {
    this.trend.reload();
    this.openFindings.reload();
    this.pendingCounts.reload();
    this.blocking.reload();
  }

  selectWindow(window: TrendWindow): void {
    this.window.set(window);
  }
}
