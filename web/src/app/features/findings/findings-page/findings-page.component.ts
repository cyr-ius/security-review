import { NgTemplateOutlet } from '@angular/common';
import {
  Component,
  Resource,
  computed,
  effect,
  inject,
  input,
  linkedSignal,
  signal,
  viewChild,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Router, RouterLink } from '@angular/router';
import { MessageKey } from '../../../core/i18n/messages';
import { I18nService } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { FindingViewCounts, acceptancesColor } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { PendingCountsService } from '../../../core/services/pending-counts.service';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { TableControlMultiFilter } from '../../../shared/components/table-controls/table-controls.component';
import { hasDraft } from '../../../shared/utils/page-keys';
import { RiskAcceptanceListComponent } from '../../acceptances/risk-acceptance-list/risk-acceptance-list.component';
import { ProjectFindingsComponent } from '../../projects/project-findings/project-findings.component';

type FindingsView = 'todo' | 'dependencies' | 'proposals' | 'acceptances';

interface ViewTab {
  view: FindingsView;
  label: MessageKey;
  subtitle: MessageKey;
  icon: string;
  count: keyof FindingViewCounts;
}

const VIEWS: readonly ViewTab[] = [
  {
    view: 'todo',
    label: 'projectFindings.tabCode',
    subtitle: 'projectFindings.subtitleTodo',
    icon: 'bi-code-slash',
    count: 'code',
  },
  {
    view: 'dependencies',
    label: 'projectFindings.tabDependencies',
    subtitle: 'projectFindings.subtitleDependencies',
    icon: 'bi-box-seam',
    count: 'dependencies',
  },
  {
    view: 'proposals',
    label: 'projectFindings.viewProposals',
    subtitle: 'projectFindings.subtitleProposals',
    icon: 'bi-robot',
    count: 'proposed',
  },
  {
    view: 'acceptances',
    label: 'projectFindings.viewAcceptances',
    subtitle: 'acceptances.subtitle',
    icon: 'bi-shield-exclamation',
    count: 'acceptances',
  },
];

/**
 * The findings of a project (or of every project, at /findings) in views, one per task: the
 * open findings of the code to triage, those of the dependencies (SCA), the proposals of the agents to check, and the accepted risks to
 * renew. The view is in the address (``?view=``), and the views share the project filter.
 */
@Component({
  selector: 'app-findings-page',
  imports: [
    HelpLinkComponent,
    NgTemplateOutlet,
    ProjectFindingsComponent,
    RiskAcceptanceListComponent,
    RouterLink,
    TranslatePipe,
  ],
  templateUrl: './findings-page.component.html',
})
export class FindingsPageComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  private readonly pendingCounts = inject(PendingCountsService);
  private readonly router = inject(Router);

  readonly tabs = VIEWS;
  readonly acceptancesColor = acceptancesColor;

  /** Route parameter :project (undefined at /findings: every project in the scope). */
  readonly project = input<string>();

  /** Query parameters: the view, and the filters a link sets on the list of findings. */
  readonly view = input<string>();
  readonly status = input<string | string[]>();
  readonly severity = input<string | string[]>();
  readonly dimension = input<string | string[]>();
  readonly search = input<string>();

  /**
   * The view shown (an unknown one: the findings to triage). A link to the dependencies
   * (``?dimension=dependencies``) without a view opens theirs.
   */
  readonly tab = computed(() => {
    const view = this.view() ?? (this.dimension() === 'dependencies' ? 'dependencies' : 'todo');
    return VIEWS.find((tab) => tab.view === view) ?? VIEWS[0];
  });

  /** The list shown, whose count and filters are placed in the header of the page. */
  private readonly findingList = viewChild(ProjectFindingsComponent);
  private readonly acceptanceList = viewChild(RiskAcceptanceListComponent);
  readonly list = computed(() => this.findingList() ?? this.acceptanceList());

  constructor() {
    // A link to a finding (?search=finding:12) does not tell its kind: open the view that lists it
    effect(() => {
      const list = this.findingList();
      if (!this.view() && list?.onlyElsewhere()) {
        void this.router.navigate([], {
          queryParams: { view: list.elsewhere()?.view },
          queryParamsHandling: 'merge',
          replaceUrl: true,
        });
      }
    });
  }

  /**
   * The left and right arrows, on a tab, open the previous and next view; the focus follows. Not
   * while a text is being written, which would be lost.
   */
  onTabKey(event: Event, step: 1 | -1): void {
    const tab = VIEWS.indexOf(this.tab()) + step;
    const links = (event.currentTarget as HTMLElement).querySelectorAll<HTMLElement>('a');
    event.preventDefault();
    if (VIEWS[tab] && !hasDraft()) {
      links[tab].focus();
      links[tab].click();
    }
  }

  /** Projects chosen in the filter at /findings (none: every project in the scope). */
  readonly projectFilter = signal<string[]>([]);

  /** Options of the project filter (only at /findings). */
  private readonly knownProjects = rxResource({
    params: () => (this.project() ? undefined : true),
    stream: () => this.api.projects(),
  });
  private readonly projectNames = computed(() =>
    this.knownProjects.hasValue() ? this.knownProjects.value().map((p) => p.project) : [],
  );

  /** Projects the lists are read from: the route project, else the filter (all: no filter). */
  readonly projects = computed<readonly string[]>(() => {
    const project = this.project();
    if (project) {
      return [project];
    }
    const chosen = this.projectFilter();
    const names = this.projectNames();
    return names.length && names.every((name) => chosen.includes(name)) ? [] : chosen;
  });

  readonly projectControl = computed<TableControlMultiFilter | null>(() =>
    this.project()
      ? null
      : {
          key: 'project',
          label: this.i18n.translate('reportTable.project'),
          allLabel: this.i18n.translate('reports.allProjects'),
          values: this.projectFilter(),
          options: [...this.projectNames()]
            .sort((a, b) => a.localeCompare(b))
            .map((name) => ({ value: name, label: name })),
        },
  );

  /** Last page read by the list shown, kept while the next one loads. */
  private readonly loadedPage = linkedSignal<unknown, unknown>({
    source: () => {
      const page: Resource<unknown> | undefined = this.list()?.firstPage;
      return page?.hasValue() ? page.value() : undefined;
    },
    computation: (page, previous) => page ?? previous?.value,
  });

  /**
   * Counts of the tabs, which follow the project filter and the decisions taken. They load again
   * with the list: agents save findings and proposals while the page is open.
   */
  private readonly loadedCounts = rxResource({
    params: () => ({
      projects: this.projects(),
      changes: this.pendingCounts.version(),
      page: this.loadedPage(),
    }),
    stream: ({ params }) => this.api.findingCounts(params.projects),
  });
  /** Kept while they load again. */
  readonly counts = linkedSignal<FindingViewCounts | undefined, FindingViewCounts | null>({
    source: () => (this.loadedCounts.hasValue() ? this.loadedCounts.value() : undefined),
    computation: (counts, previous) => counts ?? previous?.value ?? null,
  });
}
