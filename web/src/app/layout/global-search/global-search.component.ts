import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import {
  Component,
  DestroyRef,
  ElementRef,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Params, Router } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { I18nService, MessageParams } from '../../core/i18n/i18n.service';
import { MessageKey } from '../../core/i18n/messages';
import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { FINDING_STATUS_FILTERS } from '../../core/models/api.models';
import { ApiService } from '../../core/services/api.service';
import { AuthService } from '../../core/services/auth.service';
import { PageSearchService } from '../../core/services/page-search.service';
import { SeverityBadgeComponent } from '../../shared/components/severity-badge/severity-badge.component';
import {
  MAX_SEARCH_CHARS,
  SearchFilters,
  SearchTarget,
  isProjectName,
  parseSearch,
  projectTargets,
} from './search-query';
import {
  Suggestion,
  SuggestionSection,
  describe,
  foundChecklistItem,
  foundFinding,
  foundReport,
  foundRule,
  foundStandard,
} from './search-suggestions';
import {
  checklistSearchText,
  referenceMatches,
  ruleSearchText,
} from '../../shared/utils/reference-search';

/** Characters of a search of the page (those the API accepts). */
const MAX_PAGE_SEARCH_CHARS = 200;

/** Pause after the last key stroke before the findings and reports found are loaded. */
const PREVIEW_DELAY_MS = 300;

/** Findings and reports shown under the field for a search. */
const PREVIEW_FINDINGS = 5;
const PREVIEW_REPORTS = 3;
/** Rules, checklist items and standards shown under the field for a search. */
const PREVIEW_REFERENCES = 3;

/** Title of each group of the list (the actions have none). */
const SECTION_TITLES: Record<SuggestionSection, MessageKey | null> = {
  actions: null,
  findings: 'layout.findings',
  reports: 'layout.reports',
  rules: 'layout.rules',
  checklists: 'layout.checklists',
  standards: 'layout.standards',
};

/** Syntax reminded while the field is empty. */
const SYNTAX: readonly { example: string; label: MessageKey }[] = [
  { example: 'sql injection', label: 'layout.searchHelpText' },
  { example: '"sql injection"', label: 'layout.searchHelpPhrase' },
  { example: 'xss OR csrf', label: 'layout.searchHelpOr' },
  { example: 'R12 · F34', label: 'layout.searchHelpOpen' },
  { example: '5', label: 'layout.searchHelpNumber' },
  { example: 'PY-004 · rule:PY-004', label: 'layout.searchHelpRule' },
  { example: 'F1* · rule:AI*', label: 'layout.searchHelpPrefix' },
  { example: 'xss R12 · xss rule:GEN-007', label: 'layout.searchHelpCombine' },
  { example: 'vuln:lodash · CVE-2026-1234', label: 'layout.searchHelpVulnerabilities' },
  { example: 'project:shop sev:high', label: 'layout.searchHelpFilters' },
  { example: 'status:accepted', label: 'layout.searchHelpStatus' },
  { example: 'date:>=2026-11-01', label: 'layout.searchHelpDate' },
];

/**
 * Search field of the top bar. On a page with a list it filters this list (Ctrl+K, ⌘K);
 * Ctrl+Shift+K, Ctrl+K again or the button of the field search the whole site, until the field loses
 * the focus. On any other page it always searches the whole site.
 *
 * Search of the whole site: plain text searches the findings and the reports (the first ones
 * found are listed under the field) and offers the projects whose name contains it,
 * ``R<n>`` / ``report:<n>`` and ``F<n>`` / ``finding:<n>`` open one of them
 * (``xss R<n>`` searches the report, ``R*`` / ``F*`` list them), ``<n>`` offers both,
 * ``PY-004`` / ``rule:PY-004`` a rule or a checklist item, ``project:``, ``severity:`` and ``status:`` filter, ``*`` lists them all.
 */
@Component({
  selector: 'app-global-search',
  imports: [DatePipe, SeverityBadgeComponent, TranslatePipe],
  templateUrl: './global-search.component.html',
  styleUrl: './global-search.component.css',
  host: { '(document:keydown)': 'onShortcut($event)' },
})
export class GlobalSearchComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);
  private readonly i18n = inject(I18nService);
  readonly page = inject(PageSearchService);

  private readonly field = viewChild.required<ElementRef<HTMLInputElement>>('field');

  readonly maxLength = MAX_SEARCH_CHARS + 100;
  readonly maxPageLength = MAX_PAGE_SEARCH_CHARS;
  readonly syntax = SYNTAX;
  readonly sectionTitles = SECTION_TITLES;

  /** The whole site was asked for while the page has its own search. */
  private readonly siteWanted = signal(false);
  /** The field searches the whole site, not the page. */
  readonly siteScope = computed(() => this.siteWanted() || !this.page.current());
  /** Text of the field: the search of the page or the one of the whole site. */
  readonly text = computed(() =>
    this.siteScope() ? this.query() : (this.page.current()?.value() ?? ''),
  );
  /** Placeholder of the search of the page, null for the whole site. */
  readonly pagePlaceholder = computed(() =>
    this.siteScope()
      ? null
      : this.page.current()?.placeholder() || this.i18n.translate('layout.searchPage'),
  );

  readonly query = signal('');
  /** The query once typing pauses: the findings and reports found are loaded for it. */
  private readonly settled = signal('');
  private previewTimer?: ReturnType<typeof setTimeout>;

  readonly open = signal(false);
  private readonly activeIndex = signal(0);
  /** Error of the last opened target (finding not found...). */
  readonly error = signal<{ label: MessageKey; params: MessageParams } | null>(null);
  readonly busy = signal(false);

  /** Set once the field gets the focus: the projects are loaded then, not with every page. */
  private readonly wanted = signal(false);

  /** Names of the projects the user sees, offered when the text is in one of them. */
  private readonly projects = rxResource({
    params: () => (this.wanted() ? true : undefined),
    stream: () => this.api.projects(),
  });
  private readonly projectNames = computed(() =>
    (this.projects.value() ?? []).map((project) => project.project),
  );

  /** Targets of the typed text the user may open (the findings list needs reports.read). */
  private readonly targets = computed<SearchTarget[]>(() => {
    const query = this.query();
    const names = this.projectNames();
    const searches = parseSearch(query);
    const projects = projectTargets(query, names);
    // A project typed in full comes first: Enter opens it
    const ordered = isProjectName(query, names)
      ? [...projects, ...searches]
      : [...searches, ...projects];
    // So does the id of a rule or of a checklist item ("PY-004")
    const named = this.namedReferences();
    const targets = [
      ...ordered.filter((target) => named.includes(target.kind)),
      ...ordered.filter((target) => !named.includes(target.kind)),
    ];
    return targets.filter((target) =>
      target.kind === 'findings' || target.kind === 'vulnerabilities'
        ? this.auth.can('reports.read')
        : target.kind === 'rules' || target.kind === 'checklists'
          ? this.auth.can('rules.read')
          : target.kind === 'standards'
            ? this.auth.can('standards.read')
            : true,
    );
  });

  /** Searches of the settled query whose first results are listed. */
  private readonly previewed = computed(() => {
    const targets = this.open() ? parseSearch(this.settled()) : [];
    return {
      findings: this.auth.can('reports.read')
        ? targets.find((target) => target.kind === 'findings')
        : undefined,
      reports: targets.find((target) => target.kind === 'reports'),
      rules: this.auth.can('rules.read')
        ? targets.find((target) => target.kind === 'rules')
        : undefined,
      checklists: this.auth.can('rules.read')
        ? targets.find((target) => target.kind === 'checklists')
        : undefined,
      standards: this.auth.can('standards.read')
        ? targets.find((target) => target.kind === 'standards')
        : undefined,
    };
  });

  /** The rules and the checklist items, loaded once the field gets the focus (rules.read). */
  private readonly ruleCatalog = rxResource({
    params: () => (this.wanted() && this.auth.can('rules.read') ? true : undefined),
    stream: () => this.api.customRules(),
  });
  private readonly checklistCatalog = rxResource({
    params: () => (this.wanted() && this.auth.can('rules.read') ? true : undefined),
    stream: () => this.api.checklistItems(),
  });

  /** Lists in which the query is exactly an id. */
  private readonly namedReferences = computed<SearchTarget['kind'][]>(() => {
    const id = this.query().trim().toUpperCase();
    const isNamed = (entry: { id: string }) => entry.id.toUpperCase() === id;
    return [
      ...(this.ruleCatalog.value()?.rules.some(isNamed) ? (['rules'] as const) : []),
      ...(this.checklistCatalog.value()?.checklist_items.some(isNamed)
        ? (['checklists'] as const)
        : []),
    ];
  });

  /** Rules and checklist items found, with the same criteria as their pages. */
  private readonly foundRules = computed(() => {
    const target = this.previewed().rules;
    return target?.kind === 'rules'
      ? (this.ruleCatalog.value()?.rules ?? []).filter((rule) =>
          referenceMatches(rule.id, ruleSearchText(rule), target.search),
        )
      : null;
  });
  private readonly foundChecklistItems = computed(() => {
    const target = this.previewed().checklists;
    return target?.kind === 'checklists'
      ? (this.checklistCatalog.value()?.checklist_items ?? []).filter((item) =>
          referenceMatches(item.id, checklistSearchText(item), target.search),
        )
      : null;
  });

  /** Standards found, their content included (searched by the server). */
  private readonly foundStandards = rxResource({
    params: () => {
      const target = this.previewed().standards;
      return target?.kind === 'standards' ? target.search : undefined;
    },
    stream: ({ params }) => this.api.devStandards(params),
  });

  /** First findings found (every status unless one is typed), worst first. */
  private readonly foundFindings = rxResource({
    params: () => {
      const target = this.previewed().findings;
      return target && { text: target.text, filters: target.filters };
    },
    stream: ({ params }) =>
      this.api.projectFindings({
        project: params.filters.project,
        // Every status unless one is typed: a search finds the accepted findings too
        status: params.filters.status.length ? params.filters.status : [...FINDING_STATUS_FILTERS],
        severity: params.filters.severity,
        reviewType: [],
        search: params.text || undefined,
        limit: PREVIEW_FINDINGS,
        offset: 0,
      }),
  });

  /** Latest reports found. */
  private readonly foundReports = rxResource({
    params: () => {
      const target = this.previewed().reports;
      return target && { text: target.text, filters: target.filters };
    },
    stream: ({ params }) =>
      this.api.reports({
        project: params.filters.project ? [params.filters.project] : [],
        risk_level: params.filters.severity,
        search: params.text || undefined,
        limit: PREVIEW_REPORTS,
        offset: 0,
      }),
  });

  readonly loading = computed(
    () =>
      this.busy() ||
      this.foundFindings.isLoading() ||
      this.foundReports.isLoading() ||
      this.foundStandards.isLoading(),
  );

  /** Entries of the list: what to open, then the findings and the reports found. */
  readonly suggestions = computed<Suggestion[]>(() => {
    // Results of an older query are not shown with the new one
    const current = this.query() === this.settled();
    const findings = current && this.foundFindings.hasValue() ? this.foundFindings.value() : null;
    const reports = current && this.foundReports.hasValue() ? this.foundReports.value() : [];
    const rules = current ? this.foundRules() : null;
    const items = current ? this.foundChecklistItems() : null;
    const standards =
      current && this.foundStandards.hasValue() ? this.foundStandards.value().standards : null;
    const counts: Partial<Record<SearchTarget['kind'], number | undefined>> = {
      findings: findings?.total,
      rules: rules?.length,
      checklists: items?.length,
      standards: standards?.length,
    };
    return [
      ...this.targets().map((target) => describe(target, counts[target.kind])),
      ...(findings?.findings ?? []).map(foundFinding),
      ...reports.map(foundReport),
      ...(rules ?? []).slice(0, PREVIEW_REFERENCES).map(foundRule),
      ...(items ?? []).slice(0, PREVIEW_REFERENCES).map(foundChecklistItem),
      ...(standards ?? []).slice(0, PREVIEW_REFERENCES).map(foundStandard),
    ];
  });

  /** The entries by group, each with its place in the whole list (keyboard selection). */
  readonly groups = computed(() => {
    const entries = this.suggestions().map((suggestion, index) => ({ suggestion, index }));
    return (['actions', 'findings', 'reports', 'rules', 'checklists', 'standards'] as const)
      .map((section) => ({
        section,
        entries: entries.filter((entry) => entry.suggestion.section === section),
      }))
      .filter((group) => group.entries.length);
  });

  /** Entry selected with the arrows (kept within the list when it shrinks). */
  readonly active = computed(() =>
    Math.min(this.activeIndex(), Math.max(this.suggestions().length - 1, 0)),
  );

  constructor() {
    this.page.connectField(() => this.focusScope(false));
    inject(DestroyRef).onDestroy(() => {
      clearTimeout(this.previewTimer);
      this.page.connectField(null);
    });
  }

  onFocus(): void {
    if (this.siteScope()) {
      // Kept until the blur: a list that loads meanwhile does not take the text being typed
      this.siteWanted.set(true);
      this.wanted.set(true);
      this.open.set(true);
    }
  }

  /** Focus the field to search the whole site, or the page when it has a list. */
  focusScope(site: boolean): void {
    const field = this.field().nativeElement;
    this.siteWanted.set(site);
    this.open.set(false);
    this.error.set(null);
    // The binding does not write a value it already wrote, even once the user typed another one
    field.value = this.text();
    field.focus();
    field.select();
    this.onFocus();
  }

  /** Close the list and go back to the page when the focus leaves the field and its list. */
  onFocusOut(event: FocusEvent): void {
    const next = event.relatedTarget as Node | null;
    if (!next || !(event.currentTarget as HTMLElement).contains(next)) {
      this.open.set(false);
      // Still the active element when only the window lost the focus: the scope is kept
      if (document.activeElement !== this.field().nativeElement) {
        this.siteWanted.set(false);
      }
    }
  }

  onInput(event: Event): void {
    const value = (event.target as HTMLInputElement).value;
    if (!this.siteScope()) {
      this.page.current()?.change(value);
      return;
    }
    this.query.set(value);
    this.activeIndex.set(0);
    this.error.set(null);
    this.open.set(true);
    clearTimeout(this.previewTimer);
    this.previewTimer = setTimeout(() => this.settled.set(value), PREVIEW_DELAY_MS);
  }

  /** Empty the field and give it the focus back (whole site: with the syntax reminder shown). */
  clear(): void {
    if (!this.siteScope()) {
      this.field().nativeElement.value = '';
      this.page.current()?.change('');
      this.field().nativeElement.focus();
      return;
    }
    clearTimeout(this.previewTimer);
    this.query.set('');
    this.settled.set('');
    this.activeIndex.set(0);
    this.error.set(null);
    this.field().nativeElement.focus();
    this.open.set(true);
  }

  select(index: number): void {
    this.activeIndex.set(index);
  }

  onKeydown(event: KeyboardEvent): void {
    if (!this.siteScope()) {
      return;
    }
    const count = this.suggestions().length;
    switch (event.key) {
      case 'ArrowDown':
        event.preventDefault();
        this.open.set(true);
        this.activeIndex.set(count ? (this.active() + 1) % count : 0);
        break;
      case 'ArrowUp':
        event.preventDefault();
        this.activeIndex.set(count ? (this.active() - 1 + count) % count : 0);
        break;
      case 'Enter': {
        event.preventDefault();
        const chosen = this.suggestions()[this.active()];
        if (chosen) {
          void this.go(chosen.target);
        }
        break;
      }
      case 'Escape':
        if (this.open()) {
          // The layout closes its menu on Escape too: the list closes first
          event.stopPropagation();
          this.open.set(false);
        }
        break;
    }
  }

  /**
   * Ctrl+K (⌘K) searches the page, Ctrl+Shift+K the whole site, wherever the focus is. Some browsers
   * keep Ctrl+Shift+K for themselves: Ctrl+K again, in the field, switches too.
   */
  onShortcut(event: KeyboardEvent): void {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (event.repeat) {
        return;
      }
      const focused = document.activeElement === this.field().nativeElement;
      this.focusScope(event.shiftKey || (focused && !this.siteScope()));
    }
  }

  /** Open a target; the list closes once the page is shown. */
  async go(target: SearchTarget): Promise<void> {
    this.error.set(null);
    switch (target.kind) {
      case 'report':
        await this.router.navigate(['/reports', target.id], {
          queryParams: target.text ? { search: target.text } : {},
        });
        break;
      case 'reports':
        await this.router.navigate(['/reports'], {
          queryParams: reportParams(target.text, target.filters),
        });
        break;
      case 'findings':
        await this.router.navigate(
          target.filters.project
            ? ['/projects', target.filters.project, 'findings']
            : ['/findings'],
          { queryParams: findingParams(target.text, target.filters) },
        );
        break;
      case 'project':
        await this.router.navigate(['/projects', target.name]);
        break;
      case 'projectFindings':
        await this.router.navigate(['/projects', target.name, 'findings']);
        break;
      case 'projectReports':
        await this.router.navigate(['/reports'], { queryParams: { project: target.name } });
        break;
      case 'rules':
        await this.router.navigate(['/rules'], { queryParams: { search: target.search } });
        break;
      case 'checklists':
        await this.router.navigate(['/checklists'], { queryParams: { search: target.search } });
        break;
      case 'standards':
        await this.router.navigate(['/standards'], { queryParams: { search: target.search } });
        break;
      case 'vulnerabilities':
        await this.router.navigate(['/vulnerabilities'], {
          queryParams: { search: target.search },
        });
        break;
      case 'finding':
        if (!(await this.openFinding(target.id, target.project))) {
          return;
        }
        break;
    }
    this.open.set(false);
    this.field().nativeElement.blur();
  }

  /**
   * Open a finding among the findings of its project (searched "finding:<id>", shown whatever its
   * status); false when it cannot be shown.
   */
  private async openFinding(id: number, project?: string): Promise<boolean> {
    this.busy.set(true);
    try {
      const name = project ?? (await firstValueFrom(this.api.projectFinding(id))).project;
      await this.router.navigate(['/projects', name, 'findings'], {
        queryParams: { search: `finding:${id}` },
      });
      return true;
    } catch (error) {
      const missing = error instanceof HttpErrorResponse && error.status === 404;
      this.error.set({
        label: missing ? 'layout.searchFindingNotFound' : 'layout.searchError',
        params: { id },
      });
      this.open.set(true);
      return false;
    } finally {
      this.busy.set(false);
    }
  }
}

/**
 * Query parameters of the findings page for a search (empty values left out): every status
 * unless one is typed, as counted under the field.
 */
function findingParams(text: string, filters: SearchFilters): Params {
  return {
    search: text || undefined,
    status: filters.status.length ? filters.status : [...FINDING_STATUS_FILTERS],
    severity: filters.severity.length ? filters.severity : undefined,
  };
}

/** Query parameters of the reports page for a search (empty values left out). */
function reportParams(text: string, filters: SearchFilters): Params {
  return {
    search: text || undefined,
    project: filters.project,
    risk: filters.severity.length ? filters.severity : undefined,
  };
}
