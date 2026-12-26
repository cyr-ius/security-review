import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, form, maxLength, required } from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { SEVERITY_META } from '../../../core/constants/labels';
import { I18nService, Message, msg, serverDetail } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import {
  PendingProject,
  ProjectRenamed,
  ProjectSummary,
  SEVERITIES,
  SEVERITY_RANK,
  Severity,
  SeverityCounts,
  openFindingsQuery,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { PendingCountsService } from '../../../core/services/pending-counts.service';
import { ProjectMembersComponent } from '../project-members/project-members.component';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';
import { SeverityCountsComponent } from '../../../shared/components/severity-counts/severity-counts.component';
import { SortHeaderComponent } from '../../../shared/components/sort-header/sort-header.component';
import {
  TableControlMultiFilter,
  TableControlMultiFilterChange,
  knownValues,
  matchesFilter,
  TableControlsComponent,
} from '../../../shared/components/table-controls/table-controls.component';
import { RowNavigationDirective } from '../../../shared/directives/row-navigation.directive';
import { TableSort } from '../../../shared/utils/table-sort';
import { filterAndSortRows } from '../../../shared/utils/table-utils';
import { reloadOnReturn } from '../../../shared/utils/reload-on-return';

/** Longest project name accepted by the server (token_store._clean_project). */
const MAX_PROJECT_CHARS = 200;

/** Dashboard: every project with its open findings. */
@Component({
  selector: 'app-project-list',
  imports: [
    HelpLinkComponent,
    RouterLink,
    DatePipe,
    FormField,
    ProjectMembersComponent,
    SeverityBadgeComponent,
    SeverityCountsComponent,
    RefreshButtonComponent,
    RowNavigationDirective,
    SortHeaderComponent,
    TableControlsComponent,
    TranslatePipe,
  ],
  templateUrl: './project-list.component.html',
  styleUrl: './project-list.component.css',
})
export class ProjectListComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  private readonly auth = inject(AuthService);
  private readonly pendingCounts = inject(PendingCountsService);
  /** Modal dialog hosting the creation form. */
  private readonly createDialog = viewChild<ElementRef<HTMLDialogElement>>('createDialog');
  /** Modal dialog hosting the rename form. */
  private readonly renameDialog = viewChild<ElementRef<HTMLDialogElement>>('renameDialog');
  /** Modal dialog hosting the members of one project. */
  private readonly membersDialog = viewChild<ElementRef<HTMLDialogElement>>('membersDialog');

  /** A user with projects.create may create a new project, which it then reads. */
  readonly canCreate = computed(() => this.auth.can('projects.create'));
  readonly newProject = signal({ project: '' });
  readonly newProjectForm = form(this.newProject, (path) => {
    required(path.project);
    maxLength(path.project, MAX_PROJECT_CHARS);
  });
  /** Project being renamed in the modal, and its new name. */
  readonly renameProjectName = signal<string | null>(null);
  readonly rename = signal({ name: '' });
  readonly renameForm = form(this.rename, (path) => {
    required(path.name);
    maxLength(path.name, MAX_PROJECT_CHARS);
  });
  readonly renaming = signal(false);
  readonly renameError = signal<Message | null>(null);
  /** A user with projects.delete may delete or rename a project and everything that refers
   * to it. */
  readonly canDelete = computed(() => this.auth.can('projects.delete'));
  /** Giving access to an existing project also takes users.manage, as giving a role does. */
  readonly canGrantAccess = computed(() => this.auth.can('users.manage'));
  /** A user with users.manage sees and changes the members of a project and their permissions,
   * and blocks or allows again its autojoin (projects.create alone never does). */
  readonly canManageMembers = computed(() => this.auth.can('users.manage'));
  /** The row actions: the members and blocking the autojoin (users.manage), renaming and
   * deleting (projects.delete). */
  readonly hasActions = computed(() => this.canManageMembers() || this.canDelete());
  /** Project whose members are shown in the modal. */
  readonly membersProject = signal<string | null>(null);
  readonly creating = signal(false);
  /** Project being deleted (its row button shows a spinner). */
  readonly deleting = signal<string | null>(null);
  /** Project whose autojoin is being changed (its row button shows a spinner). */
  readonly switchingAutojoin = signal<string | null>(null);
  readonly error = signal<Message | null>(null);
  readonly createError = signal<Message | null>(null);
  readonly notice = signal<Message | null>(null);

  readonly severities = SEVERITIES;
  readonly severityMeta = SEVERITY_META;
  readonly findingsQuery = openFindingsQuery;

  readonly projects = rxResource({ stream: () => this.api.projects() });
  /** Projects requested by the MCP agent of a user, approved or rejected by the holders of
   * projects.create (not loaded for the others). */
  readonly pending = rxResource({
    params: () => (this.canCreate() ? true : undefined),
    stream: () => this.api.pendingProjects(),
  });
  readonly deciding = signal(false);

  /** Label of the token that filed a request without a user (``token:<label>`` in the
   * request), or null. */
  tokenLabel(requestedWith: string | null): string | null {
    return requestedWith?.startsWith('token:') ? requestedWith.slice('token:'.length) : null;
  }

  constructor() {
    reloadOnReturn(() => this.reload());
  }
  readonly pendingError = signal<Message | null>(null);

  readonly search = signal('');
  readonly sort = new TableSort<'name' | 'gate' | 'risk' | 'activity'>(
    'projects',
    ['name', 'gate', 'risk', 'activity'],
    'risk',
    'desc',
  );
  readonly severityFilter = signal<(Severity | 'none')[]>([]);
  readonly gateFilter = signal<('passed' | 'blocked')[]>([]);
  readonly exposureFilter = signal<('internet' | 'other')[]>([]);
  readonly filters = computed<TableControlMultiFilter[]>(() => [
    {
      key: 'severity',
      label: this.i18n.translate('projects.worst'),
      allLabel: this.i18n.translate('common.all'),
      values: this.severityFilter(),
      options: [
        ...SEVERITIES.map((severity) => ({
          value: severity,
          label: this.i18n.translate(this.severityMeta[severity].label),
        })),
        { value: 'none', label: this.i18n.translate('projects.none') },
      ],
    },
    {
      key: 'gate',
      label: this.i18n.translate('projects.gate'),
      allLabel: this.i18n.translate('common.all'),
      values: this.gateFilter(),
      options: [
        { value: 'passed', label: this.i18n.translate('projects.gatePassed') },
        { value: 'blocked', label: this.i18n.translate('projects.gateBlocked') },
      ],
    },
    {
      key: 'exposure',
      label: this.i18n.translate('profile.exposure'),
      allLabel: this.i18n.translate('common.all'),
      values: this.exposureFilter(),
      options: [
        { value: 'internet', label: this.i18n.translate('profile.exposed') },
        { value: 'other', label: this.i18n.translate('projects.otherExposure') },
      ],
    },
  ]);

  /** Open findings of every project added up. */
  readonly totals = computed<SeverityCounts>(() => {
    const totals = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as SeverityCounts;
    for (const project of this.projects.value() ?? []) {
      for (const severity of SEVERITIES) {
        totals[severity] += project.open_findings_by_severity[severity];
      }
    }
    return totals;
  });

  readonly visible = computed(() => {
    const severity = this.severityFilter();
    const gate = this.gateFilter();
    const exposure = this.exposureFilter();
    const rows = (this.projects.value() ?? []).filter(
      (project) =>
        matchesFilter(severity, project.worst_open_severity ?? 'none') &&
        matchesFilter(gate, project.gate_passed ? 'passed' : 'blocked') &&
        matchesFilter(exposure, project.internet_exposed ? 'internet' : 'other'),
    );
    const sort = this.sort.key();
    return filterAndSortRows(
      rows,
      this.search(),
      this.sort.direction(),
      (project) => project.project,
      (a, b) => {
        if (sort === 'name') {
          return a.project.localeCompare(b.project, undefined, {
            numeric: true,
            sensitivity: 'base',
          });
        }
        if (sort === 'gate') {
          return (
            Number(!a.gate_passed) - Number(!b.gate_passed) ||
            a.gate_blocking_findings - b.gate_blocking_findings
          );
        }
        if (sort === 'activity') {
          return (a.last_report_at ?? '').localeCompare(b.last_report_at ?? '');
        }
        return (
          rank(a.worst_open_severity) - rank(b.worst_open_severity) ||
          a.open_findings_total - b.open_findings_total
        );
      },
    );
  });

  /** Opens the creation modal with an empty form. */
  openCreate(): void {
    this.newProject.set({ project: '' });
    this.createError.set(null);
    const dialog = this.createDialog()?.nativeElement;
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
  }

  closeCreate(): void {
    this.createDialog()?.nativeElement.close();
  }

  /** Opens the modal of the members of a project. */
  openMembers(project: string): void {
    this.membersProject.set(project);
    const dialog = this.membersDialog()?.nativeElement;
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
  }

  closeMembers(): void {
    this.membersDialog()?.nativeElement.close();
  }

  /** Create the project of the form; the session then reads it (its grants are reloaded). */
  async createProject(event: Event): Promise<void> {
    event.preventDefault();
    const project = this.newProject().project.trim();
    if (this.newProjectForm().invalid() || !project) {
      return;
    }
    this.creating.set(true);
    this.createError.set(null);
    this.notice.set(null);
    this.error.set(null);
    try {
      const created = await firstValueFrom(this.api.createProject(project));
      this.closeCreate();
      this.notice.set(msg('projects.created', { project: created.project }));
      this.auth.setIdentity(await firstValueFrom(this.api.me()));
      this.projects.reload();
    } catch (error: unknown) {
      this.createError.set(
        error instanceof HttpErrorResponse && typeof error.error?.detail === 'string'
          ? serverDetail(error.error.detail)
          : msg('projects.createFailed'),
      );
    } finally {
      this.creating.set(false);
    }
  }

  /** Reload the projects and the pending projects. */
  reload(): void {
    this.projects.reload();
    this.pending.reload();
  }

  async approve(request: PendingProject): Promise<void> {
    const { id, project, existing } = request;
    const confirm = existing ? 'projects.confirmApproveAccess' : 'projects.confirmApprove';
    if (!window.confirm(this.i18n.translate(confirm, { project }))) {
      return;
    }
    await this.decide(async () => {
      const { granted_to: user } = await firstValueFrom(this.api.approvePendingProject(id));
      if (!user) {
        return msg('projects.approvedNoUser', { project });
      }
      return existing
        ? msg('projects.approvedAccess', { project, user })
        : msg('projects.approved', { project, user });
    });
  }

  async reject(request: PendingProject): Promise<void> {
    const { id, project } = request;
    if (!window.confirm(this.i18n.translate('projects.confirmReject', { project }))) {
      return;
    }
    await this.decide(async () => {
      await firstValueFrom(this.api.rejectPendingProject(id));
      return msg('projects.rejected', { project });
    });
  }

  /** Apply a decision on a pending project, show its outcome and refresh both lists. */
  private async decide(action: () => Promise<Message>): Promise<void> {
    if (this.deciding()) {
      return;
    }
    this.deciding.set(true);
    this.pendingError.set(null);
    this.notice.set(null);
    try {
      this.notice.set(await action());
    } catch (error: unknown) {
      this.pendingError.set(
        error instanceof HttpErrorResponse && error.status === 404
          ? msg('projects.pendingGone')
          : error instanceof HttpErrorResponse && typeof error.error?.detail === 'string'
            ? serverDetail(error.error.detail)
            : msg('projects.pendingFailed'),
      );
    } finally {
      this.deciding.set(false);
      this.reload();
      // The badge of the Projects entry in the sidebar counts the requests left
      this.pendingCounts.changed();
    }
  }

  /** Block the autojoin of a project, or allow it again: while it is blocked, the holders of
   * projects.autojoin wait for an approval to join it. */
  async toggleAutojoin(project: ProjectSummary): Promise<void> {
    if (this.switchingAutojoin()) {
      return;
    }
    this.switchingAutojoin.set(project.project);
    this.error.set(null);
    this.notice.set(null);
    try {
      const changed = await firstValueFrom(
        this.api.setProjectAutojoin(project.project, !project.autojoin_blocked),
      );
      this.notice.set(
        msg(
          changed.autojoin_blocked
            ? 'projects.autojoinBlockedDone'
            : 'projects.autojoinAllowedDone',
          {
            project: changed.project,
          },
        ),
      );
      this.projects.reload();
    } catch (error: unknown) {
      this.error.set(
        error instanceof HttpErrorResponse && typeof error.error?.detail === 'string'
          ? serverDetail(error.error.detail)
          : msg('projects.autojoinFailed'),
      );
    } finally {
      this.switchingAutojoin.set(null);
    }
  }

  /** Opens the rename modal of a project, its current name filled in. */
  openRename(project: string): void {
    this.renameProjectName.set(project);
    this.rename.set({ name: project });
    this.renameError.set(null);
    const dialog = this.renameDialog()?.nativeElement;
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
  }

  closeRename(): void {
    this.renameDialog()?.nativeElement.close();
  }

  /** Rename the project of the modal; the session then reads it under its new name. */
  async renameProject(event: Event): Promise<void> {
    event.preventDefault();
    const project = this.renameProjectName();
    const name = this.rename().name.trim();
    if (!project || this.renameForm().invalid() || !name || this.renaming()) {
      return;
    }
    this.renaming.set(true);
    this.renameError.set(null);
    this.notice.set(null);
    this.error.set(null);
    try {
      const renamed: ProjectRenamed = await firstValueFrom(this.api.renameProject(project, name));
      this.closeRename();
      this.notice.set(
        msg('projects.renamed', {
          previous: renamed.previous_name,
          project: renamed.project,
          reports: renamed.reports,
          findings: renamed.findings,
          tokens: renamed.tokens_changed,
        }),
      );
      this.auth.setIdentity(await firstValueFrom(this.api.me()));
      this.projects.reload();
    } catch (error: unknown) {
      this.renameError.set(
        error instanceof HttpErrorResponse && typeof error.error?.detail === 'string'
          ? serverDetail(error.error.detail)
          : msg('projects.renameFailed'),
      );
    } finally {
      this.renaming.set(false);
    }
  }

  /** Delete a project with its reports, findings and references, after a confirmation. */
  async deleteProject(project: string): Promise<void> {
    if (
      this.deleting() ||
      !window.confirm(this.i18n.translate('projects.confirmDelete', { project }))
    ) {
      return;
    }
    this.deleting.set(project);
    this.error.set(null);
    this.notice.set(null);
    try {
      const deleted = await firstValueFrom(this.api.deleteProject(project));
      this.notice.set(
        msg('projects.deleted', {
          project: deleted.project,
          reports: deleted.reports,
          findings: deleted.findings,
          tokens: deleted.tokens_revoked,
        }),
      );
      this.auth.setIdentity(await firstValueFrom(this.api.me()));
      this.projects.reload();
    } catch (error: unknown) {
      this.error.set(
        error instanceof HttpErrorResponse && typeof error.error?.detail === 'string'
          ? serverDetail(error.error.detail)
          : msg('projects.deleteFailed'),
      );
    } finally {
      this.deleting.set(null);
    }
  }

  onProjectTableFilter({ key, values }: TableControlMultiFilterChange): void {
    if (key === 'severity') {
      this.severityFilter.set(knownValues(values, [...SEVERITIES, 'none' as const]));
    }
    if (key === 'gate') {
      this.gateFilter.set(knownValues(values, ['passed', 'blocked'] as const));
    }
    if (key === 'exposure') {
      this.exposureFilter.set(knownValues(values, ['internet', 'other'] as const));
    }
  }
}

function rank(severity: Severity | null): number {
  return severity ? SEVERITY_RANK[severity] : -1;
}
