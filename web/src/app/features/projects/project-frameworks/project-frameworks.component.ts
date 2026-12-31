import { DatePipe } from '@angular/common';
import { Component, ElementRef, computed, inject, input, signal, viewChild } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { FormField, form, maxLength } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { FrameworkId, RequirementStatus } from '../../../core/models/api.models';
import { ApiService, saveBlob } from '../../../core/services/api.service';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';

import { FRAMEWORK_LABELS, REQUIREMENT_STATUS_LABELS, requirementTitle } from './framework-labels';
import { ReportOptions, createReportPdf, reportFilename } from './framework-report-pdf';
import { ProjectRiskComponent } from './project-risk/project-risk.component';

/** Longest recipient or author of a report. */
const MAX_NAME_CHARS = 100;

/** Icon and color of each state. "Not checked" never looks like a success. */
const STATUS_META: Record<RequirementStatus, { icon: string; color: string }> = {
  findings: {
    icon: 'bi-x-circle-fill',
    color: 'text-danger',
  },
  reviewed: {
    icon: 'bi-check-circle-fill',
    color: 'text-success',
  },
  partial: {
    icon: 'bi-circle-half',
    color: 'text-warning-emphasis',
  },
  not_assessed: {
    icon: 'bi-question-circle',
    color: 'text-body-secondary',
  },
  manual: {
    icon: 'bi-person',
    color: 'text-body-secondary',
  },
};

/**
 * Page of one project against the security frameworks, on its default branch: for each requirement, the
 * open findings that break it and what the latest full review checked.
 */
@Component({
  selector: 'app-project-frameworks',
  imports: [
    DatePipe,
    FormField,
    HelpLinkComponent,
    ProjectRiskComponent,
    RefreshButtonComponent,
    RouterLink,
    SeverityBadgeComponent,
    TranslatePipe,
  ],
  templateUrl: './project-frameworks.component.html',
  styleUrl: './project-frameworks.component.css',
})
export class ProjectFrameworksComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);

  /** Route parameter :project */
  readonly project = input.required<string>();
  /** Query parameter ?framework= (none or unknown: the OWASP Top 10). */
  readonly frameworkId = input<string>(undefined, { alias: 'framework' });

  readonly labels = FRAMEWORK_LABELS;

  readonly summary = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.projectFrameworks(params),
  });

  readonly selected = computed<FrameworkId>(() =>
    this.frameworkId() === 'cra-annex-1' ? 'cra-annex-1' : 'owasp-top10-2025',
  );
  readonly framework = computed(() =>
    this.summary.hasValue()
      ? this.summary.value().frameworks.find((item) => item.id === this.selected())
      : undefined,
  );

  /** Requirements of the shown framework, with the message key of their title. */
  readonly rows = computed(() => {
    const framework = this.framework();
    return (framework?.requirements ?? []).map((requirement) => ({
      ...requirement,
      title: requirementTitle(this.selected(), requirement.id),
      label: REQUIREMENT_STATUS_LABELS[requirement.status],
      meta: STATUS_META[requirement.status],
    }));
  });

  /** Modal dialog hosting the options of the PDF report. */
  private readonly reportDialog = viewChild<ElementRef<HTMLDialogElement>>('reportDialog');
  /** The findings and the URLs are left out unless a person asks for them: the report is sent out. */
  readonly options = signal<ReportOptions>({
    recipient: '',
    author: '',
    findings: false,
    urls: false,
  });
  readonly reportForm = form(this.options, (path) => {
    maxLength(path.recipient, MAX_NAME_CHARS);
    maxLength(path.author, MAX_NAME_CHARS);
  });
  readonly creating = signal(false);
  readonly reportError = signal<Message | null>(null);

  openReport(): void {
    const dialog = this.reportDialog()?.nativeElement;
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
  }

  closeReport(): void {
    this.reportDialog()?.nativeElement.close();
  }

  /** Create the PDF in the browser, from the state of the project at that moment. */
  async downloadReport(event: Event): Promise<void> {
    event.preventDefault();
    if (this.creating() || this.reportForm().invalid()) {
      return;
    }
    const { recipient, author, findings, urls } = this.options();
    this.creating.set(true);
    this.reportError.set(null);
    try {
      const [report, profile, about] = await Promise.all([
        firstValueFrom(this.api.projectFrameworksReport(this.project())),
        firstValueFrom(this.api.projectProfile(this.project())),
        firstValueFrom(this.api.about()),
      ]);
      const blob = await createReportPdf(
        report,
        profile,
        { recipient: recipient.trim(), author: author.trim(), findings, urls },
        about.version,
        this.i18n.language(),
        (key) => this.i18n.translate(key),
      );
      saveBlob(blob, reportFilename(report));
      this.closeReport();
    } catch {
      this.reportError.set(msg('auditReport.failed'));
    } finally {
      this.creating.set(false);
    }
  }
}
