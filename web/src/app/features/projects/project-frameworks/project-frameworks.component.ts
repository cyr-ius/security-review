import { DatePipe } from '@angular/common';
import { Component, computed, inject, input } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { FrameworkId, RequirementStatus } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';

/** Name of each framework, and prefix of the message keys of its requirements. */
const FRAMEWORK_LABELS: Record<FrameworkId, 'frameworks.owasp' | 'frameworks.cra'> = {
  'owasp-top10-2025': 'frameworks.owasp',
  'cra-annex-1': 'frameworks.cra',
};

/** Label, icon and color of each state. "Not checked" never looks like a success. */
const STATUS_META: Record<RequirementStatus, { label: MessageKey; icon: string; color: string }> = {
  findings: {
    label: 'frameworks.status.findings',
    icon: 'bi-x-circle-fill',
    color: 'text-danger',
  },
  reviewed: {
    label: 'frameworks.status.reviewed',
    icon: 'bi-check-circle-fill',
    color: 'text-success',
  },
  partial: {
    label: 'frameworks.status.partial',
    icon: 'bi-circle-half',
    color: 'text-warning-emphasis',
  },
  not_assessed: {
    label: 'frameworks.status.not_assessed',
    icon: 'bi-question-circle',
    color: 'text-body-secondary',
  },
  manual: {
    label: 'frameworks.status.manual',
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
    HelpLinkComponent,
    RefreshButtonComponent,
    RouterLink,
    SeverityBadgeComponent,
    TranslatePipe,
  ],
  templateUrl: './project-frameworks.component.html',
})
export class ProjectFrameworksComponent {
  private readonly api = inject(ApiService);

  /** Route parameter :project */
  readonly project = input.required<string>();
  /** Query parameter ?framework= (none or unknown: the OWASP Top 10). */
  readonly frameworkId = input<string>(undefined, { alias: 'framework' });

  readonly labels = FRAMEWORK_LABELS;
  readonly statusMeta = STATUS_META;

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
      title: `${FRAMEWORK_LABELS[this.selected()]}.${requirement.id}` as MessageKey,
      meta: STATUS_META[requirement.status],
    }));
  });
}
