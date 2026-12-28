import { Component, computed, inject, input, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { firstValueFrom } from 'rxjs';
import { SEVERITY_META } from '../../../core/constants/labels';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { PolicyViolation } from '../../../core/models/api.models';
import { ApiService, saveBlob } from '../../../core/services/api.service';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';

/** Label of each rule a gate may find broken. */
const RULE_LABELS: Record<PolicyViolation['rule'], MessageKey> = {
  fail_on: 'projects.gateRule.fail_on',
  max_open: 'projects.gateRule.max_open',
  max_age: 'projects.gateRule.max_age',
  blocked_category: 'projects.gateRule.blocked_category',
  blocked_cwe: 'projects.gateRule.blocked_cwe',
  blocked_rule: 'projects.gateRule.blocked_rule',
  incomplete_scan: 'projects.gateRule.incomplete_scan',
};

/**
 * Security gate of one project: passed or blocked, by which policy, and each broken rule, with
 * the SARIF export of the project. The card fills the height of its row.
 */
@Component({
  selector: 'app-project-gate',
  imports: [SeverityBadgeComponent, TranslatePipe],
  templateUrl: './project-gate.component.html',
  styleUrl: './project-gate.component.css',
  host: { class: 'd-block h-100' },
})
export class ProjectGateComponent {
  private readonly api = inject(ApiService);

  readonly project = input.required<string>();
  readonly ruleLabels = RULE_LABELS;
  readonly severityMeta = SEVERITY_META;

  readonly gate = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.projectGate(params),
  });

  /** Whether the gate passes (null while loading or after an error), for the page title. */
  readonly passed = computed(() => (this.gate.hasValue() ? this.gate.value().passed : null));

  readonly exporting = signal(false);
  readonly exportError = signal(false);

  /** Reload after a change elsewhere on the page (policy, triage). */
  reload(): void {
    this.gate.reload();
  }

  /** Download the open findings of the project for the tools that read SARIF. */
  async exportSarif(): Promise<void> {
    const project = this.project();
    this.exporting.set(true);
    this.exportError.set(false);
    try {
      const blob = await firstValueFrom(this.api.sarif({ project }));
      saveBlob(blob, `${project.replace(/[^\w.-]+/g, '_')}.sarif`);
    } catch {
      this.exportError.set(true);
    } finally {
      this.exporting.set(false);
    }
  }
}
