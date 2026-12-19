import { Component, computed, inject, input, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { SEVERITY_META } from '../../../core/constants/labels';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { PolicyViolation } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';

/** Label of each rule a gate may find broken. */
const RULE_LABELS: Record<PolicyViolation['rule'], MessageKey> = {
  fail_on: 'projects.gateRule.fail_on',
  max_open: 'projects.gateRule.max_open',
  max_age: 'projects.gateRule.max_age',
  blocked_category: 'projects.gateRule.blocked_category',
  blocked_cwe: 'projects.gateRule.blocked_cwe',
  blocked_rule: 'projects.gateRule.blocked_rule',
};

/** Security gate of one project: passed or blocked, by which policy, and each broken rule. */
@Component({
  selector: 'app-project-gate',
  imports: [SeverityBadgeComponent, TranslatePipe],
  templateUrl: './project-gate.component.html',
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

  /** Folded at first, like the other cards of the project page: the header gives the state. */
  readonly expanded = signal(false);

  toggle(): void {
    this.expanded.update((expanded) => !expanded);
  }

  /** Reload after a change elsewhere on the page (policy, triage). */
  reload(): void {
    this.gate.reload();
  }
}
