import { Component, computed, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { I18nService } from '../../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../../core/i18n/translate.pipe';
import { ProjectRisk, RiskLevel } from '../../../../core/models/api.models';
import { FIELD_LABELS } from '../../project-profile/profile-labels';
import { PROOF_LABELS, PROOF_STATE_LABELS, RISK_LEVEL_LABELS } from '../framework-labels';

/** Color of each level: readable in both themes. */
const LEVEL_COLORS: Record<RiskLevel, string> = {
  low: 'text-bg-success',
  moderate: 'text-bg-warning',
  high: 'text-bg-danger',
  critical: 'text-bg-danger',
};

/** Estimated inherent and residual risks of a project, and what lowers the first to the second. */
@Component({
  selector: 'app-project-risk',
  imports: [RouterLink, TranslatePipe],
  templateUrl: './project-risk.component.html',
  styleUrl: './project-risk.component.css',
})
export class ProjectRiskComponent {
  private readonly i18n = inject(I18nService);

  readonly project = input.required<string>();
  readonly risk = input.required<ProjectRisk>();

  readonly levels = computed(() => {
    const { inherent, residual } = this.risk();
    return [
      {
        id: 'inherent',
        title: 'risk.inherent' as const,
        help: 'risk.inherentHelp' as const,
        level: inherent,
      },
      {
        id: 'residual',
        title: 'risk.residual' as const,
        help: 'risk.residualHelp' as const,
        level: residual,
      },
    ].map((item) => ({
      ...item,
      label: item.level ? RISK_LEVEL_LABELS[item.level] : ('risk.unknown' as const),
      color: item.level ? LEVEL_COLORS[item.level] : 'text-bg-secondary',
    }));
  });
  readonly missing = computed(() =>
    this.risk()
      .missing.map((field) => this.i18n.translate(FIELD_LABELS[field]))
      .join(', '),
  );
  readonly proofs = computed(() =>
    this.risk().proofs.map((proof) => ({
      ...proof,
      label: PROOF_LABELS[proof.id],
      stateLabel: PROOF_STATE_LABELS[proof.state],
      met: proof.state === 'met',
      // The number of findings says more than "missing"
      serious: proof.id === 'no_serious_finding' && proof.state !== 'met',
    })),
  );
}
