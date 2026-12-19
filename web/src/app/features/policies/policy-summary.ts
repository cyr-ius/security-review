import { SEVERITY_META } from '../../core/constants/labels';
import { I18nService } from '../../core/i18n/i18n.service';
import { DimensionRules, PolicyRules, SEVERITIES } from '../../core/models/api.models';

/** Short text of the limits of one dimension of a policy: "High ≤ 0, 30 days · ...". */
export function dimensionSummary(i18n: I18nService, rules: DimensionRules): string {
  const days = i18n.translate('policies.unitDays');
  const parts = SEVERITIES.flatMap((severity) => {
    const open = rules.max_open[severity];
    const age = rules.max_age_days[severity];
    const limits = [open !== null ? `≤ ${open}` : '', age !== null ? `${age} ${days}` : '']
      .filter(Boolean)
      .join(', ');
    return limits ? [`${i18n.translate(SEVERITY_META[severity].label)} ${limits}`] : [];
  });
  return parts.join(' · ') || i18n.translate('policies.noLimit');
}

/** The categories, CWEs and rules a policy always blocks, or a dash. */
export function blockedSummary(rules: PolicyRules): string {
  return (
    [...rules.blocked_categories, ...rules.blocked_cwes, ...rules.blocked_rule_ids].join(', ') ||
    '—'
  );
}
