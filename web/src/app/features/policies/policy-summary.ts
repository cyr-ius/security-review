import { SEVERITY_META } from '../../core/constants/labels';
import { I18nService } from '../../core/i18n/i18n.service';
import {
  DimensionRules,
  PolicyRules,
  SEVERITIES,
  UnblockedSeverity,
} from '../../core/models/api.models';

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

/**
 * Critical or high findings that ``rules`` let stay open without failing the gate: the same
 * rule as policies.unblocked_severities (reports/policies.py), to warn while the policy is edited.
 */
export function unblockedSeverities(rules: PolicyRules): UnblockedSeverity[] {
  const fixRank = rules.fix_min_severity ? SEVERITIES.indexOf(rules.fix_min_severity) : -1;
  return (['code', 'dependencies'] as const).flatMap((dimension) =>
    (['critical', 'high'] as const)
      .filter(
        (severity) =>
          SEVERITIES.indexOf(severity) > fixRank &&
          rules[dimension].max_open[severity] === null &&
          rules[dimension].max_age_days[severity] === null,
      )
      .map((severity) => ({ dimension, severity })),
  );
}

/** "Code: Critical, High · Dependencies: Critical", or '' when nothing is let through. */
export function unblockedSummary(i18n: I18nService, items: UnblockedSeverity[]): string {
  return (['code', 'dependencies'] as const)
    .map((dimension) => {
      const severities = items
        .filter((item) => item.dimension === dimension)
        .map((item) => i18n.translate(SEVERITY_META[item.severity].label));
      return severities.length
        ? i18n.translate('policies.unblockedItem', {
            dimension: i18n.translate(
              dimension === 'code' ? 'policies.code' : 'policies.dependencies',
            ),
            severities: severities.join(', '),
          })
        : '';
    })
    .filter(Boolean)
    .join(' · ');
}

/** The findings to fix of a policy, which also fail its gate, or the absence of instruction. */
export function fixSummary(i18n: I18nService, rules: PolicyRules): string {
  return rules.fix_min_severity
    ? i18n.translate('policies.fixGate', {
        severity: i18n.translate(SEVERITY_META[rules.fix_min_severity].label),
      })
    : i18n.translate('settings.fixNone');
}

/** The categories, CWEs and rules a policy always blocks, or a dash. */
export function blockedSummary(rules: PolicyRules): string {
  return (
    [...rules.blocked_categories, ...rules.blocked_cwes, ...rules.blocked_rule_ids].join(', ') ||
    '—'
  );
}
