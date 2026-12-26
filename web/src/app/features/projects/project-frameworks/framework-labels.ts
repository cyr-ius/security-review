import { MessageKey } from '../../../core/i18n/messages';
import { FrameworkId, RequirementStatus } from '../../../core/models/api.models';

/** Name of each framework, and prefix of the message keys of its requirements. */
export const FRAMEWORK_LABELS: Record<FrameworkId, 'frameworks.owasp' | 'frameworks.cra'> = {
  'owasp-top10-2025': 'frameworks.owasp',
  'cra-annex-1': 'frameworks.cra',
};

/** Message key of the title of a requirement. */
export function requirementTitle(framework: FrameworkId, id: string): MessageKey {
  return `${FRAMEWORK_LABELS[framework]}.${id}` as MessageKey;
}

/** Label of each state, from the one that needs the most attention. */
export const REQUIREMENT_STATUS_LABELS: Record<RequirementStatus, MessageKey> = {
  findings: 'frameworks.status.findings',
  not_assessed: 'frameworks.status.not_assessed',
  partial: 'frameworks.status.partial',
  manual: 'frameworks.status.manual',
  reviewed: 'frameworks.status.reviewed',
};
