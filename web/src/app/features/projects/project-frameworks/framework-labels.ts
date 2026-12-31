import { MessageKey } from '../../../core/i18n/messages';
import {
  FrameworkId,
  ProjectRisk,
  RequirementStatus,
  RiskLevel,
} from '../../../core/models/api.models';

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

type RiskProof = ProjectRisk['proofs'][number];

export const RISK_LEVEL_LABELS: Record<RiskLevel, MessageKey> = {
  low: 'risk.level.low',
  moderate: 'risk.level.moderate',
  high: 'risk.level.high',
  critical: 'risk.level.critical',
};

/** What may lower the inherent risk. */
export const PROOF_LABELS: Record<RiskProof['id'], MessageKey> = {
  code_review: 'risk.proof.code_review',
  dependency_scan: 'risk.proof.dependency_scan',
  no_serious_finding: 'risk.proof.no_serious_finding',
  authentication: 'risk.proof.authentication',
  waf: 'risk.proof.waf',
};

export const PROOF_STATE_LABELS: Record<RiskProof['state'], MessageKey> = {
  met: 'risk.state.met',
  missing: 'risk.state.missing',
  stale: 'risk.state.stale',
  incomplete: 'risk.state.incomplete',
  unconfirmed: 'risk.state.unconfirmed',
};
