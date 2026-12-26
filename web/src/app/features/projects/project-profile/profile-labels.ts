import { MessageKey } from '../../../core/i18n/messages';
import { ProfileField, WafMeasure } from '../../../core/models/api.models';

/** Message key of each value of a field of the identity card. */
type Labels = Record<string, MessageKey>;

export const EXPOSURE_LABELS: Labels = {
  internet: 'profile.exposure.internet',
  partner: 'profile.exposure.partner',
  internal: 'profile.exposure.internal',
  not_deployed: 'profile.exposure.not_deployed',
  unknown: 'profile.unknown',
};

/** Fields whose value is a choice of several fixed values. */
export type ChoiceField = Exclude<ProfileField, 'reference' | 'exposure' | 'urls'>;

export const CHOICE_LABELS: Record<ChoiceField, Labels> = {
  kinds: {
    api: 'profile.kind.api',
    web_app: 'profile.kind.web_app',
    library: 'profile.kind.library',
    cli: 'profile.kind.cli',
    worker: 'profile.kind.worker',
    mobile: 'profile.kind.mobile',
    infrastructure: 'profile.kind.infrastructure',
  },
  authentication: {
    none: 'profile.none',
    session: 'profile.authentication.session',
    oidc: 'profile.authentication.oidc',
    api_key: 'profile.authentication.api_key', // secreview:ignore GEN-001 (message key)
    mtls: 'profile.authentication.mtls',
  },
  sensitive_data: {
    none: 'profile.none',
    personal: 'profile.data.personal',
    payment: 'profile.data.payment',
    health: 'profile.data.health',
  },
  protections: {
    none: 'profile.none',
    waf: 'profile.protection.waf',
    cdn: 'profile.protection.cdn',
    api_gateway: 'profile.protection.api_gateway',
  },
};

export const FIELD_LABELS: Record<ProfileField, MessageKey> = {
  reference: 'profile.reference',
  kinds: 'profile.kinds',
  exposure: 'profile.exposure',
  urls: 'profile.urls',
  authentication: 'profile.authentication',
  sensitive_data: 'profile.sensitiveData',
  protections: 'profile.protections',
};

export const MEASURE_LABELS: Record<WafMeasure, MessageKey> = {
  add_waf: 'profile.measure.add_waf',
  check_waf: 'profile.measure.check_waf',
  detect_then_block: 'profile.measure.detect_then_block',
  origin_lockdown: 'profile.measure.origin_lockdown',
  api_schema: 'profile.measure.api_schema',
  rate_limit_login: 'profile.measure.rate_limit_login',
  rate_limit_routes: 'profile.measure.rate_limit_routes',
  restrict_admin: 'profile.measure.restrict_admin',
  body_limits: 'profile.measure.body_limits',
  mask_logs: 'profile.measure.mask_logs',
};

/** Rule families of the OWASP Core Rule Set, by number. */
export const CRS_LABELS: Record<number, MessageKey> = {
  921: 'profile.crs.921',
  930: 'profile.crs.930',
  931: 'profile.crs.931',
  932: 'profile.crs.932',
  933: 'profile.crs.933',
  934: 'profile.crs.934',
  941: 'profile.crs.941',
  942: 'profile.crs.942',
  943: 'profile.crs.943',
  944: 'profile.crs.944',
  950: 'profile.crs.950',
};
