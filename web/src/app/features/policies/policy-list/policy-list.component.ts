import { HttpErrorResponse } from '@angular/common/http';
import { Component, ElementRef, inject, linkedSignal, signal, viewChild } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, disabled, form, maxLength, pattern, required } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg, serverDetail } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  DimensionRules,
  PolicyRules,
  SecurityPolicy,
  SecurityPolicyWrite,
  SEVERITIES,
  Severity,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { dimensionSummary } from '../policy-summary';
import { SEVERITY_META } from '../../../core/constants/labels';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';

/** The two dimensions of a policy, in display order. */
export const DIMENSIONS = ['code', 'dependencies'] as const;
export type Dimension = (typeof DIMENSIONS)[number];

/** Limits of one severity as typed (empty: no limit). */
interface LimitFields {
  open: string;
  age: string;
}

type DimensionFields = Record<Severity, LimitFields>;

/** Editable fields: numbers and lists are typed as text, converted on save. */
interface PolicyFormModel {
  name: string;
  description: string;
  is_default: boolean;
  limits: Record<Dimension, DimensionFields>;
  blocked_categories: string;
  blocked_cwes: string;
  blocked_rule_ids: string;
  /** '' gives no instruction. */
  fix_min_severity: Severity | '';
}

/** Same limits as the API (reports/policies.py). */
const MAX_NAME_CHARS = 100;
const MAX_DESCRIPTION_CHARS = 500;
const MAX_LIST_CHARS = 100 * 61;
/** 0 to 1000000 open findings; 1 to 3650 days (the server checks the upper bounds). */
const OPEN_PATTERN = /^(\d{1,7})?$/;
const AGE_PATTERN = /^([1-9]\d{0,3})?$/;

function emptyDimension(): DimensionFields {
  return Object.fromEntries(
    SEVERITIES.map((severity) => [severity, { open: '', age: '' }]),
  ) as DimensionFields;
}

function emptyModel(): PolicyFormModel {
  return {
    name: '',
    description: '',
    is_default: false,
    limits: { code: emptyDimension(), dependencies: emptyDimension() },
    blocked_categories: '',
    blocked_cwes: '',
    blocked_rule_ids: '',
    fix_min_severity: '',
  };
}

/** Security policies: what a project may carry before its gate fails (policies.manage). */
@Component({
  selector: 'app-policy-list',
  imports: [FormField, SeverityBadgeComponent, TranslatePipe],
  templateUrl: './policy-list.component.html',
  styleUrl: './policy-list.component.css',
})
export class PolicyListComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  private readonly editorDialog = viewChild.required<ElementRef<HTMLDialogElement>>('editorDialog');

  readonly severities = SEVERITIES;
  readonly severityMeta = SEVERITY_META;
  readonly dimensions = DIMENSIONS;
  readonly catalog = rxResource({ stream: () => this.api.policies() });
  /** Findings to fix of the projects without a policy (unused while a default policy exists). */
  readonly fallback = rxResource({ stream: () => this.api.fallbackFixSeverity() });
  readonly fallbackSaving = signal(false);
  readonly fallbackModel = linkedSignal(() => ({
    severity: (this.fallback.value()?.value ?? '') as Severity | '',
  }));
  readonly fallbackForm = form(this.fallbackModel, (path) => {
    disabled(path.severity, () => this.fallbackSaving() || !!this.fallback.value()?.default_policy);
  });

  readonly formModel = signal<PolicyFormModel>(emptyModel());
  readonly policyForm = form(this.formModel, (path) => {
    required(path.name, { message: () => this.i18n.translate('policies.nameRequired') });
    maxLength(path.name, MAX_NAME_CHARS);
    maxLength(path.description, MAX_DESCRIPTION_CHARS);
    for (const dimension of DIMENSIONS) {
      for (const severity of SEVERITIES) {
        pattern(path.limits[dimension][severity].open, OPEN_PATTERN, {
          message: () => this.i18n.translate('policies.limitInvalid', { range: '0 – 1000000' }),
        });
        pattern(path.limits[dimension][severity].age, AGE_PATTERN, {
          message: () => this.i18n.translate('policies.limitInvalid', { range: '1 – 3650' }),
        });
      }
    }
    for (const list of [path.blocked_categories, path.blocked_cwes, path.blocked_rule_ids]) {
      maxLength(list, MAX_LIST_CHARS, {
        message: () => this.i18n.translate('policies.listInvalid'),
      });
    }
  });
  readonly editing = signal<SecurityPolicy | null>(null);
  readonly creating = signal(false);
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly formError = signal<Message | null>(null);
  readonly notice = signal<Message | null>(null);

  /** Short text of the limits of one dimension, for the list. */
  summary(rules: DimensionRules): string {
    return dimensionSummary(this.i18n, rules);
  }

  /** "High or above"..., or the absence of instruction. */
  fixLabel(severity: string | null | undefined): string {
    const meta = severity ? SEVERITY_META[severity as Severity] : undefined;
    return meta
      ? this.i18n.translate('settings.fixOrAbove', { severity: this.i18n.translate(meta.label) })
      : this.i18n.translate('settings.fixNone');
  }

  /** Saved as soon as another severity is chosen. */
  async saveFallback(): Promise<void> {
    // Read the model once every listener of the change event ran, formField included
    await Promise.resolve();
    const { severity } = this.fallbackModel();
    this.clearMessages();
    this.fallbackSaving.set(true);
    try {
      this.fallback.set(await firstValueFrom(this.api.setFallbackFixSeverity(severity || null)));
      this.notice.set(msg('settings.fixSaved'));
    } catch (error: unknown) {
      this.error.set(describeError(error));
      this.fallback.reload();
    } finally {
      this.fallbackSaving.set(false);
    }
  }

  /** Delete the stored value that SECREVIEW_FIX_MIN_SEVERITY hides. */
  async deleteStoredFallback(): Promise<void> {
    this.clearMessages();
    try {
      this.fallback.set(await firstValueFrom(this.api.setFallbackFixSeverity(null)));
      this.notice.set(msg('settings.storedDeleted'));
    } catch (error: unknown) {
      this.error.set(describeError(error));
    }
  }

  blockedCount(rules: PolicyRules): number {
    return (
      rules.blocked_categories.length + rules.blocked_cwes.length + rules.blocked_rule_ids.length
    );
  }

  startCreate(): void {
    this.clearMessages();
    this.editing.set(null);
    this.formModel.set(emptyModel());
    this.creating.set(true);
    this.openEditor();
  }

  startEdit(policy: SecurityPolicy): void {
    this.clearMessages();
    this.creating.set(false);
    this.editing.set(policy);
    const limits = (rules: DimensionRules): DimensionFields =>
      Object.fromEntries(
        SEVERITIES.map((severity) => [
          severity,
          {
            open: rules.max_open[severity]?.toString() ?? '',
            age: rules.max_age_days[severity]?.toString() ?? '',
          },
        ]),
      ) as DimensionFields;
    this.formModel.set({
      name: policy.name,
      description: policy.description,
      is_default: policy.is_default,
      limits: { code: limits(policy.rules.code), dependencies: limits(policy.rules.dependencies) },
      blocked_categories: policy.rules.blocked_categories.join('\n'),
      blocked_cwes: policy.rules.blocked_cwes.join('\n'),
      blocked_rule_ids: policy.rules.blocked_rule_ids.join('\n'),
      fix_min_severity: policy.rules.fix_min_severity ?? '',
    });
    this.openEditor();
  }

  cancelEdit(): void {
    const dialog = this.editorDialog().nativeElement;
    if (dialog.open) {
      dialog.close();
    } else {
      this.onEditorClosed();
    }
  }

  onEditorClosed(): void {
    this.creating.set(false);
    this.editing.set(null);
    this.formError.set(null);
  }

  async save(event: Event): Promise<void> {
    event.preventDefault();
    if (this.policyForm().invalid()) {
      this.policyForm().markAsTouched();
      return;
    }
    const payload = toPayload(this.formModel());
    this.saving.set(true);
    this.clearMessages();
    this.formError.set(null);
    try {
      const editing = this.editing();
      if (editing) {
        await firstValueFrom(this.api.updatePolicy(editing.id, payload));
        this.notice.set(msg('policies.saved', { policy: payload.name }));
      } else {
        await firstValueFrom(this.api.createPolicy(payload));
        this.notice.set(msg('policies.created', { policy: payload.name }));
      }
      this.cancelEdit();
      this.catalog.reload();
      this.fallback.reload();
    } catch (error: unknown) {
      this.formError.set(describeError(error));
    } finally {
      this.saving.set(false);
    }
  }

  async remove(policy: SecurityPolicy): Promise<void> {
    const question = this.i18n.translate('policies.confirmDelete', {
      policy: policy.name,
      count: policy.projects.length,
    });
    if (!window.confirm(question)) {
      return;
    }
    this.clearMessages();
    try {
      await firstValueFrom(this.api.deletePolicy(policy.id));
      this.notice.set(msg('policies.deleted', { policy: policy.name }));
      this.catalog.reload();
      this.fallback.reload();
    } catch (error: unknown) {
      this.error.set(describeError(error));
    }
  }

  private openEditor(): void {
    const dialog = this.editorDialog().nativeElement;
    if (!dialog.open) {
      dialog.showModal();
    }
  }

  private clearMessages(): void {
    this.error.set(null);
    this.notice.set(null);
  }
}

/** Body of POST and PUT /api/v1/policies from the typed fields. */
function toPayload(model: PolicyFormModel): SecurityPolicyWrite {
  const dimension = (fields: DimensionFields): DimensionRules => {
    const pick = (key: keyof LimitFields) =>
      Object.fromEntries(
        SEVERITIES.map((severity) => {
          const text = fields[severity][key].trim();
          return [severity, text === '' ? null : Number(text)];
        }),
      ) as Record<Severity, number | null>;
    return { max_open: pick('open'), max_age_days: pick('age') };
  };
  return {
    name: model.name.trim(),
    description: model.description.trim(),
    is_default: model.is_default,
    rules: {
      code: dimension(model.limits.code),
      dependencies: dimension(model.limits.dependencies),
      blocked_categories: splitList(model.blocked_categories),
      blocked_cwes: splitList(model.blocked_cwes),
      blocked_rule_ids: splitList(model.blocked_rule_ids),
      fix_min_severity: model.fix_min_severity || null,
    },
  };
}

function splitList(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function describeError(error: unknown): Message {
  if (error instanceof HttpErrorResponse) {
    if (error.status === 409) {
      return msg('policies.nameTaken');
    }
    if (error.status === 403) {
      return msg('policies.forbidden');
    }
    if (typeof error.error?.detail === 'string') {
      return serverDetail(error.error.detail);
    }
  }
  return msg('policies.failed');
}
