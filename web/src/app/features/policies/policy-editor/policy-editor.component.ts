import { HttpErrorResponse } from '@angular/common/http';
import { Component, ElementRef, computed, inject, output, signal, viewChild } from '@angular/core';
import { FormField, form, maxLength, pattern, required } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg, serverDetail } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  DimensionRules,
  PolicyRules,
  ProjectPolicy,
  ProjectPolicySecurityPolicy,
  SecurityPolicy,
  SecurityPolicyWrite,
  SEVERITIES,
  Severity,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { SEVERITY_META } from '../../../core/constants/labels';
import { unblockedSeverities, unblockedSummary } from '../policy-summary';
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
  /** Days, as typed ('': no periodic full review). */
  codebase_review_interval: string;
  block_incomplete_scans: boolean;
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
    codebase_review_interval: '',
    block_incomplete_scans: false,
  };
}

/** The project whose policy is overridden, and the name of that policy. */
interface OverrideTarget {
  project: string;
  policy: string;
}

/**
 * Dialog that edits a security policy (Policies page), or its rules overridden for one project
 * (project page): the same limits, without the name, description and default flag of a
 * policy. It saves through the API and tells what it saved.
 */
@Component({
  selector: 'app-policy-editor',
  imports: [FormField, SeverityBadgeComponent, TranslatePipe],
  templateUrl: './policy-editor.component.html',
  styleUrl: './policy-editor.component.css',
})
export class PolicyEditorComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  private readonly editorDialog = viewChild.required<ElementRef<HTMLDialogElement>>('editorDialog');

  /** Saved: the message to show, and the policy of the project after an override. */
  readonly saved = output<{ notice: Message; project?: ProjectPolicy }>();

  readonly severities = SEVERITIES;
  readonly severityMeta = SEVERITY_META;
  readonly dimensions = DIMENSIONS;

  readonly formModel = signal<PolicyFormModel>(emptyModel());
  readonly policyForm = form(this.formModel, (path) => {
    required(path.name, {
      message: () => this.i18n.translate('policies.nameRequired'),
      when: () => !this.overriding(),
    });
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
    pattern(path.codebase_review_interval, AGE_PATTERN, {
      message: () => this.i18n.translate('policies.limitInvalid', { range: '1 – 3650' }),
    });
    for (const list of [path.blocked_categories, path.blocked_cwes, path.blocked_rule_ids]) {
      maxLength(list, MAX_LIST_CHARS, {
        message: () => this.i18n.translate('policies.listInvalid'),
      });
    }
  });
  readonly editing = signal<SecurityPolicy | null>(null);
  readonly creating = signal(false);
  readonly overriding = signal<OverrideTarget | null>(null);
  readonly saving = signal(false);
  readonly formError = signal<Message | null>(null);
  /** Critical or high findings the rules being typed let through ('': none), as a warning. */
  readonly unblocked = computed(() =>
    unblockedSummary(this.i18n, unblockedSeverities(toPayload(this.formModel()).rules)),
  );

  /** "High or above"..., or the absence of instruction. */
  fixLabel(severity: string | null | undefined): string {
    const meta = severity ? SEVERITY_META[severity as Severity] : undefined;
    return meta
      ? this.i18n.translate('settings.fixOrAbove', { severity: this.i18n.translate(meta.label) })
      : this.i18n.translate('settings.fixNone');
  }

  /** Open the dialog on a new policy. */
  create(): void {
    this.reset();
    this.creating.set(true);
    this.formModel.set(emptyModel());
    this.openEditor();
  }

  /** Open the dialog on ``policy``. */
  edit(policy: SecurityPolicy): void {
    this.reset();
    this.editing.set(policy);
    this.formModel.set({
      ...toModel(policy.rules),
      name: policy.name,
      description: policy.description,
      is_default: policy.is_default,
    });
    this.openEditor();
  }

  /** Open the dialog on the rules of the policy of ``project``, to change them for it alone. */
  override(project: string, policy: ProjectPolicySecurityPolicy, rules: PolicyRules): void {
    this.reset();
    this.overriding.set({ project, policy: policy.name });
    this.formModel.set(toModel(rules));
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
    this.reset();
  }

  async save(event: Event): Promise<void> {
    event.preventDefault();
    if (this.policyForm().invalid()) {
      this.policyForm().markAsTouched();
      return;
    }
    const payload = toPayload(this.formModel());
    this.saving.set(true);
    this.formError.set(null);
    try {
      const editing = this.editing();
      const target = this.overriding();
      if (target) {
        const project = await firstValueFrom(
          this.api.overrideProjectPolicy(target.project, payload.rules),
        );
        this.saved.emit({ notice: msg('policies.overrideSaved'), project });
      } else if (editing) {
        await firstValueFrom(this.api.updatePolicy(editing.id, payload));
        this.saved.emit({ notice: msg('policies.saved', { policy: payload.name }) });
      } else {
        await firstValueFrom(this.api.createPolicy(payload));
        this.saved.emit({ notice: msg('policies.created', { policy: payload.name }) });
      }
      this.cancelEdit();
    } catch (error: unknown) {
      this.formError.set(describePolicyError(error));
    } finally {
      this.saving.set(false);
    }
  }

  private reset(): void {
    this.creating.set(false);
    this.editing.set(null);
    this.overriding.set(null);
    this.formError.set(null);
  }

  private openEditor(): void {
    const dialog = this.editorDialog().nativeElement;
    if (!dialog.open) {
      dialog.showModal();
    }
  }
}

/** Typed fields of ``rules`` (no name: that of a new policy). */
function toModel(rules: PolicyRules): PolicyFormModel {
  const limits = (dimension: DimensionRules): DimensionFields =>
    Object.fromEntries(
      SEVERITIES.map((severity) => [
        severity,
        {
          open: dimension.max_open[severity]?.toString() ?? '',
          age: dimension.max_age_days[severity]?.toString() ?? '',
        },
      ]),
    ) as DimensionFields;
  return {
    ...emptyModel(),
    limits: { code: limits(rules.code), dependencies: limits(rules.dependencies) },
    blocked_categories: rules.blocked_categories.join('\n'),
    blocked_cwes: rules.blocked_cwes.join('\n'),
    blocked_rule_ids: rules.blocked_rule_ids.join('\n'),
    fix_min_severity: rules.fix_min_severity ?? '',
    codebase_review_interval: rules.codebase_review_interval_days?.toString() ?? '',
    block_incomplete_scans: rules.block_incomplete_scans,
  };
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
      codebase_review_interval_days: Number(model.codebase_review_interval.trim()) || null,
      block_incomplete_scans: model.block_incomplete_scans,
    },
  };
}

function splitList(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function describePolicyError(error: unknown): Message {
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
