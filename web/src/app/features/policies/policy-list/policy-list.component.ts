import { Component, inject, linkedSignal, signal, viewChild } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, disabled, form } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  DimensionRules,
  PolicyRules,
  SecurityPolicy,
  SEVERITIES,
  Severity,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { dimensionSummary, unblockedSummary } from '../policy-summary';
import { SEVERITY_META } from '../../../core/constants/labels';
import {
  PolicyEditorComponent,
  describePolicyError,
} from '../policy-editor/policy-editor.component';

/** Security policies: what a project may carry before its gate fails (policies.manage). */
@Component({
  selector: 'app-policy-list',
  imports: [FormField, PolicyEditorComponent, TranslatePipe],
  templateUrl: './policy-list.component.html',
  styleUrl: './policy-list.component.css',
})
export class PolicyListComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);
  private readonly editor = viewChild.required(PolicyEditorComponent);

  readonly severities = SEVERITIES;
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

  readonly error = signal<Message | null>(null);
  readonly notice = signal<Message | null>(null);

  /** Short text of the limits of one dimension, for the list. */
  summary(rules: DimensionRules): string {
    return dimensionSummary(this.i18n, rules);
  }

  /** The critical or high findings ``policy`` lets through, for its warning. */
  unblocked(policy: SecurityPolicy): string {
    return unblockedSummary(this.i18n, policy.unblocked);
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
      this.error.set(describePolicyError(error));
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
      this.error.set(describePolicyError(error));
    }
  }

  blockedCount(rules: PolicyRules): number {
    return (
      rules.blocked_categories.length + rules.blocked_cwes.length + rules.blocked_rule_ids.length
    );
  }

  startCreate(): void {
    this.clearMessages();
    this.editor().create();
  }

  startEdit(policy: SecurityPolicy): void {
    this.clearMessages();
    this.editor().edit(policy);
  }

  /** A policy was created or changed in the dialog. */
  onSaved({ notice }: { notice: Message }): void {
    this.notice.set(notice);
    this.catalog.reload();
    this.fallback.reload();
  }

  async remove(policy: SecurityPolicy): Promise<void> {
    const key = policy.is_default ? 'policies.confirmDeleteDefault' : 'policies.confirmDelete';
    const question = this.i18n.translate(key, {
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
      this.error.set(describePolicyError(error));
    }
  }

  private clearMessages(): void {
    this.error.set(null);
    this.notice.set(null);
  }
}
