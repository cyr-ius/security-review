import { Component, computed, inject, input, linkedSignal, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, disabled, form } from '@angular/forms/signals';
import { firstValueFrom, of } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ProjectPolicy } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';

/** Value of the select: the id of the policy, or '' for the default policy. */
function selectionOf(state: ProjectPolicy | undefined): { policyId: string } {
  return { policyId: state?.assigned && state.policy ? String(state.policy.id) : '' };
}

/**
 * Security policy that judges the gate of one project: shown to every reader, chosen by a
 * holder of policies.manage.
 */
@Component({
  selector: 'app-project-policy',
  imports: [FormField, TranslatePipe],
  templateUrl: './project-policy.component.html',
})
export class ProjectPolicyComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);

  readonly project = input.required<string>();

  readonly state = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.projectPolicy(params),
  });
  readonly canEdit = computed(() => this.auth.can('policies.manage'));
  /** The policies to choose from, loaded only for a holder of policies.manage. */
  readonly policies = rxResource({
    params: () => this.canEdit(),
    stream: ({ params }) => (params ? this.api.policies() : of([])),
  });

  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly message = signal<Message | null>(null);
  readonly model = linkedSignal(() => selectionOf(this.state.value()));
  readonly selectionForm = form(this.model, (path) => {
    disabled(path.policyId, () => this.saving());
  });

  /** Save the choice as soon as it changes: no save button. */
  async save(): Promise<void> {
    // Read the model once every listener of the change event ran, formField included
    await Promise.resolve();
    const chosen = this.model().policyId;
    this.saving.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      const saved = await firstValueFrom(
        this.api.setProjectPolicy(this.project(), chosen ? Number(chosen) : null),
      );
      this.state.set(saved);
      this.message.set(msg('policies.projectSaved'));
    } catch {
      this.model.set(selectionOf(this.state.value()));
      this.error.set(msg('policies.failed'));
    } finally {
      this.saving.set(false);
    }
  }
}
