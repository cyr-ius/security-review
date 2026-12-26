import {
  Component,
  computed,
  inject,
  input,
  linkedSignal,
  output,
  signal,
  viewChild,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, disabled, form } from '@angular/forms/signals';
import { firstValueFrom, of } from 'rxjs';
import { I18nService, Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  DimensionRules,
  PolicyRules,
  ProjectPolicy,
  ProjectPolicySecurityPolicy,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { PolicyEditorComponent } from '../../policies/policy-editor/policy-editor.component';
import { blockedSummary, dimensionSummary, fixSummary } from '../../policies/policy-summary';

/** Value of the select: the id of the policy, or '' for the default policy. */
function selectionOf(state: ProjectPolicy | undefined): { policyId: string } {
  return { policyId: state?.assigned && state.policy ? String(state.policy.id) : '' };
}

/**
 * Security policy that judges the gate of one project: shown to every reader, chosen by a
 * holder of policies.manage, who may also override its rules for this project alone (the
 * policy dialog of the Policies page). Folded by default, as the codebase review card.
 */
@Component({
  selector: 'app-project-policy',
  imports: [FormField, PolicyEditorComponent, TranslatePipe],
  templateUrl: './project-policy.component.html',
})
export class ProjectPolicyComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly i18n = inject(I18nService);
  private readonly editor = viewChild.required(PolicyEditorComponent);

  readonly project = input.required<string>();
  /** Emitted once the policy of the project changed: the gate and the codebase review follow it. */
  readonly changed = output<void>();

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

  /** Folded by default: the header already names the policy that applies. */
  readonly expanded = signal(false);
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly message = signal<Message | null>(null);
  readonly model = linkedSignal(() => selectionOf(this.state.value()));
  readonly selectionForm = form(this.model, (path) => {
    disabled(path.policyId, () => this.saving());
  });

  toggle(): void {
    this.expanded.update((expanded) => !expanded);
  }

  summary(rules: DimensionRules): string {
    return dimensionSummary(this.i18n, rules);
  }

  blocked(rules: PolicyRules): string {
    return blockedSummary(rules);
  }

  fix(rules: PolicyRules): string {
    return fixSummary(this.i18n, rules);
  }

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
      this.changed.emit();
    } catch {
      this.model.set(selectionOf(this.state.value()));
      this.error.set(msg('policies.failed'));
    } finally {
      this.saving.set(false);
    }
  }

  /** Open the policy dialog on the rules that judge the project, to change them for it alone. */
  openOverride(policy: ProjectPolicySecurityPolicy, rules: PolicyRules): void {
    this.error.set(null);
    this.message.set(null);
    this.editor().override(this.project(), policy, rules);
  }

  /** The rules overridden in the dialog were saved: the gate is judged anew. */
  onOverridden({ notice, project }: { notice: Message; project?: ProjectPolicy }): void {
    if (project) {
      this.state.set(project);
    }
    this.message.set(notice);
    this.changed.emit();
  }

  /** Go back to the rules of the policy. */
  async dropOverride(): Promise<void> {
    this.saving.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      this.state.set(await firstValueFrom(this.api.dropProjectPolicyOverride(this.project())));
      this.message.set(msg('policies.projectOverrideDropped'));
      this.changed.emit();
    } catch {
      this.error.set(msg('policies.failed'));
    } finally {
      this.saving.set(false);
    }
  }
}
