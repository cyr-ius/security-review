import { Component, computed, inject, input, linkedSignal, output, signal } from '@angular/core';
import {
  FormField,
  disabled,
  form,
  maxLength,
  pattern,
  readonly,
  required,
} from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { CodebaseReviewState } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';

/** Longest branch name (storage.models.MAX_BRANCH_CHARS). */
const MAX_BRANCH_CHARS = 200;
/** Branch names accepted by the Controller server. */
const BRANCH_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._\/-]*$/;

/**
 * Default branch of a project, in its identity card: reported by the MCP agent, or pinned by a
 * holder of findings.triage on the project. It is saved on its own, not with the card.
 */
@Component({
  selector: 'app-project-default-branch',
  imports: [FormField, TranslatePipe],
  templateUrl: './project-default-branch.component.html',
  styleUrl: './project-default-branch.component.css',
})
export class ProjectDefaultBranchComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);

  readonly project = input.required<string>();
  /** The state of the codebase review, which holds the branch. */
  readonly state = input.required<CodebaseReviewState>();
  readonly stateChange = output<CodebaseReviewState>();

  readonly canEdit = computed(() => this.auth.can('findings.triage', this.project()));
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly message = signal<Message | null>(null);

  private readonly branch = computed(() => this.state().default_branch ?? '');
  /** A pinned branch is read-only until it is unpinned. */
  readonly pinned = computed(() => this.state().default_branch_pinned);
  /** Reset only when the stored branch or its pin changes, not when the review settings do. */
  readonly model = linkedSignal(() => {
    this.pinned();
    return { branch: this.branch() };
  });
  readonly branchForm = form(this.model, (path) => {
    disabled(path.branch, () => this.saving());
    readonly(path.branch, () => this.pinned());
    required(path.branch);
    maxLength(path.branch, MAX_BRANCH_CHARS);
    pattern(path.branch, BRANCH_PATTERN);
  });

  pin(event: Event): void {
    event.preventDefault();
    // Enter still submits the form when the field is read-only
    if (this.pinned() || this.saving()) {
      return;
    }
    if (this.branchForm().invalid()) {
      this.message.set(null);
      this.error.set(msg('project.defaultBranchInvalid'));
      return;
    }
    void this.save(this.model().branch);
  }

  /** Pin the default branch, or unpin it with null. */
  async save(branch: string | null): Promise<void> {
    this.saving.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      this.stateChange.emit(
        await firstValueFrom(this.api.setDefaultBranch(this.project(), branch)),
      );
      this.message.set(
        msg(branch === null ? 'project.defaultBranchUnpinned' : 'project.defaultBranchSaved'),
      );
    } catch {
      this.error.set(msg('project.defaultBranchSaveFailed'));
    } finally {
      this.saving.set(false);
    }
  }
}
