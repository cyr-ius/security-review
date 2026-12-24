import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, linkedSignal, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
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

/** Settings of the form from the stored state. */
function settingsOf(state: CodebaseReviewState | undefined): { requested: boolean } {
  return { requested: state?.requested ?? false };
}

/**
 * Review of the whole repository asked of the MCP agent on one project: its state for every
 * reader, and the one-off request for a holder of findings.triage on the project. The periodic
 * review is set by the security policy: an interval once set on the project can only be removed.
 */
@Component({
  selector: 'app-project-codebase-review',
  imports: [DatePipe, FormField, TranslatePipe],
  templateUrl: './project-codebase-review.component.html',
  styleUrl: './project-codebase-review.component.css',
})
export class ProjectCodebaseReviewComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);

  readonly project = input.required<string>();

  readonly state = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.codebaseReview(params),
  });

  /** An agent never asks it of itself: a person who triages the project does. */
  readonly canEdit = computed(() => this.auth.can('findings.triage', this.project()));

  /** Folded by default: the header already gives the latest and next reviews. */
  readonly expanded = signal(false);
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly message = signal<Message | null>(null);

  /** Filled with the stored settings each time they are loaded, then edited by the form. */
  readonly model = linkedSignal(() => settingsOf(this.state.value()));
  readonly settingsForm = form(this.model, (path) => {
    disabled(path.requested, () => this.saving());
  });

  readonly savingBranch = signal(false);
  private readonly defaultBranch = computed(() => this.state.value()?.default_branch ?? '');
  /** A pinned branch is read-only until it is unpinned. */
  readonly branchPinned = computed(() => this.state.value()?.default_branch_pinned ?? false);
  /** Reset only when the stored branch or its pin changes, not when other settings are saved. */
  readonly branchModel = linkedSignal(() => {
    this.branchPinned();
    return { branch: this.defaultBranch() };
  });
  readonly branchForm = form(this.branchModel, (path) => {
    readonly(path.branch, () => this.branchPinned());
    required(path.branch);
    maxLength(path.branch, MAX_BRANCH_CHARS);
    pattern(path.branch, BRANCH_PATTERN);
  });

  toggle(): void {
    this.expanded.update((expanded) => !expanded);
  }

  /** Load the state again: the policy of the project, which sets the interval, changed. */
  reload(): void {
    this.state.reload();
  }

  pinBranch(event: Event): void {
    event.preventDefault();
    // Enter still submits the form when the field is read-only
    if (this.branchPinned()) {
      return;
    }
    if (this.branchForm().invalid()) {
      this.message.set(null);
      this.error.set(msg('project.defaultBranchInvalid'));
      return;
    }
    void this.saveBranch(this.branchModel().branch);
  }

  /** Pin the default branch, or unpin it with null. */
  async saveBranch(branch: string | null): Promise<void> {
    this.savingBranch.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      this.state.set(await firstValueFrom(this.api.setDefaultBranch(this.project(), branch)));
      this.message.set(
        msg(branch === null ? 'project.defaultBranchUnpinned' : 'project.defaultBranchSaved'),
      );
    } catch {
      this.error.set(msg('project.defaultBranchSaveFailed'));
    } finally {
      this.savingBranch.set(false);
    }
  }

  /** Save the request as soon as its box is ticked: no save button. */
  async save(): Promise<void> {
    // Read the model once every listener of the change event ran, formField included
    await Promise.resolve();
    await this.store(this.model().requested, this.state.value()?.interval_days ?? null);
  }

  /** Remove the interval set on the project: only its security policy applies from then on. */
  async removeInterval(): Promise<void> {
    await this.store(this.model().requested, null);
  }

  private async store(requested: boolean, intervalDays: number | null): Promise<void> {
    this.saving.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      this.state.set(
        await firstValueFrom(this.api.setCodebaseReview(this.project(), requested, intervalDays)),
      );
      this.message.set(msg('project.codebaseReviewSaved'));
    } catch {
      // Back to the stored settings: the form never shows what was not saved
      this.model.set(settingsOf(this.state.value()));
      this.error.set(msg('project.codebaseReviewSaveFailed'));
    } finally {
      this.saving.set(false);
    }
  }
}
