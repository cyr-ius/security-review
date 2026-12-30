import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { firstValueFrom } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { CodebaseReviewState } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { ProjectReviewRequestComponent } from '../project-review-request/project-review-request.component';

/**
 * Reviews of the whole repository of one project, under its name: the latest one, the applied
 * interval and the default branch for every reader, and the one-off request to the MCP agent for
 * a holder of findings.triage on the project.
 */
@Component({
  selector: 'app-project-codebase-review',
  imports: [DatePipe, ProjectReviewRequestComponent, TranslatePipe],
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
  /** The state once loaded, also read by the cards of the identity and of the policy. */
  readonly loaded = computed(() => (this.state.hasValue() ? this.state.value() : undefined));

  /** An agent never asks it of itself: a person who triages the project does. */
  readonly canEdit = computed(() => this.auth.can('findings.triage', this.project()));

  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);

  /** Load the state again: the policy of the project, which sets the interval, changed. */
  reload(): void {
    this.state.reload();
  }

  /** Show a state saved by one of the cards. */
  show(state: CodebaseReviewState): void {
    this.state.set(state);
  }

  /** Ask the agent for a review, or withdraw the request; the interval of the project stays. */
  async request(requested: boolean): Promise<void> {
    this.saving.set(true);
    this.error.set(null);
    try {
      this.state.set(
        await firstValueFrom(
          this.api.setCodebaseReview(
            this.project(),
            requested,
            this.loaded()?.interval_days ?? null,
          ),
        ),
      );
    } catch {
      this.error.set(msg('project.codebaseReviewSaveFailed'));
    } finally {
      this.saving.set(false);
    }
  }
}
