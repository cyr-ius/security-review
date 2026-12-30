import { DatePipe } from '@angular/common';
import { Component, input, output } from '@angular/core';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { CodebaseReviewState } from '../../../core/models/api.models';

/**
 * Flag that asks the MCP agent for a review of the whole repository, or withdraws the request;
 * filled while a request is pending. Who may not ask only sees the flag of a pending request.
 */
@Component({
  selector: 'app-project-review-request',
  imports: [DatePipe, TranslatePipe],
  templateUrl: './project-review-request.component.html',
  styleUrl: './project-review-request.component.css',
})
export class ProjectReviewRequestComponent {
  readonly state = input.required<CodebaseReviewState>();
  readonly canEdit = input.required<boolean>();
  readonly saving = input(false);
  /** With the border of the buttons it stands next to, instead of a bare icon. */
  readonly outlined = input(false);
  /** True to ask for a review, false to withdraw the request. */
  readonly requestChange = output<boolean>();
}
