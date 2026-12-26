import { DecimalPipe } from '@angular/common';
import { Component, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';

/** Read-only dialog: the instructions and prompts the MCP server already gives the agents. */
@Component({
  selector: 'app-agent-guidance',
  imports: [DecimalPipe, RouterLink, TranslatePipe],
  templateUrl: './agent-guidance.component.html',
  styleUrl: './agent-guidance.component.css',
})
export class AgentGuidanceComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');
  /** Number of openings: the text is loaded at the first one, then read again at each one. */
  private readonly openings = signal(0);

  readonly guidance = rxResource({
    params: () => this.openings() || undefined,
    stream: () => this.api.agentGuidance(),
  });
  readonly canReadRules = computed(() => this.auth.can('rules.read'));
  readonly notice = signal<Message | null>(null);
  readonly error = signal<Message | null>(null);

  open(): void {
    this.notice.set(null);
    this.error.set(null);
    this.openings.update((count) => count + 1);
    const dialog = this.dialog().nativeElement;
    if (!dialog.open) {
      dialog.showModal();
    }
  }

  close(): void {
    this.dialog().nativeElement.close();
  }

  async copy(text: string): Promise<void> {
    this.notice.set(null);
    this.error.set(null);
    try {
      await navigator.clipboard.writeText(text);
      this.notice.set(msg('standards.guidanceCopied'));
    } catch {
      this.error.set(msg('standards.guidanceCopyFailed'));
    }
  }
}
