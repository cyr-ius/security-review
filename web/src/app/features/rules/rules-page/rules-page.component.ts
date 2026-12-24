import { NgTemplateOutlet } from '@angular/common';
import { Component, computed, inject, signal } from '@angular/core';
import { rxResource, toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter, map } from 'rxjs';
import { DocTopic } from '../../../core/constants/doc-links';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { PendingCountsService } from '../../../core/services/pending-counts.service';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { TabWithHeader, hasTabHeader } from '../../../shared/utils/tab-header';

/**
 * Rules page: one title and subtitle, then the pattern rules and the OpenGrep rules, one tab
 * each (one route each, so that a tab can be linked to).
 */
@Component({
  selector: 'app-rules-page',
  imports: [
    HelpLinkComponent,
    NgTemplateOutlet,
    RouterLink,
    RouterLinkActive,
    RouterOutlet,
    TranslatePipe,
  ],
  templateUrl: './rules-page.component.html',
})
export class RulesPageComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly pendingCounts = inject(PendingCountsService);
  private readonly router = inject(Router);

  private readonly url = toSignal(
    this.router.events.pipe(
      filter((event) => event instanceof NavigationEnd),
      map(() => this.router.url),
    ),
    { initialValue: this.router.url },
  );

  /** The open tab, whose buttons and filters are placed in the header of the page. */
  readonly openTab = signal<TabWithHeader | null>(null);

  onActivate(component: object): void {
    this.openTab.set(hasTabHeader(component) ? component : null);
  }

  /** The help link opens the documentation of the open tab. */
  readonly helpTopic = computed<DocTopic>(() =>
    this.url().startsWith('/rules/opengrep') ? 'opengrepRules' : 'rules',
  );

  /** OpenGrep rules proposed by agents and waiting for a decision (only rules.manage decides). */
  readonly pendingProposals = rxResource({
    params: () =>
      this.auth.can('rules.manage') ? { changes: this.pendingCounts.version() } : undefined,
    stream: () => this.api.opengrepProposals(),
  });
}
