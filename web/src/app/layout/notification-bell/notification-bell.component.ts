import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, linkedSignal, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Params, RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { MessageKey } from '../../core/i18n/messages';
import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { AppNotification, NotificationKind } from '../../core/models/api.models';
import { ApiService } from '../../core/services/api.service';
import { PendingCountsService } from '../../core/services/pending-counts.service';

/** Text, icon and page of a kind of notification. */
interface NotificationMeta {
  label: MessageKey;
  icon: string;
  path: string;
  query?: Params;
  /** Text of a line about a single project. */
  projectLabel?: MessageKey;
}

const META: Record<NotificationKind, NotificationMeta> = {
  exploited_vulnerabilities: {
    label: 'notifications.exploited',
    projectLabel: 'notifications.exploitedIn',
    icon: 'bi-fire',
    path: '/vulnerabilities',
    query: { exploited: 'true' },
  },
  new_vulnerabilities: {
    label: 'notifications.newVulnerabilities',
    projectLabel: 'notifications.newVulnerabilitiesIn',
    icon: 'bi-bug',
    path: '/vulnerabilities',
    query: { severity: 'critical' },
  },
  security_update: {
    label: 'notifications.securityUpdate',
    icon: 'bi-shield-exclamation',
    path: '/about',
  },
  new_version: { label: 'notifications.newVersion', icon: 'bi-stars', path: '/about' },
  advisories_failed: {
    label: 'notifications.advisoriesFailed',
    icon: 'bi-database-x',
    path: '/settings/advisories',
  },
  advisories_partial: {
    label: 'notifications.advisoriesPartial',
    icon: 'bi-database-exclamation',
    path: '/settings/advisories',
  },
  advisories_stale: {
    label: 'notifications.advisoriesStale',
    icon: 'bi-database-exclamation',
    path: '/settings/advisories',
  },
  scan_engines_offline: {
    label: 'notifications.scanEnginesOffline',
    icon: 'bi-hdd-network',
    path: '/activity',
  },
  exports_failed: {
    label: 'notifications.exportsFailed',
    icon: 'bi-plug',
    path: '/settings/connectors',
  },
  notifications_failed: {
    label: 'notifications.notificationsFailed',
    icon: 'bi-plug',
    path: '/settings/connectors',
  },
  tokens_expiring: { label: 'notifications.tokensExpiring', icon: 'bi-key', path: '/tokens' },
  project_requests: {
    label: 'notifications.projectRequests',
    icon: 'bi-grid-1x2',
    path: '/projects',
  },
  rule_proposals: {
    label: 'notifications.ruleProposals',
    icon: 'bi-sliders',
    path: '/rules/opengrep',
  },
  artifact_requests: {
    label: 'notifications.artifactRequests',
    icon: 'bi-box-seam',
    path: '/settings/connectors',
  },
  status_proposals: {
    label: 'notifications.statusProposals',
    icon: 'bi-shield-check',
    path: '/findings',
    query: { view: 'proposals' },
  },
  acceptances_due: {
    label: 'notifications.acceptancesDue',
    icon: 'bi-hourglass-split',
    path: '/findings',
    query: { view: 'acceptances' },
  },
};

/** Kinds marked as read by the user; the others are states, settled on their page. */
const READABLE: readonly NotificationKind[] = ['exploited_vulnerabilities', 'new_vulnerabilities'];

/**
 * Bell of the top bar: what deserves the attention of the user, each line leading to the page
 * that settles it.
 */
@Component({
  selector: 'app-notification-bell',
  imports: [DatePipe, RouterLink, TranslatePipe],
  templateUrl: './notification-bell.component.html',
  styleUrl: './notification-bell.component.css',
  host: {
    class: 'dropdown',
    '(focusout)': 'onFocusOut($event)',
    '(document:keydown.escape)': 'open.set(false)',
  },
})
export class NotificationBellComponent {
  private readonly api = inject(ApiService);
  private readonly pendingCounts = inject(PendingCountsService);

  /** Number of navigations: the notifications load again when the page changes. */
  readonly navigation = input.required<number>();

  readonly open = signal(false);
  readonly marking = signal(false);

  private readonly notifications = rxResource({
    params: () => ({ navigation: this.navigation(), changes: this.pendingCounts.version() }),
    stream: () => this.api.notifications(),
  });

  /** The last answer, kept while the next one loads so that the bell does not blink. */
  private readonly latest = linkedSignal<AppNotification[] | undefined, AppNotification[]>({
    source: () => (this.notifications.hasValue() ? this.notifications.value() : undefined),
    computation: (loaded, previous) => loaded ?? previous?.value ?? [],
  });

  readonly items = computed(() =>
    this.latest()
      // A page older than the server does not know its new kinds
      .filter((item) => item.kind in META)
      .map((item) => {
        const meta = META[item.kind];
        return item.project
          ? {
              ...item,
              ...meta,
              label: meta.projectLabel ?? meta.label,
              query: { ...meta.query, project: item.project },
            }
          : { ...item, ...meta };
      }),
  );
  /** Date of the latest new vulnerability shown (null: none), the only ones marked as read. */
  readonly readUntil = computed(() =>
    this.items()
      .filter((item) => READABLE.includes(item.kind))
      .reduce<string | null>(
        (latest, { at }) => (at && (!latest || at > latest) ? at : latest),
        null,
      ),
  );
  readonly urgent = computed(() => this.items().some((item) => item.level === 'danger'));

  /** Mark the new vulnerabilities shown as read, for this user only. */
  async markRead(until: string): Promise<void> {
    this.marking.set(true);
    try {
      await firstValueFrom(this.api.markNotificationsRead(until));
      this.notifications.reload();
    } catch {
      // They stay in the list: the user may try again
    } finally {
      this.marking.set(false);
    }
  }

  /** Close the list when the focus leaves it. */
  onFocusOut(event: FocusEvent): void {
    const host = event.currentTarget as HTMLElement;
    if (!host.contains(event.relatedTarget as Node | null)) {
      this.open.set(false);
    }
  }
}
