import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { rxResource, toSignal } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter, firstValueFrom, map } from 'rxjs';
import { ROLE_META } from '../core/constants/labels';
import { I18nService } from '../core/i18n/i18n.service';
import { TranslatePipe } from '../core/i18n/translate.pipe';
import { MessageKey } from '../core/i18n/messages';
import { Permission, acceptancesColor } from '../core/models/api.models';
import { ApiService } from '../core/services/api.service';
import { AuthService } from '../core/services/auth.service';
import { ControllerUrlService } from '../core/services/controller-url.service';
import { PendingCountsService } from '../core/services/pending-counts.service';
import { ThemeService } from '../core/services/theme.service';
import { BrandMarkComponent } from '../shared/components/brand-mark/brand-mark.component';
import { hasDraft, isPageKey } from '../shared/utils/page-keys';
import { describeGrants } from '../shared/utils/permission-utils';
import { reloadOnReturn } from '../shared/utils/reload-on-return';
import { scanEngineOutage } from '../shared/utils/scan-engine-outage';
import { GlobalSearchComponent } from './global-search/global-search.component';
import { NotificationBellComponent } from './notification-bell/notification-bell.component';
import { SessionExpiredComponent } from './session-expired/session-expired.component';
import { UserAvatarComponent } from '../shared/components/user-avatar/user-avatar.component';

/** Below Bootstrap's lg breakpoint the sidebar is a rail of icons. */
const NARROW_QUERY = '(max-width: 991.98px)';
const COLLAPSED_KEY = 'secreview.sidebarCollapsed';

function storedCollapsed(): boolean {
  try {
    return localStorage.getItem(COLLAPSED_KEY) === 'true';
  } catch {
    return false;
  }
}

/** One entry of the sidebar. */
interface NavItem {
  path: string;
  label: MessageKey;
  icon: string;
  /** Shown only to the users that hold it (the route has the same permission guard). */
  permission?: Permission;
  /** Hidden from the users that hold it: they reach the page from another one. */
  hiddenWith?: Permission;
  /** Tooltip of the number shown next to the entry, if any. */
  badgeTitle?: MessageKey;
}

/** Application shell: sidebar navigation, top bar and the routed page. */
@Component({
  selector: 'app-layout',
  imports: [
    GlobalSearchComponent,
    NotificationBellComponent,
    RouterOutlet,
    RouterLink,
    RouterLinkActive,
    TranslatePipe,
    SessionExpiredComponent,
    BrandMarkComponent,
    UserAvatarComponent,
  ],
  templateUrl: './layout.component.html',
  styleUrl: './layout.component.css',
  // Escape closes the menu and Backspace goes up the breadcrumb, wherever the focus is
  host: {
    '(document:keydown.escape)': 'onEscape()',
    '(document:keydown.backspace)': 'onBackspace($event)',
  },
})
export class LayoutComponent {
  readonly auth = inject(AuthService);
  private readonly api = inject(ApiService);
  readonly theme = inject(ThemeService);
  readonly controllerUrl = inject(ControllerUrlService);
  private readonly router = inject(Router);
  private readonly i18n = inject(I18nService);
  private readonly pendingCounts = inject(PendingCountsService);

  readonly mainNav: readonly NavItem[] = [
    {
      path: '/projects',
      label: 'layout.projects',
      icon: 'bi-grid-1x2',
      badgeTitle: 'layout.pendingProjects',
    },
  ];

  /** Review of the findings, in the projects whose reports the user reads. */
  private readonly reviewItems: readonly NavItem[] = [
    {
      path: '/findings',
      label: 'layout.findings',
      icon: 'bi-shield-check',
      permission: 'reports.read',
      badgeTitle: 'layout.openFindings',
    },
    {
      path: '/vulnerabilities',
      label: 'layout.vulnerabilities',
      icon: 'bi-box-seam',
      permission: 'reports.read',
    },
  ];

  /** What the reviews rely on: scan rules, checklists, development standards and the OSV database. */
  private readonly referenceItems: readonly NavItem[] = [
    {
      path: '/rules',
      label: 'layout.rules',
      icon: 'bi-sliders',
      permission: 'rules.read',
      badgeTitle: 'layout.pendingProposals',
    },
    {
      path: '/checklists',
      label: 'layout.checklists',
      icon: 'bi-list-check',
      permission: 'rules.read',
    },
    {
      path: '/standards',
      label: 'layout.standards',
      icon: 'bi-journal-code',
      permission: 'standards.read',
    },
    {
      path: '/policies',
      label: 'layout.policies',
      icon: 'bi-shield-lock',
      permission: 'policies.manage',
    },
    {
      path: '/settings/advisories',
      label: 'layout.advisories',
      icon: 'bi-database',
      permission: 'settings.manage',
    },
  ];

  private readonly adminItems: readonly NavItem[] = [
    {
      path: '/settings/general',
      label: 'layout.general',
      icon: 'bi-sliders',
      permission: 'settings.manage',
    },
    {
      path: '/activity',
      label: 'layout.activity',
      icon: 'bi-activity',
      permission: 'settings.manage',
    },
    { path: '/users', label: 'layout.users', icon: 'bi-people', permission: 'users.manage' },
    { path: '/tokens', label: 'layout.tokens', icon: 'bi-key', permission: 'tokens.manage' },
    {
      path: '/mcp-clients',
      label: 'layout.mcpClients',
      icon: 'bi-robot',
      permission: 'tokens.manage',
    },
    {
      path: '/settings/connectors',
      label: 'connectors.title',
      icon: 'bi-plug',
      permission: 'settings.manage',
      badgeTitle: 'artifacts.pending',
    },
    // Opened from the Activity page; kept in the menu for those who cannot open that page
    {
      path: '/audit',
      label: 'layout.audit',
      icon: 'bi-journal-text',
      permission: 'audit.read',
      hiddenWith: 'settings.manage',
    },
  ];

  /** Sidebar opened in full over the page (small screens, or after the expand button). */
  readonly menuOpen = signal(false);
  /** User menu of the top bar (My account, log out). */
  readonly userMenuOpen = signal(false);

  /** Large screens: the user reduced the sidebar to its icons (remembered by the browser). */
  readonly collapsed = signal(storedCollapsed());

  /** Small screen: the sidebar is reduced to its icons unless opened. */
  readonly narrow = signal(false);

  /** Sidebar shown as a rail of icons. */
  readonly rail = computed(() => !this.menuOpen() && (this.narrow() || this.collapsed()));

  /** Entries of the Revue section the current user may open. */
  readonly reviewNav = computed(() => this.allowed(this.reviewItems));

  /** Counts the navigations, so that the badges and the bell follow the triage done on the pages. */
  readonly navigations = toSignal(
    this.router.events.pipe(
      filter((event) => event instanceof NavigationEnd),
      map((_, index) => index),
    ),
    { initialValue: -1 },
  );

  /** Open findings and acceptances to renew in the scope of the user (Findings entry). */
  private readonly findingCounts = rxResource({
    params: () =>
      this.auth.can('reports.read')
        ? { navigation: this.navigations(), changes: this.pendingCounts.version() }
        : undefined,
    stream: () => this.api.findingCounts(),
  });

  /** OpenGrep rules proposed by agents and waiting for a decision (only rules.manage decides). */
  private readonly pendingProposals = rxResource({
    params: () =>
      this.auth.can('rules.manage')
        ? { navigation: this.navigations(), changes: this.pendingCounts.version() }
        : undefined,
    stream: () => this.api.opengrepProposals(),
  });

  /** Projects requested by MCP agents and waiting for a decision (only projects.create
   * approves or rejects them, on the Projects page). */
  private readonly pendingProjects = rxResource({
    params: () =>
      this.auth.can('projects.create')
        ? { navigation: this.navigations(), changes: this.pendingCounts.version() }
        : undefined,
    stream: () => this.api.pendingProjects(),
  });

  /** Applications of Artifactory requested by the members (only settings.manage decides). */
  private readonly pendingArtifacts = rxResource({
    params: () =>
      this.auth.can('settings.manage')
        ? { navigation: this.navigations(), changes: this.pendingCounts.version() }
        : undefined,
    stream: () => this.api.artifactRequests(),
  });

  /** Scan engines on but none active (settings.manage reads them): the Activity entry warns. */
  private readonly engines = rxResource({
    params: () =>
      this.auth.can('settings.manage') ? { navigation: this.navigations() } : undefined,
    stream: () => this.api.scanEngines(),
  });

  /** Latest release, read once: a banner asks the administrators (settings.manage) to update
   * when it fixes a critical or high vulnerability of this version. */
  private readonly update = rxResource({
    params: () => (this.auth.can('settings.manage') ? true : undefined),
    stream: () => this.api.aboutUpdate(),
  });

  /** Update that fixes an urgent vulnerability, null when there is none. */
  readonly securityUpdate = computed(() => {
    const status = this.update.hasValue() ? this.update.value() : null;
    return status?.security_update && status.latest && status.release_url
      ? {
          ...status.security_update,
          version: status.latest,
          current: status.current,
          releaseUrl: status.release_url,
        }
      : null;
  });

  /** Warning shown next to an entry of the sidebar: the code scans are refused (``refuse``) or
   * run by the Controller server (``local``) because no scan engine is active. */
  alert(item: NavItem): 'refuse' | 'local' | null {
    if (item.path === '/activity' && this.engines.hasValue()) {
      return scanEngineOutage(this.engines.value());
    }
    return null;
  }

  /** Number shown next to an entry of the sidebar (null: no badge). */
  badge(item: NavItem): number | null {
    if (item.path === '/findings') {
      const counts = this.findingCounts.hasValue() ? this.findingCounts.value() : null;
      return counts && counts.code + counts.dependencies;
    }
    if (item.path === '/projects' && this.pendingProjects.hasValue()) {
      // Shown only while requests wait for a decision
      return this.pendingProjects.value().length || null;
    }
    if (item.path === '/settings/connectors' && this.pendingArtifacts.hasValue()) {
      return this.pendingArtifacts.value().length || null;
    }
    if (item.path === '/rules' && this.pendingProposals.hasValue()) {
      // Shown only while proposals wait for a review
      return this.pendingProposals.value().total || null;
    }
    return null;
  }

  /** Risk acceptances expired or about to expire, next to the Findings entry (0: nothing shown). */
  acceptancesDue(item: NavItem): number {
    return item.path === '/findings' && this.findingCounts.hasValue()
      ? this.findingCounts.value().acceptances_due
      : 0;
  }

  /** Colour of that badge: red once an acceptance has expired. */
  readonly acceptancesColor = computed(() =>
    this.findingCounts.hasValue() ? acceptancesColor(this.findingCounts.value()) : '',
  );

  /** Entries of the Référentiel section the current user may open. */
  readonly referenceNav = computed(() => this.allowed(this.referenceItems));

  /** Entries of the Administration section the current user may open. */
  readonly adminNav = computed(() => this.allowed(this.adminItems));

  readonly role = computed(() => ROLE_META[this.auth.identity()?.role ?? 'user']);
  /** Permissions of the caller, shown when hovering its role. */
  readonly permissions = computed(() =>
    describeGrants(this.auth.identity()?.permissions ?? {}, this.i18n).join('\n'),
  );

  constructor() {
    // The theme kept in the account of the user replaces the one of this browser
    void this.theme.load();
    // Agents add findings, proposals and requests while the browser tab is hidden
    reloadOnReturn(() => this.pendingCounts.changed());
    try {
      const query = window.matchMedia(NARROW_QUERY);
      this.narrow.set(query.matches);
      const onChange = (event: MediaQueryListEvent) => {
        this.narrow.set(event.matches);
        this.menuOpen.set(false);
      };
      query.addEventListener('change', onChange);
      inject(DestroyRef).onDestroy(() => query.removeEventListener('change', onChange));
    } catch {
      // No media queries (tests): the large-screen layout applies
    }
  }

  /** Expand or reduce the sidebar: a drawer on small screens, remembered on large ones. */
  toggleSidebar(): void {
    if (this.narrow()) {
      this.menuOpen.update((open) => !open);
      return;
    }
    const collapsed = !this.collapsed();
    this.collapsed.set(collapsed);
    try {
      localStorage.setItem(COLLAPSED_KEY, String(collapsed));
    } catch {
      // Not remembered by the browser
    }
  }

  /** Items whose permission the current user holds. */
  private allowed(items: readonly NavItem[]): NavItem[] {
    return items.filter(
      (item) =>
        (!item.permission || this.auth.can(item.permission)) &&
        !(item.hiddenWith && this.auth.can(item.hiddenWith)),
    );
  }

  closeMenu(): void {
    this.menuOpen.set(false);
  }

  onEscape(): void {
    this.closeMenu();
    this.userMenuOpen.set(false);
  }

  /**
   * Open the parent page, the last link of the breadcrumb. Never while the user types or fills in a
   * form (a text already written would be lost), nor again while the key is held down.
   */
  onBackspace(event: Event): void {
    const key = event as KeyboardEvent;
    const inForm = event.target instanceof Element && event.target.closest('form');
    if (key.repeat || inForm || !isPageKey(key) || hasDraft()) {
      return;
    }
    const parents = document.querySelectorAll<HTMLAnchorElement>('.breadcrumb a[href]');
    const parent = parents[parents.length - 1];
    if (parent) {
      event.preventDefault();
      parent.click();
    }
  }

  /** Close the user menu of the top bar when the focus leaves it. */
  onUserMenuFocusOut(event: FocusEvent): void {
    const menu = event.currentTarget as HTMLElement;
    if (!menu.contains(event.relatedTarget as Node | null)) {
      this.userMenuOpen.set(false);
    }
  }

  async logout(): Promise<void> {
    try {
      // Written to the audit log; the tab drops its session whatever the answer
      await firstValueFrom(this.api.logout());
    } catch {
      // Expired session or unreachable controller: nothing to record
    }
    this.auth.logout();
    await this.router.navigate(['/login']);
  }
}
