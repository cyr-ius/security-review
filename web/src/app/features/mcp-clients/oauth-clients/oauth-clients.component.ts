import { DatePipe } from '@angular/common';
import { Component, computed, inject, linkedSignal, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, form, maxLength } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import { SortHeaderComponent } from '../../../shared/components/sort-header/sort-header.component';
import { TableControlsComponent } from '../../../shared/components/table-controls/table-controls.component';
import { UserAvatarComponent } from '../../../shared/components/user-avatar/user-avatar.component';
import { TableSort } from '../../../shared/utils/table-sort';
import { compareTableText, filterAndSortRows } from '../../../shared/utils/table-utils';
import {
  OAuthClientAdmin,
  OAuthOverview,
  OAuthSettingsUpdate,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { describeError } from '../../settings/settings-page';

type OAuthGrantAdmin = OAuthOverview['grants'][number];
type ApplicationSortKey = 'client' | 'created' | 'lastUsed';

/** A registered client (an application, for the page) with the accesses its users granted. */
interface Application {
  client: OAuthClientAdmin;
  /** Accesses to show: those of the searched users, or all of them. */
  grants: OAuthGrantAdmin[];
  /** Last use by any user, null when it was never used. */
  lastUsed: string | null;
}

/** Longest MCP endpoint URL accepted by the server (CONTROLLER_URL_MAX_CHARS). */
const MAX_URL_CHARS = 500;

/**
 * MCP clients page (tokens.manage): the OAuth login of the MCP clients, the settings in use and
 * every registered client (deletable), called an application, with its grants below it, one per
 * user approval (revocable, one by one or all at once), also while the login is off (the grants
 * are then suspended). The holders of settings.manage turn
 * the login on or off and set the URL of the MCP endpoint, unless their variable
 * (SECREVIEW_MCP_OAUTH_ENABLED, SECREVIEW_MCP_URL) is set.
 */
@Component({
  selector: 'app-oauth-clients',
  imports: [
    HelpLinkComponent,
    DatePipe,
    FormField,
    RefreshButtonComponent,
    SortHeaderComponent,
    TableControlsComponent,
    TranslatePipe,
    UserAvatarComponent,
  ],
  templateUrl: './oauth-clients.component.html',
})
export class OAuthClientsComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly i18n = inject(I18nService);

  readonly overview = rxResource({ stream: () => this.api.oauthOverview() });
  /** Outcome of a change of the settings, shown in their card. */
  readonly message = signal<Message | null>(null);
  readonly error = signal<Message | null>(null);
  /** Outcome of a revocation or a deletion, shown in the card of the applications. */
  readonly listMessage = signal<Message | null>(null);
  readonly listError = signal<Message | null>(null);
  readonly busy = signal(false);

  readonly search = signal('');
  readonly sort = new TableSort<ApplicationSortKey>(
    'oauth-applications',
    ['client', 'created', 'lastUsed'],
    'lastUsed',
    'desc',
  );
  /** Applications whose users are hidden (client ids); a search shows them all. */
  readonly collapsed = signal<ReadonlySet<string>>(new Set());
  readonly searching = computed(() => this.search().trim().length > 0);

  /**
   * Applications matching the search with their users. The search of an application keeps all its
   * users, the search of a user only its own accesses.
   */
  readonly applications = computed<Application[]>(() => {
    const data = this.overview.value();
    const key = this.sort.key();
    const direction = this.sort.direction();
    const query = this.search();
    const grantsOf = new Map<string, OAuthGrantAdmin[]>();
    for (const grant of data?.grants ?? []) {
      grantsOf.set(grant.client_id, [...(grantsOf.get(grant.client_id) ?? []), grant]);
    }

    const rows = (data?.clients ?? []).flatMap((client): Application[] => {
      const all = grantsOf.get(client.client_id) ?? [];
      const found = filterAndSortRows([client], query, direction, clientText, () => 0).length > 0;
      const grants = filterAndSortRows(
        all,
        found ? '' : query,
        direction,
        (grant) => grant.username,
        (left, right) => {
          switch (key) {
            case 'client':
              return compareTableText(left.username, right.username);
            case 'created':
              return compareDates(left.created_at, right.created_at);
            case 'lastUsed':
              return compareDates(lastActivity(left), lastActivity(right));
          }
        },
      );
      const used = all.flatMap((grant) => grant.last_used_at ?? []).sort(compareDates);
      return found || grants.length ? [{ client, grants, lastUsed: used.at(-1) ?? null }] : [];
    });

    return filterAndSortRows(
      rows,
      '',
      direction,
      () => '',
      (left, right) => {
        switch (key) {
          case 'client':
            return compareTableText(this.name(left.client), this.name(right.client));
          case 'created':
            return compareDates(left.client.created_at, right.client.created_at);
          case 'lastUsed':
            return compareDates(
              left.lastUsed ?? left.client.created_at,
              right.lastUsed ?? right.client.created_at,
            );
        }
      },
    );
  });

  readonly canManage = computed(() => this.auth.can('settings.manage'));

  /** Filled with the URL in use each time the settings are loaded, then edited by the form. */
  readonly model = linkedSignal(() => {
    const url = this.overview.value()?.settings.mcp_url;
    return { mcpUrl: url?.effective ?? url?.value ?? '' };
  });
  readonly urlForm = form(this.model, (path) => {
    maxLength(path.mcpUrl, MAX_URL_CHARS);
  });

  name(item: { client_name: string | null; client_id: string }): string {
    return item.client_name || item.client_id;
  }

  /** Show or hide the users of an application. */
  toggleUsers(clientId: string): void {
    this.collapsed.update((collapsed) => {
      const next = new Set(collapsed);
      if (!next.delete(clientId)) {
        next.add(clientId);
      }
      return next;
    });
  }

  /** Turn the login on (with the URL of the form) or off (every grant is suspended). */
  async toggle(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const enabled = input.checked;
    if (!enabled && !window.confirm(this.i18n.translate('oauth.confirmOff'))) {
      input.checked = true;
      return;
    }
    const values: OAuthSettingsUpdate = { enabled };
    if (enabled && !this.overview.value()?.settings.mcp_url.env_set) {
      const url = this.model().mcpUrl.trim();
      if (!url || this.urlForm().invalid()) {
        input.checked = false;
        this.error.set(msg('oauth.urlMissing'));
        return;
      }
      values.mcp_url = url;
    }
    const done = await this.save(values, msg(enabled ? 'oauth.turnedOn' : 'oauth.turnedOff'));
    if (!done) {
      input.checked = !enabled;
    }
  }

  async saveUrl(event: Event): Promise<void> {
    event.preventDefault();
    const url = this.model().mcpUrl.trim();
    if (this.urlForm().invalid() || (!url && this.overview.value()?.enabled)) {
      this.error.set(msg('oauth.urlMissing'));
      return;
    }
    await this.save({ mcp_url: url || null }, msg('oauth.urlSaved'));
  }

  revokeGrant(grant: OAuthGrantAdmin): Promise<void> {
    const client = this.name(grant);
    return this.run(
      this.i18n.translate('oauth.confirmRevokeGrant', { client, user: grant.username }),
      () => firstValueFrom(this.api.revokeOAuthGrant(grant.id)),
      msg('oauth.revoked', { client }),
    );
  }

  revokeAll(): Promise<void> {
    return this.run(this.i18n.translate('oauth.confirmRevokeAll'), async () => {
      const { revoked } = await firstValueFrom(this.api.revokeAllOAuthGrants());
      this.listMessage.set(msg('oauth.allRevoked', { count: revoked }));
    });
  }

  deleteClient(client: OAuthClientAdmin): Promise<void> {
    const name = this.name(client);
    return this.run(
      this.i18n.translate('oauth.confirmDeleteClient', { client: name }),
      () => firstValueFrom(this.api.deleteOAuthClient(client.client_id)),
      msg('oauth.clientDeleted', { client: name }),
    );
  }

  /** Send the settings, show the outcome and reload; return whether they were stored. */
  private async save(values: OAuthSettingsUpdate, success: Message): Promise<boolean> {
    if (this.busy()) {
      return false;
    }
    this.busy.set(true);
    this.clearMessages();
    try {
      await firstValueFrom(this.api.setOAuthSettings(values));
      this.message.set(success);
      this.overview.reload();
      return true;
    } catch (error: unknown) {
      this.error.set(describeError(error));
      return false;
    } finally {
      this.busy.set(false);
    }
  }

  private clearMessages(): void {
    this.message.set(null);
    this.error.set(null);
    this.listMessage.set(null);
    this.listError.set(null);
  }

  private async run(question: string, action: () => Promise<void>, done?: Message): Promise<void> {
    if (this.busy() || !window.confirm(question)) {
      return;
    }
    this.busy.set(true);
    this.clearMessages();
    try {
      await action();
      if (done) {
        this.listMessage.set(done);
      }
      this.overview.reload();
    } catch {
      this.listError.set(msg('oauth.revokeFailed'));
    } finally {
      this.busy.set(false);
    }
  }
}

/** Text of a client the search looks into. */
function clientText(client: OAuthClientAdmin): string {
  return [client.client_name ?? '', client.client_id, ...client.redirect_uris].join('\n');
}

/** Last use of a grant, or its approval while it was never used: a new one is not listed last. */
function lastActivity(grant: OAuthGrantAdmin): string {
  return grant.last_used_at ?? grant.created_at;
}

function compareDates(left: string, right: string): number {
  return Date.parse(left) - Date.parse(right);
}
