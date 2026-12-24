import { DatePipe } from '@angular/common';
import { Component, DestroyRef, inject, linkedSignal, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, disabled, form, max, min, required } from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg } from '../../core/i18n/i18n.service';
import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { ScanEngine, ScanEngineList } from '../../core/models/api.models';
import { ApiService } from '../../core/services/api.service';
import { AuthService } from '../../core/services/auth.service';
import { HelpLinkComponent } from '../../shared/components/help-link/help-link.component';
import { RefreshButtonComponent } from '../../shared/components/refresh-button/refresh-button.component';
import { scanEngineOutage } from '../../shared/utils/scan-engine-outage';
import { describeError } from '../settings/settings-page';
import { ScanEngineFlowComponent } from './scan-engine-flow/scan-engine-flow.component';

/** Most lines accepted by the server (app_settings.MAX_SCAN_CODE_LINES). */
const MAX_SCAN_CODE_LINES = 100_000;

/** Frequent refresh keeps short-running scans visible in the activity diagram. */
const REFRESH_MS = 2_000;

/**
 * Activity page (settings.manage): the activity diagram of the agents, pipelines, MCP and
 * Controller servers and scan engines, the delegation of the code scans and the scans offered to
 * the agents, then the engines enrolled with the shared secret, with
 * their version, address and last activity, each one revocable (its access token stops working).
 * It links to the audit log, out of the menu for its users. The page reloads itself while it is
 * visible.
 */
@Component({
  selector: 'app-scan-engine-list',
  imports: [
    DatePipe,
    FormField,
    HelpLinkComponent,
    RefreshButtonComponent,
    RouterLink,
    ScanEngineFlowComponent,
    TranslatePipe,
  ],
  templateUrl: './scan-engine-list.component.html',
  // The alert of the outage keeps the line breaks of its message; the warning next to the
  // fallback switch blinks when the code scans start being refused, with reduced motion too,
  // for 5 seconds only (WCAG 2.2.2: no control is needed to stop it), then stays visible
  styles: `
    .pre-line {
      white-space: pre-line;
    }
    .blink {
      animation: blink 1s steps(2, start) 5;
    }
    @keyframes blink {
      to {
        visibility: hidden;
      }
    }
  `,
})
export class ScanEngineListComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);

  /** The Audit log button: the page is out of the menu for those who can open this one. */
  readonly canReadAudit = inject(AuthService).can('audit.read');

  /** Stored settings: the delegation of scan_code, the Controller server address it needs and the
   * scans offered to the agents. */
  readonly settings = rxResource({ stream: () => this.api.appSettings() });

  /** Largest file scanned with scan_code, filled with the effective value each time it is loaded. */
  readonly linesModel = linkedSignal(() => ({
    lines: this.settings.value()?.agent_scans.scan_code_max_lines.effective ?? 0,
  }));
  readonly linesForm = form(this.linesModel, (path) => {
    required(path.lines);
    min(path.lines, 0);
    max(path.lines, MAX_SCAN_CODE_LINES);
    disabled(
      path.lines,
      () => this.settings.value()?.agent_scans.scan_code_max_lines.env_set ?? false,
    );
  });

  readonly engineList = signal<ScanEngineList | null>(null);
  /** The engines are on but none is active (see scanEngineOutage). */
  readonly outage = scanEngineOutage;
  readonly initialLoading = signal(true);
  readonly manualRefreshing = signal(false);
  readonly loadError = signal(false);
  readonly message = signal<Message | null>(null);
  readonly error = signal<Message | null>(null);
  readonly busy = signal(false);
  private autoRefreshing = false;
  private requestVersion = 0;

  private readonly ticker = setInterval(() => {
    if (!document.hidden) {
      void this.loadEngines('automatic');
    }
  }, REFRESH_MS);

  constructor() {
    inject(DestroyRef).onDestroy(() => clearInterval(this.ticker));
    void this.loadEngines('initial');
  }

  async refresh(): Promise<void> {
    if (this.manualRefreshing()) {
      return;
    }
    this.manualRefreshing.set(true);
    this.error.set(null);
    this.settings.reload();
    await this.loadEngines('manual');
  }

  /**
   * Load the engines. An automatic reload is skipped while another one runs; a forced one (after
   * an action) never is, and its newer requestVersion discards the answer of a reload in flight,
   * which may predate the action.
   */
  private async loadEngines(source: 'initial' | 'manual' | 'automatic' | 'forced'): Promise<void> {
    if (source === 'automatic' && this.autoRefreshing) {
      return;
    }
    if (source === 'automatic') {
      this.autoRefreshing = true;
    }
    const requestVersion = ++this.requestVersion;
    try {
      const engines = await firstValueFrom(this.api.scanEngines());
      if (requestVersion === this.requestVersion) {
        this.engineList.set(engines);
        this.loadError.set(false);
      }
    } catch (error: unknown) {
      if (requestVersion === this.requestVersion) {
        if (!this.engineList()) {
          this.loadError.set(true);
        }
        if (source === 'manual') {
          this.error.set(describeError(error));
        }
      }
    } finally {
      if (source === 'initial') {
        this.initialLoading.set(false);
      } else if (source === 'manual') {
        this.manualRefreshing.set(false);
      } else if (source === 'automatic') {
        this.autoRefreshing = false;
      }
    }
  }

  /** Delegate scan_code of the MCP servers to the Controller server address, or stop. */
  async setScanDelegation(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const enabled = input.checked;
    this.busy.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      await firstValueFrom(this.api.setMcpScanDelegation(enabled));
      this.message.set(
        enabled ? msg('scanEngines.delegationOn') : msg('scanEngines.delegationOff'),
      );
    } catch (error: unknown) {
      // The switch shows the stored state again
      input.checked = !enabled;
      this.error.set(describeError(error));
    } finally {
      this.busy.set(false);
      this.settings.reload();
    }
  }

  /** Let the agents run security-review-ci on the workstations, or stop. */
  async setCiClient(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const enabled = input.checked;
    if (!(await this.saveAgentScans({ ci_client_enabled: enabled }))) {
      // The switch shows the stored state again
      input.checked = !enabled;
    }
  }

  async saveLines(event: Event): Promise<void> {
    event.preventDefault();
    const lines = Number(this.linesModel().lines);
    if (this.linesForm().invalid() || !Number.isInteger(lines)) {
      this.message.set(null);
      this.error.set(msg('scanEngines.agentScansLinesInvalid', { max: MAX_SCAN_CODE_LINES }));
      return;
    }
    await this.saveAgentScans({ scan_code_max_lines: lines });
  }

  /** Save the scans offered to the agents; false when the server refused them. */
  private async saveAgentScans(
    values: Parameters<ApiService['setAgentScans']>[0],
  ): Promise<boolean> {
    this.busy.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      await firstValueFrom(this.api.setAgentScans(values));
      this.message.set(msg('scanEngines.agentScansSaved'));
      this.settings.reload();
      return true;
    } catch (error: unknown) {
      this.error.set(describeError(error));
      return false;
    } finally {
      this.busy.set(false);
    }
  }

  /** Switch the fallback: on, the Controller server scans the files no engine scanned. */
  async setFallback(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const fallback = input.checked ? 'local' : 'refuse';
    this.busy.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      this.engineList.set(await firstValueFrom(this.api.setScanEngineFallback(fallback)));
      this.message.set(
        fallback === 'local' ? msg('scanEngines.fallbackOn') : msg('scanEngines.fallbackOff'),
      );
    } catch (error: unknown) {
      // The switch shows the stored state again
      input.checked = !input.checked;
      this.error.set(describeError(error));
    } finally {
      this.busy.set(false);
    }
  }

  async revoke(engine: ScanEngine): Promise<void> {
    const name = engine.name;
    if (
      this.busy() ||
      !window.confirm(this.i18n.translate('scanEngines.confirmRevoke', { name }))
    ) {
      return;
    }
    this.busy.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      await firstValueFrom(this.api.revokeScanEngine(engine.id));
      this.message.set(msg('scanEngines.revoked', { name }));
      void this.loadEngines('forced');
    } catch (error: unknown) {
      this.error.set(describeError(error));
    } finally {
      this.busy.set(false);
    }
  }
}
