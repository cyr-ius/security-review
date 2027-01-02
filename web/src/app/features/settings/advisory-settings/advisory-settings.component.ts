import { DatePipe, DecimalPipe } from '@angular/common';
import {
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  linkedSignal,
  signal,
} from '@angular/core';
import { FieldTree, FormField, disabled, form, max, min, required } from '@angular/forms/signals';
import { rxResource } from '@angular/core/rxjs-interop';
import { firstValueFrom } from 'rxjs';
import { msg } from '../../../core/i18n/i18n.service';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { AdvisoryEcosystemResult, AdvisoryUpdate } from '../../../core/models/api.models';
import { RefreshButtonComponent } from '../../../shared/components/refresh-button/refresh-button.component';
import {
  TableControlMultiFilter,
  TableControlMultiFilterChange,
  knownValues,
  matchesFilter,
  TableControlsComponent,
} from '../../../shared/components/table-controls/table-controls.component';
import { SortHeaderComponent } from '../../../shared/components/sort-header/sort-header.component';
import { TableSort } from '../../../shared/utils/table-sort';
import { compareTableText, filterAndSortRows } from '../../../shared/utils/table-utils';
import { SettingsPage } from '../settings-page';

/** Delay between two refreshes of the OSV history while an update runs. */
const POLL_MS = 5000;

export const UPDATE_STATUS_META: Record<
  AdvisoryUpdate['status'],
  { label: MessageKey; css: string }
> = {
  running: { label: 'settings.statusRunning', css: 'text-bg-info' },
  success: { label: 'settings.statusSuccess', css: 'text-bg-success' },
  partial: { label: 'settings.statusPartial', css: 'text-bg-warning' },
  failed: { label: 'settings.statusFailed', css: 'text-bg-danger' },
  interrupted: { label: 'settings.statusInterrupted', css: 'text-bg-secondary' },
};

export const TRIGGER_LABELS: Record<AdvisoryUpdate['trigger'], MessageKey> = {
  schedule: 'settings.triggerSchedule',
  cli: 'settings.triggerCli',
  web: 'sso.webInterface',
};

/**
 * Administrator page: state of the OSV advisory database, its download configuration (the
 * download may be turned on, given an interval, its ecosystems and the exploitation data chosen
 * here while their variable is not set), history of its updates and manual update.
 */
@Component({
  selector: 'app-advisory-settings',
  imports: [
    HelpLinkComponent,
    DatePipe,
    FormField,
    DecimalPipe,
    RefreshButtonComponent,
    SortHeaderComponent,
    TableControlsComponent,
    TranslatePipe,
  ],
  templateUrl: './advisory-settings.component.html',
  styleUrl: '../settings.css',
})
export class AdvisorySettingsComponent extends SettingsPage {
  readonly advisories = rxResource({ stream: () => this.api.advisories() });

  readonly statusMeta = UPDATE_STATUS_META;
  readonly triggerLabels = TRIGGER_LABELS;
  readonly historySearch = signal('');
  readonly historySort = new TableSort<'started' | 'trigger' | 'status' | 'duration'>(
    'advisory-history',
    ['started', 'trigger', 'status', 'duration'],
    'started',
    'desc',
  );
  readonly historyStatusFilter = signal<AdvisoryUpdate['status'][]>([]);
  readonly historyTriggerFilter = signal<AdvisoryUpdate['trigger'][]>([]);
  readonly historyFilters = computed<TableControlMultiFilter[]>(() => [
    {
      key: 'status',
      label: this.i18n.translate('settings.status'),
      allLabel: this.i18n.translate('common.all'),
      values: this.historyStatusFilter(),
      options: [
        ...Object.entries(this.statusMeta).map(([value, meta]) => ({
          value,
          label: this.i18n.translate(meta.label),
        })),
      ],
    },
    {
      key: 'trigger',
      label: this.i18n.translate('settings.trigger'),
      allLabel: this.i18n.translate('common.all'),
      values: this.historyTriggerFilter(),
      options: [
        ...Object.entries(this.triggerLabels).map(([value, label]) => ({
          value,
          label: this.i18n.translate(label),
        })),
      ],
    },
  ]);
  readonly visibleUpdates = computed(() => {
    const status = this.historyStatusFilter();
    const trigger = this.historyTriggerFilter();
    const updates = (this.advisories.value()?.updates ?? []).filter(
      (update) => matchesFilter(status, update.status) && matchesFilter(trigger, update.trigger),
    );
    const sort = this.historySort.key();
    return filterAndSortRows(
      updates,
      this.historySearch(),
      this.historySort.direction(),
      (update) =>
        [
          update.started_at,
          update.triggered_by ?? '',
          this.i18n.translate(this.statusMeta[update.status].label),
          this.i18n.translate(this.triggerLabels[update.trigger]),
          JSON.stringify(update.results),
        ].join(' '),
      (left, right) => {
        if (sort === 'trigger') {
          return compareTableText(
            this.i18n.translate(this.triggerLabels[left.trigger]),
            this.i18n.translate(this.triggerLabels[right.trigger]),
          );
        }
        if (sort === 'status') {
          return compareTableText(
            this.i18n.translate(this.statusMeta[left.status].label),
            this.i18n.translate(this.statusMeta[right.status].label),
          );
        }
        if (sort === 'duration') {
          const elapsed = (update: AdvisoryUpdate) =>
            update.finished_at
              ? Date.parse(update.finished_at) - Date.parse(update.started_at)
              : -1;
          return elapsed(left) - elapsed(right);
        }
        return left.started_at.localeCompare(right.started_at);
      },
    );
  });

  readonly ecosystems = computed(() =>
    Object.entries(this.advisories.value()?.database.by_ecosystem ?? {}).sort(([a], [b]) =>
      a.localeCompare(b),
    ),
  );

  /**
   * Next automatic download, as the Controller server schedules it (advisory_sync): the last
   * import plus the interval, at once when the database is empty or older than the interval.
   */
  readonly nextUpdate = computed<{ kind: 'off' } | { kind: 'soon' } | { kind: 'at'; at: Date }>(
    () => {
      const osv = this.settings.value()?.osv;
      const last = this.advisories.value()?.database.last_imported_at;
      if (!osv?.download_enabled) {
        return { kind: 'off' };
      }
      const at = last ? new Date(Date.parse(last) + osv.update_interval_hours * 3_600_000) : null;
      return at && at.getTime() > Date.now() ? { kind: 'at', at } : { kind: 'soon' };
    },
  );

  /** Ecosystems that can be downloaded, in the order of the server. */
  readonly supportedEcosystems = computed(
    () => this.settings.value()?.osv.ecosystems.supported ?? [],
  );

  /** Filled with the effective ecosystems each time they are loaded, then edited by the form. */
  readonly ecosystemsModel = linkedSignal<Record<string, boolean>>(() => {
    const ecosystems = this.settings.value()?.osv.ecosystems;
    const chosen = new Set((ecosystems?.effective ?? '').split(',').map((name) => name.trim()));
    return Object.fromEntries(
      (ecosystems?.supported ?? []).map((name) => [name, chosen.has(name)]),
    );
  });
  readonly ecosystemsForm = form(this.ecosystemsModel);

  /** Interval of the download, filled with the effective one each time it is loaded. */
  readonly intervalModel = linkedSignal(() => ({
    hours: this.settings.value()?.osv.update_interval_hours ?? 24,
  }));
  readonly intervalForm = form(this.intervalModel, (path) => {
    required(path.hours);
    min(path.hours, 1);
    max(path.hours, 8760);
    disabled(path.hours, () => this.settings.value()?.osv.interval.env_set ?? false);
  });

  /** Turn the automatic download on or off. */
  async setDownload(event: Event): Promise<void> {
    const enabled = (event.target as HTMLInputElement).checked;
    await this.run(
      () => firstValueFrom(this.api.setOsvDownload({ enabled })),
      enabled ? msg('settings.downloadOnSaved') : msg('settings.downloadOffSaved'),
    );
  }

  /** Download the exploitation data (CISA KEV, EPSS) with each OSV update, or stop. */
  async setExploitData(event: Event): Promise<void> {
    const enabled = (event.target as HTMLInputElement).checked;
    await this.run(
      () => firstValueFrom(this.api.setOsvDownload({ exploit_data: enabled })),
      enabled ? msg('settings.exploitOnSaved') : msg('settings.exploitOffSaved'),
    );
  }

  async saveInterval(event: Event): Promise<void> {
    event.preventDefault();
    const hours = Number(this.intervalModel().hours);
    if (this.intervalForm().invalid() || !Number.isInteger(hours)) {
      this.error.set(msg('settings.intervalInvalid'));
      return;
    }
    await this.run(
      () => firstValueFrom(this.api.setOsvDownload({ update_interval_hours: hours })),
      msg('settings.intervalSaved'),
    );
  }

  /** Checkbox of an ecosystem. */
  ecosystemField(name: string): FieldTree<boolean> {
    return this.ecosystemsForm[name] as FieldTree<boolean>;
  }

  /** Saved as soon as a box is ticked or unticked (at least one ecosystem stays chosen). */
  async saveEcosystems(): Promise<void> {
    const chosen = this.supportedEcosystems().filter((name) => this.ecosystemsModel()[name]);
    if (!chosen.length) {
      this.error.set(msg('settings.ecosystemsMissing'));
      // Tick again the boxes of the stored choice
      this.reload();
      return;
    }
    await this.run(
      () => firstValueFrom(this.api.setOsvEcosystems(chosen)),
      msg('settings.ecosystemsSaved'),
    );
  }

  /** Delete the stored choice: SECREVIEW_OSV_ECOSYSTEMS (or its default) applies again. */
  async resetEcosystems(): Promise<void> {
    await this.run(
      () => firstValueFrom(this.api.setOsvEcosystems(null)),
      msg('settings.storedDeleted'),
    );
  }

  private pollTimer: ReturnType<typeof setTimeout> | undefined;

  onHistoryFilter({ key, values }: TableControlMultiFilterChange): void {
    if (key === 'status') {
      const statuses = Object.keys(this.statusMeta) as AdvisoryUpdate['status'][];
      this.historyStatusFilter.set(knownValues(values, statuses));
    } else if (key === 'trigger') {
      const triggers = Object.keys(this.triggerLabels) as AdvisoryUpdate['trigger'][];
      this.historyTriggerFilter.set(knownValues(values, triggers));
    }
  }

  constructor() {
    super();
    // Follow an update in progress until it finishes
    effect(() => {
      clearTimeout(this.pollTimer);
      if (this.advisories.value()?.running) {
        this.pollTimer = setTimeout(() => this.advisories.reload(), POLL_MS);
      }
    });
    inject(DestroyRef).onDestroy(() => clearTimeout(this.pollTimer));
  }

  override reload(): void {
    super.reload();
    this.advisories.reload();
  }

  async startUpdate(): Promise<void> {
    if (this.busy() || !window.confirm(this.i18n.translate('settings.confirmUpdate'))) {
      return;
    }
    await this.run(
      () => firstValueFrom(this.api.startAdvisoryUpdate()),
      msg('settings.updateStarted'),
    );
  }

  /** Imported advisories, or the error, of each ecosystem of an update. */
  outcome(update: AdvisoryUpdate): { name: string; text: string; failed: boolean }[] {
    return Object.entries(update.results).map(([name, result]) => {
      if (typeof result === 'string') {
        return { name: this.i18n.translate('settings.error'), text: result, failed: true };
      }
      const stats = result as AdvisoryEcosystemResult;
      return stats.error
        ? { name, text: stats.error, failed: true }
        : {
            name,
            text: this.i18n.translate('settings.imported', { count: stats.imported ?? 0 }),
            failed: false,
          };
    });
  }

  /** Duration of a finished update, in a short human form. */
  duration(update: AdvisoryUpdate): string {
    if (!update.finished_at) {
      return '—';
    }
    const seconds = Math.round(
      (Date.parse(update.finished_at) - Date.parse(update.started_at)) / 1000,
    );
    return seconds < 60 ? `${seconds} s` : `${Math.floor(seconds / 60)} min ${seconds % 60} s`;
  }
}
