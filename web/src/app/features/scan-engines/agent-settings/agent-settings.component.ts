import { Component, computed, linkedSignal } from '@angular/core';
import { FormField, disabled, form, max, min, required, validate } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { SettingsPage } from '../../settings/settings-page';

/** Most lines accepted by the server (app_settings.MAX_SCAN_CODE_LINES). */
const MAX_SCAN_CODE_LINES = 100_000;

/** How the report language is chosen in the form (without SECREVIEW_REPORT_LANGUAGE). */
type LanguageMode = 'agent' | 'custom';

/** Same rule as the server: a language name or code, nothing that could carry instructions. */
const LANGUAGE_PATTERN = /^[\p{L} \-_()]{0,40}$/u;

/** Fields of the report language form. */
interface LanguageFormModel {
  mode: LanguageMode;
  language: string;
}

/**
 * Settings of the agents, on the Activity page: whether they may run security-review-ci on the
 * workstations, the largest file they scan with scan_code and the language of their reports.
 * SECREVIEW_AGENT_CI_CLIENT_ENABLED, SECREVIEW_SCAN_CODE_MAX_LINES and SECREVIEW_REPORT_LANGUAGE,
 * when set, take precedence: their field is then locked.
 */
@Component({
  selector: 'app-agent-settings',
  imports: [FormField, TranslatePipe],
  templateUrl: './agent-settings.component.html',
})
export class AgentSettingsComponent extends SettingsPage {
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

  /** Let the agents run security-review-ci on the workstations, or stop. */
  async setCiClient(event: Event): Promise<void> {
    const input = event.target as HTMLInputElement;
    const enabled = input.checked;
    await this.run(
      () => firstValueFrom(this.api.setAgentScans({ ci_client_enabled: enabled })),
      msg('scanEngines.agentScansSaved'),
    );
    if (this.error()) {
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
    await this.run(
      () => firstValueFrom(this.api.setAgentScans({ scan_code_max_lines: lines })),
      msg('scanEngines.agentScansSaved'),
    );
  }

  /** Filled with the stored value each time it is loaded, then edited by the form. */
  readonly languageModel = linkedSignal<LanguageFormModel>(() => {
    const stored = this.settings.value()?.report_language.value;
    return { mode: stored ? 'custom' : 'agent', language: stored ?? '' };
  });
  readonly languageForm = form(this.languageModel, (path) => {
    validate(path.language, ({ value, valueOf }) =>
      valueOf(path.mode) === 'custom' && !LANGUAGE_PATTERN.test(value().trim())
        ? { kind: 'pattern', message: this.i18n.translate('settings.languagePattern') }
        : undefined,
    );
  });
  readonly languageMode = computed(() => this.languageModel().mode);

  readonly languageSuggestions = [
    'French',
    'English',
    'German',
    'Spanish',
    'Italian',
    'Portuguese',
  ];

  readonly languageValid = computed(() => this.languageForm().valid());

  async saveLanguage(event: Event): Promise<void> {
    event.preventDefault();
    const { mode, language } = this.languageModel();
    const value = mode === 'agent' ? null : language.trim();
    if (mode === 'custom' && (!value || !this.languageValid())) {
      this.error.set(msg('settings.languageMissing'));
      return;
    }
    await this.run(
      () => firstValueFrom(this.api.setReportLanguage(value)),
      msg('settings.languageSaved'),
    );
  }

  /** "Chosen by the agent" needs nothing else: it is saved at once, a custom language on submit. */
  async languageModeChanged(): Promise<void> {
    if (this.languageMode() === 'agent') {
      await this.run(
        () => firstValueFrom(this.api.setReportLanguage(null)),
        msg('settings.languageSaved'),
      );
    }
  }

  /** Delete the stored value that SECREVIEW_REPORT_LANGUAGE hides. */
  async deleteStoredLanguage(): Promise<void> {
    await this.run(
      () => firstValueFrom(this.api.setReportLanguage(null)),
      msg('settings.storedDeleted'),
    );
  }
}
