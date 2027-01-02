import { Component, computed, inject, input, linkedSignal, output, signal } from '@angular/core';
import { FormField, applyEach, form, maxLength } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg } from '../../../core/i18n/i18n.service';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  ConnectorInfo,
  ConnectorFieldInfo,
  ConnectorUpdate,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { fieldText } from '../../../core/services/export.service';
import { describeError } from '../settings-page';

/** Longest value accepted by the server (connectors.api.MAX_FIELD_CHARS). */
const MAX_VALUE_CHARS = 500;

/** Texts of the values of the fields that the server adds: the lowest level sent by a notifier, and
 * what to do when a ticket is closed. */
const CHOICE_LABELS: Record<string, Record<string, MessageKey>> = {
  min_level: {
    danger: 'connectors.level.danger',
    warning: 'connectors.level.warning',
    info: 'connectors.level.info',
  },
  closed_records: {
    ignore: 'connectors.closed.ignore',
    propose: 'connectors.closed.propose',
  },
};

/**
 * Connection of one connector, in its settings dialog. Its fields are those the connector
 * declares (the URL first): a field whose SECREVIEW_* variable is set is only shown; a secret is
 * never sent back by the server ('***', kept when saved unchanged).
 */
@Component({
  selector: 'app-connector-connection',
  imports: [FormField, TranslatePipe],
  templateUrl: './connector-connection.component.html',
})
export class ConnectorConnectionComponent {
  private readonly api = inject(ApiService);
  private readonly i18n = inject(I18nService);

  readonly connector = input.required<ConnectorInfo>();
  /** The connection was saved: the page reloads the settings. */
  readonly changed = output<void>();

  /** Values of the form, by field name, filled with the stored values. */
  readonly model = linkedSignal<Record<string, string>>(() =>
    Object.fromEntries(
      this.connector().fields.map((f) => [
        f.name,
        // A list shows the value in use
        f.value ?? (f.choices.length ? (f.effective ?? '') : ''),
      ]),
    ),
  );
  // Every field has the same bound: the schema must not read the input (not set yet when the
  // form is built)
  readonly connectionForm = form(this.model, (path) => {
    applyEach(path, (value) => maxLength(value, MAX_VALUE_CHARS));
  });

  /** Fields the web interface may change. */
  readonly editable = computed(() => this.connector().fields.filter((f) => !f.env_set));

  /** A notifier is tested with a message, not with a read-only request. */
  readonly notifier = computed(() => this.connector().purpose === 'notify');

  readonly busy = signal(false);
  readonly message = signal<Message | null>(null);
  readonly error = signal<Message | null>(null);

  /** Text of a field in the language of the interface. */
  text(field: ConnectorFieldInfo, key: 'label' | 'help' | 'placeholder'): string {
    return fieldText(field, key, this.i18n.language());
  }

  /** Text of a value of a list: only those of the fields the server adds are translated. */
  choice(field: ConnectorFieldInfo, value: string): string {
    const label = CHOICE_LABELS[field.name]?.[value];
    return label ? this.i18n.translate(label) : value;
  }

  /** Values of the editable fields ('' deletes the stored value). */
  private values(): ConnectorUpdate {
    const model = this.model();
    const values: ConnectorUpdate = {};
    for (const field of this.editable()) {
      const value = field.secret ? (model[field.name] ?? '') : (model[field.name] ?? '').trim();
      values[field.name] = value || null;
    }
    return values;
  }

  async save(event: Event): Promise<void> {
    event.preventDefault();
    if (this.connectionForm().invalid()) {
      return;
    }
    await this.run(async () => {
      await firstValueFrom(this.api.setConnector(this.connector().kind, this.values()));
      this.message.set(msg('connectors.saved'));
      this.changed.emit();
    });
  }

  /** Test the values of the form, without saving them. */
  async test(): Promise<void> {
    await this.run(async () => {
      const kind = this.connector().kind;
      const result = await firstValueFrom(this.api.testConnector(kind, this.values()));
      if (result.ok) {
        this.message.set(msg(this.notifier() ? 'connectors.testSent' : 'connectors.testOk'));
      } else {
        this.error.set(msg('connectors.testFailed', { message: result.message ?? '' }));
      }
    });
  }

  private async run(action: () => Promise<void>): Promise<void> {
    this.busy.set(true);
    this.message.set(null);
    this.error.set(null);
    try {
      await action();
    } catch (error: unknown) {
      this.error.set(describeError(error));
    } finally {
      this.busy.set(false);
    }
  }
}
