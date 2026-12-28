import { HttpErrorResponse } from '@angular/common/http';
import { Component, computed, inject, input, linkedSignal, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, disabled, form, maxLength } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg, serverDetail } from '../../../core/i18n/i18n.service';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  PROFILE_FIELDS,
  ProfileField,
  ProjectProfile,
  ProjectProfileFacts,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import {
  CHOICE_LABELS,
  CRS_LABELS,
  ChoiceField,
  EXPOSURE_LABELS,
  FIELD_LABELS,
  MEASURE_LABELS,
} from './profile-labels';

/** Fields of the form: the reference, the exposure and the URLs as typed, one per line. */
interface ProfileForm {
  reference: string;
  exposure: string;
  urls: string;
}

/** Longest internal reference (reports/project_profile.py). */
const MAX_REFERENCE_CHARS = 64;

type Choices = Record<ChoiceField, string[]>;

/** Values of a field of the card, as a list. */
function valuesOf(card: ProjectProfile | undefined, field: ProfileField): string[] {
  const value = card?.fields[field]?.value ?? [];
  return typeof value === 'string' ? [value] : value;
}

/**
 * Identity card of a project (kind, exposure, URLs, authentication, sensitive data, upstream
 * protections): what the MCP agent reports, confirmed or corrected by a holder of
 * findings.triage on the project, then the WAF recommendations of an exposed application.
 */
@Component({
  selector: 'app-project-profile',
  imports: [FormField, TranslatePipe],
  templateUrl: './project-profile.component.html',
  styleUrl: './project-profile.component.css',
})
export class ProjectProfileComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly i18n = inject(I18nService);

  readonly project = input.required<string>();

  readonly fieldLabels = FIELD_LABELS;
  readonly measureLabels = MEASURE_LABELS;
  readonly crsLabels = CRS_LABELS;
  readonly fields = PROFILE_FIELDS;
  /** The values offered for each field, with their label. */
  readonly exposures = Object.entries(EXPOSURE_LABELS).filter(([value]) => value !== 'unknown');
  readonly choices = Object.fromEntries(
    Object.entries(CHOICE_LABELS).map(([field, labels]) => [field, Object.entries(labels)]),
  ) as Record<ChoiceField, [string, MessageKey][]>;

  readonly state = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.projectProfile(params),
  });

  /** An agent never confirms its own report: a person who triages the project does. */
  readonly canEdit = computed(() => this.auth.can('findings.triage', this.project()));

  /** Folded by default: the header already gives the exposure. */
  readonly expanded = signal(false);
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly message = signal<Message | null>(null);

  /** Loaded once the card is unfolded, then again when the card changes. */
  readonly waf = rxResource({
    params: () => (this.expanded() && this.state.hasValue() ? this.state.value() : undefined),
    stream: ({ params }) => this.api.wafRecommendations(params.project),
  });

  readonly exposure = computed<MessageKey>(
    () => EXPOSURE_LABELS[valuesOf(this.card(), 'exposure')[0] ?? 'unknown'],
  );
  /** Some values come from the agent alone; an unknown exposure has nothing to confirm. */
  readonly toConfirm = computed(() =>
    Object.values(this.card()?.fields ?? {}).some(
      (field) => field.source === 'agent' && field.value !== 'unknown',
    ),
  );

  /** Filled with the known values, whoever gave them: saving the form confirms them. */
  readonly model = linkedSignal<ProfileForm>(() => {
    const exposure = valuesOf(this.card(), 'exposure')[0] ?? '';
    return {
      reference: valuesOf(this.card(), 'reference')[0] ?? '',
      exposure: exposure === 'unknown' ? '' : exposure,
      urls: valuesOf(this.card(), 'urls').join('\n'),
    };
  });
  readonly selected = linkedSignal<Choices>(() => ({
    kinds: valuesOf(this.card(), 'kinds'),
    authentication: valuesOf(this.card(), 'authentication'),
    sensitive_data: valuesOf(this.card(), 'sensitive_data'),
    protections: valuesOf(this.card(), 'protections'),
  }));
  readonly profileForm = form(this.model, (path) => {
    disabled(path, () => this.saving());
    maxLength(path.reference, MAX_REFERENCE_CHARS);
  });

  private card(): ProjectProfile | undefined {
    return this.state.hasValue() ? this.state.value() : undefined;
  }

  /** The field when its values are fixed choices, else null. */
  choiceField(field: ProfileField): ChoiceField | null {
    return field === 'reference' || field === 'exposure' || field === 'urls' ? null : field;
  }

  /** Values of a field as shown: translated, the reference and the URLs as they are. */
  display(field: ProfileField, value: string | string[] | null | undefined): string {
    const values = typeof value === 'string' ? [value] : (value ?? []);
    if (field === 'reference' || field === 'urls') {
      return values.join(', ');
    }
    const labels = field === 'exposure' ? EXPOSURE_LABELS : CHOICE_LABELS[field];
    return values.map((item) => this.i18n.translate(labels[item])).join(', ');
  }

  toggle(): void {
    this.expanded.update((expanded) => !expanded);
  }

  /** Add or remove a value; "none" excludes the others. */
  choose(field: ChoiceField, value: string, event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    this.selected.update((selected) => {
      const others = selected[field].filter((item) => item !== value);
      if (!checked) {
        return { ...selected, [field]: others };
      }
      const kept = value === 'none' ? [] : others.filter((item) => item !== 'none');
      return { ...selected, [field]: [...kept, value] };
    });
  }

  /** Confirm the whole card; a field left empty is not confirmed. */
  async save(event: Event): Promise<void> {
    event.preventDefault();
    if (this.saving()) {
      return;
    }
    const { reference, exposure, urls } = this.model();
    const selected = this.selected();
    const typed = urls.split(/\s+/).filter((url) => url !== '');
    const facts: ProjectProfileFacts = {
      reference: reference.trim() || null,
      kinds: orNull(selected.kinds),
      exposure: exposure || null,
      urls: orNull(typed),
      authentication: orNull(selected.authentication),
      sensitive_data: orNull(selected.sensitive_data),
      protections: orNull(selected.protections),
    };
    this.saving.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      this.state.set(await firstValueFrom(this.api.confirmProfile(this.project(), facts)));
      this.message.set(msg('profile.saved'));
    } catch (error: unknown) {
      this.error.set(
        error instanceof HttpErrorResponse && typeof error.error?.detail === 'string'
          ? serverDetail(error.error.detail)
          : msg(
              error instanceof HttpErrorResponse && error.status === 422
                ? invalidField(error)
                : 'profile.saveFailed',
            ),
      );
    } finally {
      this.saving.set(false);
    }
  }
}

/** Message of a refused card, from the field the server names. */
function invalidField(error: HttpErrorResponse): MessageKey {
  const detail: unknown = error.error?.detail;
  const onReference =
    Array.isArray(detail) && detail.some((item) => item?.loc?.includes?.('reference'));
  return onReference ? 'profile.invalidReference' : 'profile.invalidUrl';
}

function orNull(values: string[]): string[] | null {
  return values.length ? values : null;
}
