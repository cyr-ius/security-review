import { HttpErrorResponse } from '@angular/common/http';
import { Component, computed, inject, input, linkedSignal, output, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, disabled, form, maxLength } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { I18nService, Message, msg, serverDetail } from '../../../core/i18n/i18n.service';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  CodebaseReviewState,
  PROFILE_FIELDS,
  ProfileField,
  ProjectProfile,
  ProjectProfileFacts,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { IconSelectComponent } from '../../../shared/components/icon-select/icon-select.component';
import { ProjectDefaultBranchComponent } from '../project-default-branch/project-default-branch.component';
import {
  CHOICE_LABELS,
  CRITICALITY_ICONS,
  CRITICALITY_LABELS,
  CRS_LABELS,
  ChoiceField,
  DATA_ICONS,
  EXPOSURE_ICONS,
  EXPOSURE_LABELS,
  FIELD_LABELS,
  MEASURE_LABELS,
  fieldValueLabels,
} from './profile-labels';

/** Fields of the form: the reference, the description, the exposure, the criticality and the URLs as typed, one per line. */
interface ProfileForm {
  reference: string;
  description: string;
  exposure: string;
  criticality: string;
  urls: string;
}

/** Longest internal reference (reports/project_profile.py). */
const MAX_REFERENCE_CHARS = 64;
/** Longest description (reports/project_profile.py). */
const MAX_DESCRIPTION_CHARS = 500;

type Choices = Record<ChoiceField, string[]>;

/** Values of a field of the card, as a list. */
function valuesOf(card: ProjectProfile | undefined, field: ProfileField): string[] {
  const value = card?.fields[field]?.value ?? [];
  return typeof value === 'string' ? [value] : value;
}

/**
 * Identity card of a project (description, kind, exposure, URLs, authentication, sensitive data, upstream
 * protections): what the MCP agent reports, confirmed or corrected by a holder of
 * findings.triage on the project, its default branch, then the WAF recommendations of an exposed application.
 */
@Component({
  selector: 'app-project-profile',
  imports: [FormField, IconSelectComponent, ProjectDefaultBranchComponent, TranslatePipe],
  templateUrl: './project-profile.component.html',
  styleUrl: './project-profile.component.css',
})
export class ProjectProfileComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly i18n = inject(I18nService);

  readonly project = input.required<string>();
  /** Holds the default branch: undefined until it is loaded. */
  readonly review = input<CodebaseReviewState>();
  readonly reviewChange = output<CodebaseReviewState>();

  readonly fieldLabels = FIELD_LABELS;
  readonly dataIcons = DATA_ICONS;
  readonly measureLabels = MEASURE_LABELS;
  readonly crsLabels = CRS_LABELS;
  readonly fields = PROFILE_FIELDS;
  /** The values offered for each field, with their label. */
  readonly exposures = computed(() =>
    ['unknown', ...Object.keys(EXPOSURE_LABELS).filter((value) => value !== 'unknown')].map(
      (value) => ({
        // An unknown exposure is an empty field: it cannot be confirmed
        value: value === 'unknown' ? '' : value,
        label: this.i18n.translate(EXPOSURE_LABELS[value]),
        icon: EXPOSURE_ICONS[value],
      }),
    ),
  );
  readonly criticalities = computed(() => [
    // Left empty: not confirmed
    { value: '', label: this.i18n.translate('profile.notSet'), icon: EXPOSURE_ICONS['unknown'] },
    ...Object.entries(CRITICALITY_LABELS).map(([value, label]) => ({
      value,
      label: this.i18n.translate(label),
      icon: CRITICALITY_ICONS[value],
    })),
  ]);
  readonly choices = Object.fromEntries(
    Object.entries(CHOICE_LABELS).map(([field, labels]) => [field, Object.entries(labels)]),
  ) as Record<ChoiceField, [string, MessageKey][]>;

  readonly state = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.projectProfile(params),
  });

  /** An agent never confirms its own report: a person who triages the project does. */
  readonly canEdit = computed(() => this.auth.can('findings.triage', this.project()));

  /** What the application does, also shown under the name of the project. */
  readonly description = computed(() => this.card()?.fields.description);

  /** Icon and label of the sensitive data the application handles, for the header. */
  readonly sensitiveData = computed(() =>
    valuesOf(this.card(), 'sensitive_data')
      .filter((value) => value in DATA_ICONS)
      .map((value) => ({
        value,
        icon: DATA_ICONS[value],
        label: CHOICE_LABELS.sensitive_data[value],
      })),
  );

  /** Whether the user has something to do in the card: values to confirm, or a default branch
   * that nobody knows yet. */
  private readonly todo = computed(
    () => {
      const review = this.review();
      const branchUnknown = review !== undefined && !review.default_branch;
      return {
        project: this.project(),
        pending: this.canEdit() && ((this.card()?.to_confirm ?? false) || branchUnknown),
      };
    },
    { equal: (a, b) => a.project === b.project && a.pending === b.pending },
  );
  /** Folded by default, the header already gives the exposure; unfolded on arrival when there is
   * something to do. It then only folds when the user asks, not once the card is saved. */
  readonly expanded = linkedSignal<{ project: string; pending: boolean }, boolean>({
    source: this.todo,
    computation: ({ project, pending }, previous) =>
      pending || (previous?.source.project === project && previous.value),
  });
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly message = signal<Message | null>(null);

  /** Loaded once the card is unfolded, then again when the card changes. */
  readonly waf = rxResource({
    params: () => (this.expanded() && this.state.hasValue() ? this.state.value() : undefined),
    stream: ({ params }) => this.api.wafRecommendations(params.project),
  });

  readonly exposure = computed(() => {
    const value = valuesOf(this.card(), 'exposure')[0] ?? 'unknown';
    return { label: EXPOSURE_LABELS[value], icon: EXPOSURE_ICONS[value] };
  });

  /** Filled with the known values, whoever gave them: saving the form confirms them. */
  readonly model = linkedSignal<ProfileForm>(() => {
    const exposure = valuesOf(this.card(), 'exposure')[0] ?? '';
    return {
      reference: valuesOf(this.card(), 'reference')[0] ?? '',
      description: valuesOf(this.card(), 'description')[0] ?? '',
      exposure: exposure === 'unknown' ? '' : exposure,
      criticality: valuesOf(this.card(), 'business_criticality')[0] ?? '',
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
    maxLength(path.description, MAX_DESCRIPTION_CHARS);
  });

  /** The card as the form gives it; a field left empty is null. */
  private readonly facts = computed<ProjectProfileFacts>(() => {
    const { reference, description, exposure, criticality, urls } = this.model();
    const selected = this.selected();
    return {
      reference: reference.trim() || null,
      // One paragraph, as the server stores it
      description: description.trim().replace(/\s+/g, ' ') || null,
      kinds: orNull(selected.kinds),
      exposure: exposure || null,
      urls: orNull(urls.split(/\s+/).filter((url) => url !== '')),
      authentication: orNull(selected.authentication),
      sensitive_data: orNull(selected.sensitive_data),
      business_criticality: criticality || null,
      protections: orNull(selected.protections),
    };
  });
  /** The form differs from the card, whatever the order of the values. */
  readonly changed = computed(() => {
    const facts = this.facts();
    return PROFILE_FIELDS.some((field) => {
      const value = facts[field] ?? [];
      const typed = typeof value === 'string' ? [value] : value;
      const known = valuesOf(this.card(), field).filter((item) => item !== 'unknown');
      return [...typed].sort().join('\n') !== [...known].sort().join('\n');
    });
  });
  /** Something to save: a change, or values of the agent to confirm as they are. */
  readonly canSave = computed(() => this.changed() || (this.card()?.to_confirm ?? false));

  private card(): ProjectProfile | undefined {
    return this.state.hasValue() ? this.state.value() : undefined;
  }

  /** The field when its values are fixed choices, else null. */
  choiceField(field: ProfileField): ChoiceField | null {
    return field === 'reference' ||
      field === 'description' ||
      field === 'exposure' ||
      field === 'business_criticality' ||
      field === 'urls'
      ? null
      : field;
  }

  /** Values of a field as shown: translated, the reference, the description and the URLs as they are. */
  display(field: ProfileField, value: string | string[] | null | undefined): string {
    const values = typeof value === 'string' ? [value] : (value ?? []);
    if (field === 'reference' || field === 'description' || field === 'urls') {
      return values.join(', ');
    }
    const labels = fieldValueLabels(field);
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
    // Enter submits the form even without its button
    if (this.saving() || !this.canSave()) {
      return;
    }
    this.saving.set(true);
    this.error.set(null);
    this.message.set(null);
    try {
      this.state.set(await firstValueFrom(this.api.confirmProfile(this.project(), this.facts())));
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
