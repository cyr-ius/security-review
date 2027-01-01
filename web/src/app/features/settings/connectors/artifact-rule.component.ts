import { Component, computed, inject, input, linkedSignal, output, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ArtifactLink } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { errorDetail } from '../../../shared/utils/error-detail';

/** A label of Harbor is stored as ``label=<name>``, a property of Artifactory as ``key=value``. */
const LABEL = 'label=';

type RuleKind = 'manual' | 'latest' | 'property';

/** How the version in production of an application is recognized; saved as soon as it changes. */
@Component({
  selector: 'app-artifact-rule',
  imports: [TranslatePipe],
  templateUrl: './artifact-rule.component.html',
})
export class ArtifactRuleComponent {
  private readonly api = inject(ApiService);

  readonly link = input.required<ArtifactLink>();
  readonly changed = output<void>();

  readonly kinds: readonly RuleKind[] = ['manual', 'latest', 'property'];
  readonly kind = linkedSignal<RuleKind>(() => {
    const rule = this.link().production_rule;
    return rule === null ? 'manual' : rule === 'latest' ? 'latest' : 'property';
  });
  /** Images of Harbor have labels instead of properties. */
  readonly labelled = computed(() => this.link().source === 'harbor');
  readonly property = computed(() => {
    const rule = this.link().production_rule;
    if (rule === null || rule === 'latest') {
      return '';
    }
    return this.labelled() ? rule.slice(LABEL.length) : rule;
  });
  readonly busy = signal(false);
  readonly error = signal<Message | null>(null);

  async choose(event: Event): Promise<void> {
    const kind = (event.target as HTMLSelectElement).value as RuleKind;
    this.kind.set(kind);
    // A property is saved once it is typed
    if (kind !== 'property') {
      await this.save(kind === 'latest' ? 'latest' : null);
    }
  }

  async typed(event: Event): Promise<void> {
    const property = (event.target as HTMLInputElement).value.trim();
    if (property) {
      await this.save(this.labelled() ? LABEL + property : property);
    }
  }

  private async save(rule: string | null): Promise<void> {
    this.busy.set(true);
    this.error.set(null);
    try {
      await firstValueFrom(this.api.setArtifactRule(this.link().project, this.link().id, rule));
      this.changed.emit();
    } catch (error: unknown) {
      this.error.set(msg('settings.refusedDetail', { detail: errorDetail(error) }));
    } finally {
      this.busy.set(false);
    }
  }
}
