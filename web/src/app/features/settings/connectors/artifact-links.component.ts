import { DatePipe } from '@angular/common';
import { Component, inject, input, output, signal } from '@angular/core';
import { FormField, form, maxLength, minLength, required } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ArtifactApplication, ArtifactLink } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { errorDetail } from '../../../shared/utils/error-detail';

/**
 * Applications of Artifactory linked to the projects, in the settings dialog of the source: an
 * administrator searches the allowed repositories, the members only see their own applications.
 */
@Component({
  selector: 'app-artifact-links',
  imports: [DatePipe, FormField, TranslatePipe],
  templateUrl: './artifact-links.component.html',
})
export class ArtifactLinksComponent {
  private readonly api = inject(ApiService);

  readonly links = input.required<readonly ArtifactLink[]>();
  readonly projectNames = input.required<readonly string[]>();
  /** The source is switched on: Artifactory can be searched. */
  readonly enabled = input.required<boolean>();
  /** An application was linked or unlinked: the page reloads them. */
  readonly changed = output<void>();

  readonly searchModel = signal({ text: '' });
  readonly searchForm = form(this.searchModel, (path) => {
    required(path.text);
    minLength(path.text, 2);
    maxLength(path.text, 100);
  });
  readonly linkModel = signal({ project: '', application: '' });
  readonly linkForm = form(this.linkModel, (path) => {
    required(path.project);
    required(path.application);
  });

  /** Applications found (null: no search yet). */
  readonly found = signal<readonly ArtifactApplication[] | null>(null);
  readonly busy = signal(false);
  readonly message = signal<Message | null>(null);
  readonly error = signal<Message | null>(null);

  async search(event: Event): Promise<void> {
    event.preventDefault();
    if (this.searchForm().invalid()) {
      return;
    }
    await this.run(async () => {
      const text = this.searchModel().text.trim();
      this.found.set(await firstValueFrom(this.api.searchArtifacts(text)));
      this.linkModel.update((model) => ({ ...model, application: '' }));
      return null;
    });
  }

  async link(event: Event): Promise<void> {
    event.preventDefault();
    if (this.linkForm().invalid()) {
      return;
    }
    const { project, application } = this.linkModel();
    await this.run(async () => {
      await firstValueFrom(this.api.linkArtifact(project, application));
      this.linkModel.set({ project: '', application: '' });
      this.changed.emit();
      return msg('artifacts.linked', { project });
    });
  }

  async unlink(link: ArtifactLink): Promise<void> {
    await this.run(async () => {
      await firstValueFrom(this.api.unlinkArtifact(link.project, link.id));
      this.changed.emit();
      return msg('artifacts.unlinked');
    });
  }

  private async run(action: () => Promise<Message | null>): Promise<void> {
    this.busy.set(true);
    this.message.set(null);
    this.error.set(null);
    try {
      this.message.set(await action());
    } catch (error: unknown) {
      this.error.set(msg('settings.refusedDetail', { detail: errorDetail(error) }));
    } finally {
      this.busy.set(false);
    }
  }
}
