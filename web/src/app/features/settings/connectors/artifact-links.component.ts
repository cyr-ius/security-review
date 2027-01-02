import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, output, signal } from '@angular/core';
import { FormField, form, hidden, maxLength, minLength, required } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  ArtifactApplication,
  ArtifactLink,
  ArtifactRequest,
  ConnectorInfo,
} from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { errorDetail } from '../../../shared/utils/error-detail';
import { ArtifactBulkComponent } from './artifact-bulk.component';
import { ArtifactRuleComponent } from './artifact-rule.component';

/** Choice of the project list that creates a project: never a project name, which has no "+". */
const NEW_PROJECT = '+';

/**
 * Applications of an import source linked to the projects, in the settings dialog of the source: an
 * administrator searches the allowed repositories, the members only see their own applications.
 */
@Component({
  selector: 'app-artifact-links',
  imports: [ArtifactBulkComponent, ArtifactRuleComponent, DatePipe, FormField, TranslatePipe],
  templateUrl: './artifact-links.component.html',
})
export class ArtifactLinksComponent {
  private readonly api = inject(ApiService);
  readonly auth = inject(AuthService);

  readonly source = input.required<ConnectorInfo>();
  readonly links = input.required<readonly ArtifactLink[]>();
  /** Applications the members ask to link. */
  readonly requests = input.required<readonly ArtifactRequest[]>();
  readonly projectNames = input.required<readonly string[]>();
  /** The source is switched on: it can be searched. */
  readonly enabled = input.required<boolean>();
  /** An application was linked or unlinked: the page reloads them. */
  readonly changed = output<void>();

  readonly searchModel = signal({ text: '' });
  readonly searchForm = form(this.searchModel, (path) => {
    required(path.text);
    minLength(path.text, 2);
    maxLength(path.text, 100);
  });
  readonly newProject = NEW_PROJECT;
  readonly linkModel = signal({ project: '', newName: '', application: '' });
  readonly linkForm = form(this.linkModel, (path) => {
    required(path.project);
    required(path.application);
    hidden(path.newName, ({ valueOf }) => valueOf(path.project) !== NEW_PROJECT);
    required(path.newName);
    maxLength(path.newName, 200);
  });

  /** Applications found (null: no search yet). */
  readonly found = signal<readonly ArtifactApplication[] | null>(null);
  /** Projects created here, until the page reloads its list. */
  private readonly created = signal<readonly string[]>([]);
  readonly projects = computed(() =>
    [...new Set([...this.projectNames(), ...this.created()])].sort(),
  );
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
      this.found.set(await firstValueFrom(this.api.searchArtifacts(this.source().kind, text)));
      this.linkModel.update((model) => ({ ...model, application: '' }));
      return null;
    });
  }

  async link(event: Event): Promise<void> {
    event.preventDefault();
    if (this.linkForm().invalid()) {
      return;
    }
    const { application, newName } = this.linkModel();
    let project = this.linkModel().project;
    await this.run(async () => {
      if (project === NEW_PROJECT) {
        // The server normalizes the name; the project stays chosen if the link then fails
        project = (await firstValueFrom(this.api.createProject(newName.trim()))).project;
        // The session now reads this project
        this.auth.setIdentity(await firstValueFrom(this.api.me()));
        this.created.update((names) => [...names, project]);
        this.linkModel.update((model) => ({ ...model, project, newName: '' }));
        this.changed.emit();
      }
      await firstValueFrom(this.api.linkArtifact(this.source().kind, project, application));
      this.linkModel.set({ project: '', newName: '', application: '' });
      this.changed.emit();
      return msg('artifacts.linked', { project });
    });
  }

  async decide(request: ArtifactRequest, approve: boolean): Promise<void> {
    await this.run(async () => {
      if (approve) {
        await firstValueFrom(this.api.approveArtifactRequest(request.id));
      } else {
        await firstValueFrom(this.api.rejectArtifactRequest(request.id));
      }
      this.changed.emit();
      return approve
        ? msg('artifacts.linked', { project: request.project })
        : msg('artifacts.requestRejected');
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
