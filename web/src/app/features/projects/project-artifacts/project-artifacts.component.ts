import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, linkedSignal, output, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, form, maxLength, minLength, required } from '@angular/forms/signals';
import { RouterLink } from '@angular/router';
import { firstValueFrom, forkJoin, map, of } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ArtifactImported, ArtifactLink, ArtifactStatus } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { errorDetail } from '../../../shared/utils/error-detail';

/**
 * Applications delivered by the project: who may save its reports requests one,
 * chooses the version in production of each one and imports their dependencies. The card tells
 * when the inventory is behind. Nothing is shown to a reader without any application.
 */
@Component({
  selector: 'app-project-artifacts',
  imports: [DatePipe, FormField, HelpLinkComponent, RouterLink, TranslatePipe],
  templateUrl: './project-artifacts.component.html',
})
export class ProjectArtifactsComponent {
  private readonly api = inject(ApiService);

  readonly project = input.required<string>();
  /** A report was saved: the page reloads its figures. */
  readonly imported = output<void>();

  readonly artifacts = rxResource({
    params: () => this.project(),
    stream: ({ params }) => this.api.projectArtifacts(params),
  });
  readonly applications = computed(() =>
    this.artifacts.hasValue() ? this.artifacts.value().applications : [],
  );
  readonly importable = computed(
    () => this.artifacts.hasValue() && this.artifacts.value().importable,
  );

  /** Sources switched on: the choice is only shown when there are several. */
  readonly sources = computed(() =>
    this.artifacts.hasValue() ? this.artifacts.value().sources : [],
  );
  readonly requests = computed(() =>
    this.artifacts.hasValue() ? this.artifacts.value().requests : [],
  );
  readonly visible = computed(
    () => this.importable() || this.applications().length > 0 || this.requests().length > 0,
  );

  /** Read apart: it queries the sources, and its failure only hides the warning. */
  private readonly status = rxResource({
    params: () =>
      this.applications().some((link) => link.imported_path) ? this.applications() : undefined,
    stream: () => this.api.artifactStatus(this.project()),
  });
  private readonly statusById = computed(
    () =>
      new Map<number, ArtifactStatus>(
        this.status.hasValue() ? this.status.value().map((item) => [item.id, item]) : [],
      ),
  );

  /** The application is being requested. */
  readonly requesting = linkedSignal({ source: this.project, computation: () => false });
  readonly requestModel = signal({ application: '', source: '' });
  readonly requestForm = form(this.requestModel, (path) => {
    required(path.application);
    minLength(path.application, 3);
    maxLength(path.application, 500);
  });

  /** The versions are being chosen: they are only read from their source then. */
  readonly choosing = linkedSignal({ source: this.project, computation: () => false });
  readonly versions = rxResource({
    params: () => (this.choosing() ? this.applications() : undefined),
    stream: ({ params }) =>
      params.length
        ? forkJoin(
            params.map((link) =>
              this.api
                .artifactVersions(link.project, link.id)
                .pipe(map((versions) => ({ link, versions }))),
            ),
          )
        : of([]),
  });
  readonly versionsError = computed(() => {
    const error = this.versions.error();
    return error
      ? msg('artifacts.versionsError', { detail: errorDetail(error.cause ?? error) })
      : null;
  });

  /** Path chosen for each application, by link id: the version in production when its rule tells
   * it, else the one already imported. */
  readonly chosen = linkedSignal<Record<number, string>>(() => {
    const read = this.versions.hasValue() ? this.versions.value() : [];
    return Object.fromEntries(
      read.map(({ link, versions }) => [
        link.id,
        versions.find((v) => v.production)?.path ??
          versions.find((v) => v.path === link.imported_path)?.path ??
          '',
      ]),
    );
  });
  readonly complete = computed(() => {
    const paths = Object.values(this.chosen());
    return paths.length > 0 && paths.every((path) => path);
  });

  readonly busy = signal(false);
  readonly result = linkedSignal<string, ArtifactImported | null>({
    source: this.project,
    computation: () => null,
  });
  readonly error = linkedSignal<string, Message | null>({
    source: this.project,
    computation: () => null,
  });

  /** Version of the last import: the folder of its file. */
  importedVersion(link: ArtifactLink): string {
    return link.imported_path?.split('/').at(-2) ?? '';
  }

  /** Why the inventory of an application is behind (null: it is not, or it is unknown). */
  warning(link: ArtifactLink): Message | null {
    const status = this.statusById().get(link.id);
    if (!status?.outdated) {
      return null;
    }
    return link.production_rule && status.production
      ? msg('artifacts.nowInProduction', { version: status.production.version })
      : msg('artifacts.newerDelivered', { version: status.latest?.version ?? '' });
  }

  async request(event: Event): Promise<void> {
    event.preventDefault();
    if (this.requestForm().invalid() || this.busy()) {
      return;
    }
    this.busy.set(true);
    this.error.set(null);
    try {
      const application = this.requestModel().application.trim();
      const source = this.requestModel().source || this.sources()[0].kind;
      await firstValueFrom(this.api.requestArtifact(source, this.project(), application));
      this.requestModel.set({ application: '', source: '' });
      this.requesting.set(false);
      this.artifacts.reload();
    } catch (error: unknown) {
      this.error.set(msg('settings.refusedDetail', { detail: errorDetail(error) }));
    } finally {
      this.busy.set(false);
    }
  }

  choose(link: ArtifactLink, event: Event): void {
    const path = (event.target as HTMLSelectElement).value;
    this.chosen.update((chosen) => ({ ...chosen, [link.id]: path }));
  }

  async import(event: Event): Promise<void> {
    event.preventDefault();
    if (!this.complete() || this.busy()) {
      return;
    }
    const project = this.project();
    this.busy.set(true);
    this.result.set(null);
    this.error.set(null);
    try {
      const saved = await firstValueFrom(
        this.api.importArtifacts(project, Object.values(this.chosen())),
      );
      if (project === this.project()) {
        this.result.set(saved);
        this.choosing.set(false);
        this.artifacts.reload();
        this.imported.emit();
      }
    } catch (error: unknown) {
      if (project === this.project()) {
        this.error.set(msg('artifacts.failed', { detail: errorDetail(error) }));
      }
    } finally {
      this.busy.set(false);
    }
  }
}
