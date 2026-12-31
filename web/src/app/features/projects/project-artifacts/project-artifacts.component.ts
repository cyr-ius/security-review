import { DatePipe } from '@angular/common';
import { Component, computed, inject, input, linkedSignal, output, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { firstValueFrom, forkJoin, map, of } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ArtifactImported, ArtifactLink } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { errorDetail } from '../../../shared/utils/error-detail';

/**
 * Applications of Artifactory delivered by the project (nothing is shown without any): who may
 * save its reports chooses the version in production of each one and imports their dependencies.
 */
@Component({
  selector: 'app-project-artifacts',
  imports: [DatePipe, HelpLinkComponent, RouterLink, TranslatePipe],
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

  /** The versions are being chosen: they are only read from Artifactory then. */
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

  /** Path chosen for each application, by link id: the version already imported at first. */
  readonly chosen = linkedSignal<Record<number, string>>(() => {
    const read = this.versions.hasValue() ? this.versions.value() : [];
    return Object.fromEntries(
      read.map(({ link, versions }) => [
        link.id,
        versions.some((v) => v.path === link.imported_path) ? (link.imported_path ?? '') : '',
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
