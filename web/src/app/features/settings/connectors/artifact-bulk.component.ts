import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, computed, inject, input, output, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { Message, msg } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { UnlinkedApplication } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { errorDetail } from '../../../shared/utils/error-detail';

interface Row extends UnlinkedApplication {
  project: string;
  checked: boolean;
  error: string | null;
}

/** Builds read by one request (limit of the server). */
const NAMES_PER_REQUEST = 20;

/** Name as the server normalizes it (close enough to tell a known project from a new one). */
function normalized(name: string): string {
  return name
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, '-')
    .replace(/^-|-$/g, '');
}

/**
 * Applications of an import source linked to no project: an administrator checks them, corrects the
 * suggested names, then links them all at once, their missing projects created on the way.
 */
@Component({
  selector: 'app-artifact-bulk',
  imports: [DatePipe, TranslatePipe],
  templateUrl: './artifact-bulk.component.html',
})
export class ArtifactBulkComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);

  /** Kind of the import source. */
  readonly source = input.required<string>();
  readonly projectNames = input.required<readonly string[]>();
  /** Applications were linked: the page reloads them. */
  readonly changed = output<void>();

  /** null: not listed yet. */
  readonly rows = signal<readonly Row[] | null>(null);
  readonly truncated = signal(false);
  readonly filter = signal('');
  readonly shown = computed(() => {
    const text = this.filter().trim().toLowerCase();
    return (this.rows() ?? []).filter((row) => row.application.toLowerCase().includes(text));
  });
  readonly checked = computed(() => (this.rows() ?? []).filter((row) => row.checked));
  readonly allShownChecked = computed(
    () => this.shown().length > 0 && this.shown().every((row) => row.checked),
  );
  private readonly known = computed(() => new Set(this.projectNames()));
  /** Checked applications by project: two of them may share one, which must be meant. */
  private readonly uses = computed(() => {
    const uses = new Map<string, number>();
    for (const row of this.checked()) {
      const name = normalized(row.project);
      uses.set(name, (uses.get(name) ?? 0) + 1);
    }
    return uses;
  });
  readonly canCreate = computed(() => this.auth.can('projects.create'));
  readonly ready = computed(
    () => this.checked().length > 0 && this.checked().every((row) => normalized(row.project)),
  );

  readonly busy = signal(false);
  readonly progress = signal<{ done: number; total: number } | null>(null);
  readonly message = signal<Message | null>(null);
  readonly error = signal<Message | null>(null);

  exists(row: Row): boolean {
    return this.known().has(normalized(row.project));
  }

  shared(row: Row): boolean {
    return row.checked && (this.uses().get(normalized(row.project)) ?? 0) > 1;
  }

  filterBy(event: Event): void {
    this.filter.set((event.target as HTMLInputElement).value);
  }

  check(row: Row, event: Event): void {
    this.update(row.application, { checked: (event.target as HTMLInputElement).checked });
  }

  checkShown(event: Event): void {
    const checked = (event.target as HTMLInputElement).checked;
    const shown = new Set(this.shown().map((row) => row.application));
    this.rows.update(
      (rows) =>
        rows?.map((row) => (shown.has(row.application) ? { ...row, checked } : row)) ?? null,
    );
  }

  rename(row: Row, event: Event): void {
    const project = (event.target as HTMLInputElement).value;
    this.update(row.application, { project, error: null });
  }

  async list(): Promise<void> {
    await this.run(async () => {
      const found = await firstValueFrom(this.api.unlinkedArtifacts(this.source()));
      this.truncated.set(found.truncated);
      this.rows.set(
        found.applications.map((item) => ({
          ...item,
          project: item.suggested_project,
          checked: false,
          error: null,
        })),
      );
      return null;
    });
  }

  /** Replace the names of the checked applications by those of their Git repositories. */
  async readNames(): Promise<void> {
    const rows = this.checked();
    await this.run(async () => {
      let named = 0;
      for (let start = 0; start < rows.length; start += NAMES_PER_REQUEST) {
        this.progress.set({ done: start, total: rows.length });
        const part = rows.slice(start, start + NAMES_PER_REQUEST);
        const names = await firstValueFrom(
          this.api.artifactRepositoryNames(part.map((row) => row.path)),
        );
        for (const { path, repository } of names) {
          const row = part.find((item) => item.path === path);
          if (row && repository) {
            this.update(row.application, { project: repository, error: null });
            named++;
          }
        }
      }
      return msg('artifacts.bulkNamed', { count: named, total: rows.length });
    });
  }

  /** Link the checked applications one by one: a refused one stays listed with its reason. */
  async linkAll(): Promise<void> {
    const rows = this.checked();
    await this.run(async () => {
      const known = new Set(this.known());
      let linked = 0;
      let created = false;
      for (const [index, row] of rows.entries()) {
        this.progress.set({ done: index, total: rows.length });
        try {
          const project = normalized(row.project);
          if (!known.has(project)) {
            created = (await this.create(project)) || created;
            known.add(project);
          }
          await firstValueFrom(this.api.linkArtifact(this.source(), project, row.application));
          this.rows.update(
            (all) => all?.filter((item) => item.application !== row.application) ?? null,
          );
          linked++;
        } catch (error: unknown) {
          this.update(row.application, { error: errorDetail(error) });
        }
      }
      if (created) {
        // The session now reads these projects
        this.auth.setIdentity(await firstValueFrom(this.api.me()));
      }
      this.changed.emit();
      return msg('artifacts.bulkLinked', { count: linked, total: rows.length });
    });
  }

  /** Create a project; false when it exists already (hidden from this user's list). */
  private async create(project: string): Promise<boolean> {
    try {
      await firstValueFrom(this.api.createProject(project));
      return true;
    } catch (error: unknown) {
      if (error instanceof HttpErrorResponse && error.status === 409) {
        return false;
      }
      throw error;
    }
  }

  private update(application: string, change: Partial<Row>): void {
    this.rows.update(
      (rows) =>
        rows?.map((row) => (row.application === application ? { ...row, ...change } : row)) ?? null,
    );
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
      this.progress.set(null);
    }
  }
}
