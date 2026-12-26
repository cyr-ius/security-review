import { HttpErrorResponse } from '@angular/common/http';
import {
  Component,
  ElementRef,
  computed,
  inject,
  signal,
  viewChild,
  input,
  linkedSignal,
} from '@angular/core';
import { rxResource, toObservable, toSignal } from '@angular/core/rxjs-interop';
import { FormField, form, maxLength, pattern, required } from '@angular/forms/signals';
import { debounceTime, firstValueFrom, map } from 'rxjs';
import { I18nService, Message, msg, serverDetail } from '../../../core/i18n/i18n.service';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { HelpLinkComponent } from '../../../shared/components/help-link/help-link.component';
import { MarkdownFieldComponent } from '../../../shared/components/markdown-field/markdown-field.component';
import { MarkdownViewComponent } from '../../../shared/components/markdown-view/markdown-view.component';
import { DevStandard, DevStandardSummary, DevStandardWrite } from '../../../core/models/api.models';
import { ApiService, saveBlob } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import {
  PackFile,
  PackFileError,
  PackTransferComponent,
} from '../../../shared/components/pack-transfer/pack-transfer.component';
import {
  TableControlMultiFilter,
  TableControlMultiFilterChange,
  knownValues,
  matchesFilter,
  TableControlsComponent,
} from '../../../shared/components/table-controls/table-controls.component';
import { SortHeaderComponent } from '../../../shared/components/sort-header/sort-header.component';
import { TableSort } from '../../../shared/utils/table-sort';
import { compareTableText, filterAndSortRows } from '../../../shared/utils/table-utils';
import { AgentGuidanceComponent } from '../agent-guidance/agent-guidance.component';

/** Editable fields; the lists are typed as comma separated text. */
interface StandardFormModel {
  slug: string;
  title: string;
  description: string;
  technologies: string;
  file_patterns: string;
  content: string;
  enabled: boolean;
}

const EMPTY_STANDARD: StandardFormModel = {
  slug: '',
  title: '',
  description: '',
  technologies: '',
  file_patterns: '',
  content: '',
  enabled: true,
};

/** Same limits as the API (standards.py). */
const MAX_CONTENT_CHARS = 50_000;

type StandardSortKey = 'title' | 'technologies' | 'files';

/** Development standards served to the developers' AI: read by everyone, edited by admins. */
@Component({
  selector: 'app-standard-list',
  imports: [
    AgentGuidanceComponent,
    HelpLinkComponent,
    MarkdownFieldComponent,
    MarkdownViewComponent,
    PackTransferComponent,
    FormField,
    SortHeaderComponent,
    TableControlsComponent,
    TranslatePipe,
  ],
  templateUrl: './standard-list.component.html',
  styleUrl: './standard-list.component.css',
})
export class StandardListComponent {
  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly i18n = inject(I18nService);
  private readonly editorDialog = viewChild.required<ElementRef<HTMLDialogElement>>('editorDialog');
  private readonly viewerDialog = viewChild.required<ElementRef<HTMLDialogElement>>('viewerDialog');

  readonly canManage = computed(() => this.auth.can('standards.manage'));
  readonly catalog = rxResource({ stream: () => this.api.devStandards() });
  /** ``?search=`` of the address (the global search opens a text here), then typed. */
  readonly searchParam = input<string | undefined>(undefined, { alias: 'search' });
  readonly query = linkedSignal(() => this.searchParam() ?? '');
  readonly sort = new TableSort<StandardSortKey>(
    'standards',
    ['title', 'technologies', 'files'],
    'title',
    'asc',
  );
  readonly statusFilter = signal<('enabled' | 'disabled')[]>([]);
  readonly filters = computed<TableControlMultiFilter[]>(() => [
    {
      key: 'status',
      label: this.i18n.translate('rules.state'),
      allLabel: this.i18n.translate('common.all'),
      values: this.statusFilter(),
      options: [
        { value: 'enabled', label: this.i18n.translate('rules.enabled') },
        { value: 'disabled', label: this.i18n.translate('rules.disabled') },
      ],
    },
  ]);
  /** The search once typing pauses: the server looks for it in the content of the standards. */
  private readonly settledQuery = toSignal(
    toObservable(this.query).pipe(
      debounceTime(300),
      map((query) => query.trim()),
    ),
    { initialValue: '' },
  );
  /** Slugs of the standards whose content contains the search (the list has no content). */
  private readonly contentMatches = rxResource({
    params: () => this.settledQuery() || undefined,
    stream: ({ params }) =>
      this.api.devStandards(params).pipe(map((found) => found.standards.map((s) => s.slug))),
  });

  readonly visibleStandards = computed(() => {
    const status = this.statusFilter();
    const query = this.query().trim().toLocaleLowerCase();
    // Matches of an older search are not mixed with the new one
    const settled = this.settledQuery() === this.query().trim();
    const inContent = new Set(settled ? (this.contentMatches.value() ?? []) : []);
    const standards = (this.catalog.value()?.standards ?? []).filter(
      (item) =>
        matchesFilter(status, item.enabled ? 'enabled' : 'disabled') &&
        (!query ||
          inContent.has(item.slug) ||
          [item.slug, item.title, item.description, ...item.technologies, ...item.file_patterns]
            .join(' ')
            .toLocaleLowerCase()
            .includes(query)),
    );
    const sort = this.sort.key();
    return filterAndSortRows(
      standards,
      '',
      this.sort.direction(),
      () => '',
      (left, right) => {
        if (sort === 'technologies') {
          return compareTableText(left.technologies.join(', '), right.technologies.join(', '));
        }
        if (sort === 'files') {
          return compareTableText(left.file_patterns.join(', '), right.file_patterns.join(', '));
        }
        return compareTableText(left.title, right.title);
      },
    );
  });

  onTableFilter({ key, values }: TableControlMultiFilterChange): void {
    if (key === 'status') {
      this.statusFilter.set(knownValues(values, ['enabled', 'disabled'] as const));
    }
  }

  readonly formModel = signal<StandardFormModel>({ ...EMPTY_STANDARD });
  readonly standardForm = form(this.formModel, (path) => {
    required(path.slug, { message: () => this.i18n.translate('rules.idRequired') });
    maxLength(path.slug, 50);
    pattern(path.slug, /^[a-z0-9][a-z0-9._+-]*$/, {
      message: () => this.i18n.translate('standards.slugPattern'),
    });
    required(path.title, { message: () => this.i18n.translate('rules.titleRequired') });
    maxLength(path.title, 200);
    maxLength(path.description, 500);
    required(path.content, { message: () => this.i18n.translate('standards.contentRequired') });
    maxLength(path.content, MAX_CONTENT_CHARS);
  });
  readonly editingSlug = signal<string | null>(null);
  readonly creating = signal(false);
  readonly viewed = signal<DevStandard | null>(null);
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  readonly formError = signal<Message | null>(null);
  readonly notice = signal<Message | null>(null);
  /** True while a pack is exported or imported. */
  readonly transferring = signal(false);

  onQuery(event: Event): void {
    this.setQuery((event.target as HTMLInputElement).value);
  }

  setQuery(value: string): void {
    this.query.set(value);
  }

  async view(item: DevStandardSummary): Promise<void> {
    this.clearMessages();
    try {
      this.viewed.set(await firstValueFrom(this.api.devStandard(item.slug)));
      const dialog = this.viewerDialog().nativeElement;
      if (!dialog.open) {
        dialog.showModal();
      }
    } catch (error: unknown) {
      this.error.set(describeError(error, 'standards.loadOneError'));
    }
  }

  closeViewer(): void {
    const dialog = this.viewerDialog().nativeElement;
    if (dialog.open) {
      dialog.close();
    }
  }

  startCreate(): void {
    this.clearMessages();
    this.editingSlug.set(null);
    this.formModel.set({ ...EMPTY_STANDARD });
    this.creating.set(true);
    this.openEditor();
  }

  async startEdit(item: DevStandardSummary): Promise<void> {
    this.clearMessages();
    try {
      const standard = await firstValueFrom(this.api.devStandard(item.slug));
      this.closeViewer();
      this.creating.set(false);
      this.editingSlug.set(standard.slug);
      this.formModel.set({
        slug: standard.slug,
        title: standard.title,
        description: standard.description,
        technologies: standard.technologies.join(', '),
        file_patterns: standard.file_patterns.join(', '),
        content: standard.content,
        enabled: standard.enabled,
      });
      this.openEditor();
    } catch (error: unknown) {
      this.error.set(describeError(error, 'standards.loadOneError'));
    }
  }

  cancelEdit(): void {
    const dialog = this.editorDialog().nativeElement;
    if (dialog.open) {
      dialog.close();
    } else {
      this.onEditorClosed();
    }
  }

  onEditorClosed(): void {
    this.creating.set(false);
    this.editingSlug.set(null);
    this.formError.set(null);
  }

  async save(event: Event): Promise<void> {
    event.preventDefault();
    if (this.standardForm().invalid()) {
      this.standardForm().markAsTouched();
      return;
    }
    const model = this.formModel();
    const payload: DevStandardWrite = {
      slug: model.slug.trim(),
      title: model.title.trim(),
      description: model.description.trim(),
      technologies: splitList(model.technologies).map((item) => item.toLowerCase()),
      file_patterns: splitList(model.file_patterns),
      content: model.content.trim(),
      enabled: model.enabled,
    };
    this.saving.set(true);
    this.clearMessages();
    this.formError.set(null);
    try {
      const editing = this.editingSlug();
      if (editing) {
        await firstValueFrom(this.api.updateDevStandard(editing, payload));
        this.notice.set(msg('standards.updated', { id: editing }));
      } else {
        await firstValueFrom(this.api.createDevStandard(payload));
        this.notice.set(msg('standards.created', { id: payload.slug }));
      }
      this.cancelEdit();
      this.catalog.reload();
    } catch (error: unknown) {
      this.formError.set(describeError(error, 'standards.saveFailed'));
    } finally {
      this.saving.set(false);
    }
  }

  async remove(item: DevStandardSummary): Promise<void> {
    if (!window.confirm(this.i18n.translate('standards.confirmDelete', { id: item.slug }))) {
      return;
    }
    this.clearMessages();
    try {
      await firstValueFrom(this.api.deleteDevStandard(item.slug));
      this.notice.set(msg('standards.deleted', { id: item.slug }));
      this.catalog.reload();
    } catch (error: unknown) {
      this.error.set(describeError(error, 'standards.deleteFailed'));
    }
  }

  /** Download the security-review-standards.toml pack. */
  async exportPack(): Promise<void> {
    this.clearMessages();
    this.transferring.set(true);
    try {
      saveBlob(
        await firstValueFrom(this.api.exportStandardPack()),
        'security-review-standards.toml',
      );
    } catch {
      this.error.set(msg('pack.exportFailed'));
    } finally {
      this.transferring.set(false);
    }
  }

  /** Import a TOML pack chosen by the user (all or nothing), then reload the list. */
  async importPack(file: PackFile): Promise<void> {
    this.clearMessages();
    this.transferring.set(true);
    try {
      const result = await firstValueFrom(this.api.importStandardPack(file.name, file.content));
      this.notice.set(
        msg('pack.standardsImported', {
          file: file.name,
          created: result.created.length,
          updated: result.updated.length,
        }),
      );
      this.catalog.reload();
    } catch (error: unknown) {
      this.error.set(describeError(error, 'pack.importFailed'));
    } finally {
      this.transferring.set(false);
    }
  }

  onPackRejected(reason: PackFileError): void {
    this.clearMessages();
    this.error.set(msg(reason === 'tooLarge' ? 'pack.tooLarge' : 'pack.unreadable'));
  }

  private openEditor(): void {
    this.formError.set(null);
    const dialog = this.editorDialog().nativeElement;
    if (!dialog.open) {
      dialog.showModal();
    }
  }

  private clearMessages(): void {
    this.error.set(null);
    this.notice.set(null);
  }
}

/** Split a comma or newline separated list, dropping empty entries. */
function splitList(value: string): string[] {
  return value
    .split(/[,\n]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function describeError(error: unknown, fallback: MessageKey): Message {
  if (error instanceof HttpErrorResponse && typeof error.error?.detail === 'string') {
    return serverDetail(error.error.detail);
  }
  return msg(fallback);
}
