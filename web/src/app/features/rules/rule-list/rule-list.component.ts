import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import {
  Component,
  ElementRef,
  TemplateRef,
  computed,
  inject,
  signal,
  viewChild,
  input,
  linkedSignal,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { FormField, form, maxLength, required } from '@angular/forms/signals';
import { firstValueFrom } from 'rxjs';
import { SEVERITY_META } from '../../../core/constants/labels';
import { I18nService, Message, msg, serverDetail } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { MarkdownFieldComponent } from '../../../shared/components/markdown-field/markdown-field.component';
import {
  CustomRule,
  CustomRuleWrite,
  RuleOrigin,
  SEVERITIES,
  SEVERITY_RANK,
  Severity,
  SkillTarget,
} from '../../../core/models/api.models';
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
import { ruleSearchText } from '../../../shared/utils/reference-search';
import { TableSort } from '../../../shared/utils/table-sort';
import { compareTableText, filterAndSortRows, idSearch } from '../../../shared/utils/table-utils';
import { TabWithHeader } from '../../../shared/utils/tab-header';

interface RuleFormModel {
  id: string;
  title: string;
  severity: Severity | '';
  cwe: string;
  languages: string;
  pattern: string;
  advice: string;
  ignore_case: boolean;
}

const EMPTY_RULE: RuleFormModel = {
  id: '',
  title: '',
  severity: '',
  cwe: '',
  languages: 'python',
  pattern: '',
  advice: '',
  ignore_case: true,
};

type RuleSortKey = 'id' | 'severity' | 'updated';

/** Origins of a rule, in the order of the filter. */
const RULE_ORIGINS: readonly RuleOrigin[] = ['builtin', 'custom'];

/** Admin view for the scan rules stored in the database (default and custom). */
@Component({
  selector: 'app-rule-list',
  imports: [
    MarkdownFieldComponent,
    PackTransferComponent,
    DatePipe,
    FormField,
    SortHeaderComponent,
    TableControlsComponent,
    TranslatePipe,
  ],
  templateUrl: './rule-list.component.html',
  styleUrl: './rule-list.component.css',
})
export class RuleListComponent implements TabWithHeader {
  /** Its buttons, shown by the Rules page on the line of its title. */
  readonly headerActions = viewChild<TemplateRef<unknown>>('headerActions');
  /** Its search and filters, shown by the Rules page on the line of its tabs. */
  readonly controls = viewChild<TemplateRef<unknown>>('controls');

  private readonly api = inject(ApiService);
  private readonly auth = inject(AuthService);
  private readonly i18n = inject(I18nService);
  /** Modal dialog hosting the create / edit form. */
  private readonly editorDialog = viewChild.required<ElementRef<HTMLDialogElement>>('editorDialog');

  /** False for a user who may only read the rules (rules.read). */
  readonly canManage = computed(() => this.auth.can('rules.manage'));
  readonly severities = SEVERITIES;
  readonly severityMeta = SEVERITY_META;
  readonly catalog = rxResource({ stream: () => this.api.customRules() });
  /** Origin filter of the table ('' shows every rule). */
  readonly originFilter = signal<RuleOrigin[]>([]);
  /** ``?search=`` of the address (the global search opens ``rule:PY-004`` here), then typed. */
  readonly searchParam = input<string | undefined>(undefined, { alias: 'search' });
  readonly search = linkedSignal(() => this.searchParam() ?? '');
  readonly sort = new TableSort<RuleSortKey>('rules', ['id', 'severity', 'updated'], 'id', 'asc');
  readonly severityFilter = signal<Severity[]>([]);
  readonly filters = computed<TableControlMultiFilter[]>(() => [
    {
      key: 'origin',
      label: this.i18n.translate('rules.origin'),
      allLabel: this.i18n.translate('rules.allOrigins'),
      values: this.originFilter(),
      options: [
        { value: 'builtin', label: this.i18n.translate('rules.builtinPlural') },
        { value: 'custom', label: this.i18n.translate('rules.customPlural') },
      ],
    },
    {
      key: 'severity',
      label: this.i18n.translate('rules.severity'),
      allLabel: this.i18n.translate('common.all'),
      values: this.severityFilter(),
      options: SEVERITIES.map((severity) => ({
        value: severity,
        label: this.i18n.translate(this.severityMeta[severity].label),
      })),
    },
  ]);
  readonly visibleRules = computed(() => {
    const rules = this.catalog.value()?.rules ?? [];
    const origin = this.originFilter();
    const severity = this.severityFilter();
    // "rule:PY-004" / "rule:AI*": that id, or the ids starting with AI (the global search opens it)
    const byId = idSearch(this.search());
    const filtered = rules.filter(
      (rule) =>
        matchesFilter(origin, rule.origin) &&
        matchesFilter(severity, rule.severity) &&
        (!byId || byId(rule.id)),
    );
    const sort = this.sort.key();
    return filterAndSortRows(
      filtered,
      byId ? '' : this.search(),
      this.sort.direction(),
      ruleSearchText,
      (left, right) => {
        if (sort === 'severity') {
          return SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity];
        }
        if (sort === 'updated') {
          return left.updated_at.localeCompare(right.updated_at);
        }
        return compareTableText(left.id, right.id);
      },
    );
  });
  readonly formModel = signal<RuleFormModel>({ ...EMPTY_RULE });
  readonly ruleForm = form(this.formModel, (path) => {
    required(path.id, { message: () => this.i18n.translate('rules.idRequired') });
    maxLength(path.id, 50);
    required(path.title, { message: () => this.i18n.translate('rules.titleRequired') });
    maxLength(path.title, 300);
    required(path.severity, { message: () => this.i18n.translate('rules.severityRequired') });
    required(path.languages, { message: () => this.i18n.translate('rules.languagesRequired') });
    maxLength(path.languages, 1056);
    maxLength(path.cwe, 20);
    required(path.pattern, { message: () => this.i18n.translate('rules.patternRequired') });
    maxLength(path.pattern, 500);
    maxLength(path.advice, 5000);
  });
  readonly editingId = signal<string | null>(null);
  readonly creating = signal(false);
  readonly saving = signal(false);
  readonly error = signal<Message | null>(null);
  /** Error raised while saving, shown inside the modal. */
  readonly formError = signal<Message | null>(null);
  readonly notice = signal<Message | null>(null);
  /** True while a pack is exported or imported. */
  readonly transferring = signal(false);
  /** Skills folders offered by the Agent Skill menu (see clients.skill_bundle.TARGETS). */
  readonly skillTargets: readonly { id: SkillTarget; label: Message; folder: string }[] = [
    { id: 'agents', label: msg('rules.skill.agents'), folder: '.agents/skills' },
    { id: 'atx', label: msg('rules.skill.atx'), folder: '.aws/atx/skills' },
    { id: 'kiro', label: msg('rules.skill.kiro'), folder: '.kiro/skills' },
    { id: 'claude', label: msg('rules.skill.claude'), folder: '.claude/skills' },
  ];
  readonly skillMenuOpen = signal(false);

  startCreate(): void {
    this.clearMessages();
    this.editingId.set(null);
    this.formModel.set({ ...EMPTY_RULE });
    this.creating.set(true);
    this.openEditor();
  }

  startEdit(rule: CustomRule): void {
    this.clearMessages();
    this.creating.set(false);
    this.editingId.set(rule.id);
    this.formModel.set({
      id: rule.id,
      title: rule.title,
      severity: rule.severity,
      cwe: rule.cwe,
      languages: rule.languages.join(', '),
      pattern: rule.pattern,
      advice: rule.advice,
      ignore_case: rule.ignore_case,
    });
    this.openEditor();
  }

  /** Closes the modal; the dialog `close` event then resets the editor state. */
  cancelEdit(): void {
    const dialog = this.editorDialog().nativeElement;
    if (dialog.open) {
      dialog.close();
    } else {
      this.onEditorClosed();
    }
  }

  /** Resets the editor state when the modal closes (buttons, Escape key or save). */
  onEditorClosed(): void {
    this.creating.set(false);
    this.editingId.set(null);
    this.formError.set(null);
  }

  async save(event: Event): Promise<void> {
    event.preventDefault();
    if (this.ruleForm().invalid()) {
      this.ruleForm().markAsTouched();
      return;
    }
    const model = this.formModel();
    const payload: CustomRuleWrite = {
      id: model.id.trim(),
      title: model.title.trim(),
      severity: model.severity as Severity,
      cwe: model.cwe.trim(),
      languages: model.languages
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean),
      pattern: model.pattern,
      advice: model.advice,
      ignore_case: model.ignore_case,
    };
    this.saving.set(true);
    this.clearMessages();
    this.formError.set(null);
    try {
      const id = this.editingId();
      if (id) {
        await firstValueFrom(this.api.updateCustomRule(id, payload));
        this.notice.set(msg('rules.updated', { id }));
      } else {
        await firstValueFrom(this.api.createCustomRule(payload));
        this.notice.set(msg('rules.created', { id: payload.id }));
      }
      this.cancelEdit();
      this.catalog.reload();
    } catch (error: unknown) {
      this.formError.set(describeError(error));
    } finally {
      this.saving.set(false);
    }
  }

  async toggle(rule: CustomRule): Promise<void> {
    this.clearMessages();
    try {
      await firstValueFrom(this.api.setCustomRuleEnabled(rule.id, !rule.enabled));
      this.notice.set(
        msg(rule.enabled ? 'rules.disabledNotice' : 'rules.enabledNotice', { id: rule.id }),
      );
      this.catalog.reload();
    } catch (error: unknown) {
      this.error.set(describeError(error));
    }
  }

  onTableFilter({ key, values }: TableControlMultiFilterChange): void {
    if (key === 'origin') {
      this.originFilter.set(knownValues(values, RULE_ORIGINS));
    } else if (key === 'severity') {
      this.severityFilter.set(knownValues(values, SEVERITIES));
    }
  }

  async remove(rule: CustomRule): Promise<void> {
    if (!window.confirm(this.i18n.translate('rules.confirmDelete', { id: rule.id }))) {
      return;
    }
    this.clearMessages();
    try {
      await firstValueFrom(this.api.deleteCustomRule(rule.id));
      this.notice.set(msg('rules.deleted', { id: rule.id }));
      if (this.editingId() === rule.id) {
        this.cancelEdit();
      }
      this.catalog.reload();
    } catch (error: unknown) {
      this.error.set(describeError(error));
    }
  }

  /** Download the security-review-rules.toml pack. */
  async exportPack(): Promise<void> {
    this.clearMessages();
    this.transferring.set(true);
    try {
      saveBlob(
        await firstValueFrom(this.api.exportRulePack(['rules'])),
        'security-review-rules.toml',
      );
    } catch {
      this.error.set(msg('pack.exportFailed'));
    } finally {
      this.transferring.set(false);
    }
  }

  /** Download the security review as an Agent Skill for the target agent. */
  async exportSkill(target: SkillTarget): Promise<void> {
    this.skillMenuOpen.set(false);
    this.clearMessages();
    this.transferring.set(true);
    try {
      saveBlob(
        await firstValueFrom(this.api.exportSkill(target)),
        `security-review-skill-${target}.zip`,
      );
    } catch {
      this.error.set(msg('pack.exportFailed'));
    } finally {
      this.transferring.set(false);
    }
  }

  /** Close the Agent Skill menu when the focus leaves it. */
  onSkillMenuFocusOut(event: FocusEvent): void {
    const menu = event.currentTarget as HTMLElement;
    if (!menu.contains(event.relatedTarget as Node | null)) {
      this.skillMenuOpen.set(false);
    }
  }

  /** Import a TOML pack chosen by the user (all or nothing), then reload the list. */
  async importPack(file: PackFile): Promise<void> {
    this.clearMessages();
    this.transferring.set(true);
    try {
      const result = await firstValueFrom(this.api.importRulePack(file.name, file.content));
      this.notice.set(
        msg('pack.rulesImported', {
          file: file.name,
          rules: result.rules,
          items: result.checklist_items,
          disabled: result.disabled_rules,
        }),
      );
      this.catalog.reload();
    } catch (error: unknown) {
      this.error.set(describeError(error));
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

function describeError(error: unknown): Message {
  if (error instanceof HttpErrorResponse && typeof error.error?.detail === 'string') {
    return serverDetail(error.error.detail);
  }
  return msg('rules.failed');
}
