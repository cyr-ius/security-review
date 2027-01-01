import { ChecklistItem, CustomRule } from '../../core/models/api.models';
import { idSearch } from './table-utils';
import { matchesText } from './text-search';

/** Text of a rule searched by the Rules page and by the global search. */
export function ruleSearchText(rule: CustomRule): string {
  return [rule.id, rule.title, rule.cwe, rule.languages.join(' '), rule.pattern, rule.advice].join(
    ' ',
  );
}

/** Text of a checklist item searched by the Checklists page and by the global search. */
export function checklistSearchText(item: ChecklistItem): string {
  return [item.domain, item.id, item.title, item.what_to_look_for, item.cwe].join(' ');
}

/**
 * Whether a rule or a checklist item matches a search: ``rule:PY-004`` / ``rule:AI*`` its id (or the ids
 * starting so), else its text (see matchesText).
 */
export function referenceMatches(id: string, text: string, query: string): boolean {
  const byId = idSearch(query);
  return byId ? byId(id) : matchesText(text, query);
}
