import {
  FINDING_STATUS_FILTERS,
  FindingStatusFilter,
  FindingStatus,
  SEVERITIES,
  Severity,
} from '../../core/models/api.models';
import { withoutHash } from '../../shared/utils/search-syntax';
import { OR, matchesText, splitSearch, textGroups } from '../../shared/utils/text-search';

/** Longest text sent to the search of the findings or of the reports (the API refuses more). */
export const MAX_SEARCH_CHARS = 200;

/** Projects offered for one search (each one gives three entries). */
const MAX_PROJECTS = 3;

/** Filters typed in the search (``project:``, ``severity:``, ``status:``). */
export interface SearchFilters {
  /** Project of the findings or the reports (lowercase, as stored). */
  project?: string;
  /** Any of these severities (risk level for the reports; empty: every one). */
  severity: Severity[];
  /** Any of these statuses of the findings (empty: the default, open findings). */
  status: FindingStatusFilter[];
}

/** What a search of the top bar can open. */
export type SearchTarget =
  /** The page of one report, its findings searched for ``text`` ('': all of them). */
  | { kind: 'report'; id: number; text: string }
  /** One finding among the findings of its project (``project`` when already known). */
  | { kind: 'finding'; id: number; project?: string }
  /** The list of the reports, searched for ``text`` ('': every report). */
  | { kind: 'reports'; text: string; filters: SearchFilters }
  /** The list of the findings, searched for ``text`` ('': every finding). */
  | { kind: 'findings'; text: string; filters: SearchFilters }
  /** The page of a project. */
  | { kind: 'project'; name: string }
  /** The findings of a project. */
  | { kind: 'projectFindings'; name: string }
  /** The reports of a project. */
  | { kind: 'projectReports'; name: string }
  /** The rules, searched for a text, an id (``rule:PY-004``) or the ids starting so (``rule:AI*``). */
  | { kind: 'rules'; search: string }
  /** The checklists, searched the same way (``rule:PY-01``). */
  | { kind: 'checklists'; search: string }
  /** The development standards, searched for a text. */
  | { kind: 'standards'; search: string }
  /** The vulnerability database, searched for a package, one of its versions or an advisory. */
  | { kind: 'vulnerabilities'; search: string };

/** ``report:<value>`` or ``finding:<value>`` (case-insensitive). */
const QUALIFIER = /^(report|finding)s?:(.*)$/i;

/** ``project:``, ``severity:`` (``sev:``), ``status:`` or ``cwe:`` and its value. */
const FILTER = /^(project|severity|sev|status|cwe):(.+)$/i;

/** A number of a report or a finding (no sign, no decimals, within the safe integers). */
const ID = /^(\d{1,15})$/;

/** ``F*`` / ``R*``: every finding or every report, short for ``finding:*`` and ``report:*``. */
const EVERY = /^([RF])\*$/i;

/** A word with ``R*``/``F*`` written out as ``report:*``/``finding:*``. */
function expand(word: string): string {
  const every = EVERY.exec(word);
  return every ? `${every[1].toUpperCase() === 'R' ? 'report' : 'finding'}:*` : word;
}

/**
 * ``author:alice`` / ``author:ali*`` and ``date:2026-11`` / ``date:>=2026-11-01``: filters of the
 * reports and the findings, read by the server.
 */
const SERVER_FILTER = /^(author|date):\S+$/i;

/** ``F1*`` / ``report:2*``: the findings or the reports whose number starts with 1 or 2. */
const NUMBER_PREFIX = /^(?:[RF]|(?:report|finding)s?:)\d{1,15}\*$/i;

/**
 * ``rule:PY-004``: the id of a scan rule or of a checklist item, ``rule:AI*`` the ids starting
 * with AI, ``rule:sql`` those containing it (a letter first, then letters, digits and the
 * separators of the ids).
 */
const RULE = /^rule:([A-Z][\w.:-]{0,59}\*?)$/i;

/** ``finding:12``: a finding by its number, searched with other words (``xss finding:12``). */
const FINDING_NUMBER = /^findings?:\d{1,15}$/i;

/**
 * ``F12``, ``R7`` or ``5`` alone: a number as the interface shows it, or without its letter (then
 * either the finding or the report). It may also be a word of a text: the text is offered too.
 */
const NUMBER = /^([RF]?)(\d{1,15})$/i;

/** ``vuln:lodash``: only the vulnerability database. */
const VULNERABILITY = /^vuln:\s*(\S+)$/i;

/** ``CVE-2026-1234``, ``GHSA-...`` or ``lodash@4.17.20``: surely for the vulnerability database. */
const ADVISORY_OR_VERSION = /^(?:(?:CVE|PYSEC|OSV|RUSTSEC|GO|MAL)-\d\S*|GHSA-\w\S*|\S+@v?\d\S*)$/i;

/** What the user typed, split into its parts. */
interface ParsedSearch {
  /** A word only the findings have (``rule:``, ``finding:<n>``), sent with the text. */
  findingsOnly?: boolean;
  /** ``report:`` or ``finding:``, with its value (the first one only). */
  qualifier?: { scope: 'report' | 'finding'; value: string };
  filters: SearchFilters;
  /** Words searched as text (all of them, see matchesText; an exact text between double quotes), ``*`` alone for everything. */
  text: string;
  /** Nothing but text: the projects may be offered. */
  plain: boolean;
}

/** Values of a filter (``high,critical``) that belong to ``known``; null if one does not. */
function values<T extends string>(value: string, known: readonly T[]): T[] | null {
  const given = value.toLowerCase().split(',').filter(Boolean);
  const kept = known.filter((item) => given.includes(item));
  return kept.length === given.length ? kept : null;
}

/** The words of a search (``"scan base"`` is one, always searched as text). */
function searchWords(raw: string): string[] {
  return splitSearch(raw).map(withoutHash);
}

function parse(raw: string): ParsedSearch {
  const filters: SearchFilters = { severity: [], status: [] };
  const words: string[] = [];
  let qualifier: ParsedSearch['qualifier'];
  let plain = true;
  let findingsOnly = false;
  const typedWords = searchWords(raw);
  for (const typed of typedWords) {
    if (typedWords.length > 1 && (RULE.test(typed) || FINDING_NUMBER.test(typed))) {
      // "scan code rule:GEN-007", "xss finding:12": the server reads the word, with the text
      words.push(typed);
      findingsOnly = true;
      plain = false;
      continue;
    }
    if (SERVER_FILTER.test(typed)) {
      // "author:alice", "date:2026-11": filters of the reports and the findings, read by the server
      words.push(typed);
      plain = false;
      continue;
    }
    if (NUMBER_PREFIX.test(typed) && !qualifier) {
      // "F1*": the findings (or reports) numbered from 1, a search the server reads
      const scope = typed[0].toUpperCase() === 'R' ? 'report' : 'finding';
      qualifier = { scope, value: '*' };
      plain = false;
      words.push(typed);
      continue;
    }
    const word = expand(typed);
    const prefixed = QUALIFIER.exec(word);
    if (prefixed && !qualifier) {
      const scope = prefixed[1].toLowerCase() === 'report' ? 'report' : 'finding';
      qualifier = { scope, value: prefixed[2] };
      plain = false;
      // A text value stays in the searched text, where it was typed
      if (prefixed[2] && prefixed[2] !== '*' && !ID.test(prefixed[2])) {
        words.push(prefixed[2]);
      }
      continue;
    }
    const filter = FILTER.exec(word);
    const key = filter?.[1].toLowerCase();
    const value = filter?.[2] ?? '';
    if (key === 'project') {
      filters.project = value.toLowerCase();
    } else if (key === 'severity' || key === 'sev') {
      const severities = values(value, SEVERITIES);
      if (!severities) {
        words.push(word);
        continue;
      }
      filters.severity = severities;
    } else if (key === 'status') {
      const statuses = values(value, FINDING_STATUS_FILTERS);
      if (!statuses) {
        words.push(word);
        continue;
      }
      filters.status = statuses;
    } else if (key === 'cwe') {
      // The CWE is among the searched columns
      words.push(value);
    } else {
      words.push(word);
      continue;
    }
    plain = false;
  }
  const joined = words.join(' ');
  const text = joined === '*' ? '' : joined.slice(0, MAX_SEARCH_CHARS);
  return { qualifier, filters, text, plain, findingsOnly };
}

/**
 * Targets of what the user typed, the first one opened by Enter. ``R7`` alone opens report 7
 * and ``F12`` alone finding 12, as the interface numbers them; ``5`` alone offers finding 5
 * and report 5; ``xss R7`` searches "xss" in report 7. These words may also be text ("F5", "R2"):
 * the lists searched for them are offered next. ``rule:PY-004`` alone offers the rule, the
 * checklist item and the findings of that id; ``vuln:lodash`` searches the vulnerability
 * database, first offered for a CVE or ``lodash@4.17.20``; plain text also offers the rules, the
 * checklists and the standards containing it. One qualifier, anywhere:
 * - ``report:<number>``: that report, its findings searched for the rest of the text
 *   (``xss report:1``: "xss" in report 1);
 * - ``finding:<number>`` alone: that finding, in its project;
 * - ``report:*`` / ``finding:*`` (or ``R*`` / ``F*``, or nothing after ``:``): the reports or the
 *   findings containing the rest of the text, every one without text;
 * - ``report:<text>`` / ``finding:<text>``: the reports or the findings containing the text;
 * - no qualifier: the findings, then the reports containing the text (``*``: every one).
 *
 * Filters narrow the lists: ``project:<name>``, ``severity:<s>`` or ``sev:<s>`` (several
 * separated by commas; the risk level of the reports), ``status:<s>`` (the findings only),
 * ``rule:<id>`` with other words (the findings only); ``cwe:<n>`` is searched as text. An unknown
 * value is searched as text.
 */
export function parseSearch(raw: string): SearchTarget[] {
  const typedWords = searchWords(raw);
  if (!typedWords.length) {
    return [];
  }
  const typed = typedWords.join(' ');
  const vulnerability = VULNERABILITY.exec(typed);
  if (vulnerability) {
    return [{ kind: 'vulnerabilities', search: vulnerability[1].slice(0, MAX_SEARCH_CHARS) }];
  }
  const ruleId = RULE.exec(typed);
  if (ruleId) {
    // A rule or a checklist item: both offered, the likely one first, then the findings of the rule
    const search = `rule:${ruleId[1]}`;
    const rule: SearchTarget = { kind: 'rules', search };
    const item: SearchTarget = { kind: 'checklists', search };
    const likelyItem = /-\d{1,2}$/.test(search);
    return [
      ...(likelyItem ? [item, rule] : [rule, item]),
      { kind: 'findings', text: search, filters: { severity: [], status: [] } },
    ];
  }
  return [...numberTargets(typedWords), ...listTargets(typed)];
}

/** What the numbers typed as the interface shows them open: ``F12``, ``R7``, ``5``, ``xss R7``. */
function numberTargets(words: string[]): SearchTarget[] {
  if (words.length === 1) {
    const number = NUMBER.exec(words[0]);
    if (!number) {
      return [];
    }
    const letter = number[1].toUpperCase();
    const id = Number(number[2]);
    const finding: SearchTarget = { kind: 'finding', id };
    const report: SearchTarget = { kind: 'report', id, text: '' };
    return letter === 'F' ? [finding] : letter === 'R' ? [report] : [finding, report];
  }
  const reports = words.filter((word) => /^R\d{1,15}$/i.test(word));
  // "xss OR R7": a choice, not a search in report 7
  if (reports.length !== 1 || words.includes(OR) || !parse(words.join(' ')).plain) {
    return [];
  }
  const text = words.filter((word) => word !== reports[0]).join(' ');
  return [
    { kind: 'report', id: Number(reports[0].slice(1)), text: text.slice(0, MAX_SEARCH_CHARS) },
  ];
}

/** The report, the finding or the lists a search names, its words searched as text. */
function listTargets(raw: string): SearchTarget[] {
  const { qualifier, filters, text, findingsOnly, plain } = parse(raw);
  if (findingsOnly) {
    // "report:12 rule:PY-004": the findings of report 12 for that rule, all read by the server
    const report = qualifier?.scope === 'report' ? ID.exec(qualifier.value) : null;
    return [{ kind: 'findings', text: report ? `report:${report[1]} ${text}` : text, filters }];
  }
  const id = qualifier && ID.exec(qualifier.value);
  if (qualifier && id) {
    return qualifier.scope === 'report'
      ? [{ kind: 'report', id: Number(id[1]), text }]
      : [{ kind: 'finding', id: Number(id[1]) }];
  }
  if (qualifier?.scope === 'report') {
    return [{ kind: 'reports', text, filters }];
  }
  if (qualifier?.scope === 'finding' || filters.status.length) {
    // A status only applies to the findings
    return [{ kind: 'findings', text, filters }];
  }
  // Plain text: also the rules, the checklists and the standards (their pages search it)
  const references: SearchTarget[] =
    plain && text
      ? [
          { kind: 'rules', search: text },
          { kind: 'checklists', search: text },
          { kind: 'standards', search: text },
        ]
      : [];
  const lists: SearchTarget[] = [
    { kind: 'findings', text, filters },
    { kind: 'reports', text, filters },
  ];
  // The name of a package is one word
  const packages: SearchTarget[] =
    plain && textGroups(text).length && !text.includes(' ')
      ? [{ kind: 'vulnerabilities', search: text.replaceAll('"', '') }]
      : [];
  return ADVISORY_OR_VERSION.test(text)
    ? [...packages, ...lists, ...references]
    : [...lists, ...packages, ...references];
}

/**
 * ``report:<number>`` typed in the search of a list of findings, anywhere: the number of that
 * report and the rest of the text (``xss report:12``: "xss" in report 12). Without it, or with
 * another value, the whole text is searched (``F12``, ``R7``: read by the server).
 */
export function reportSearch(raw: string): { reportId?: number; text: string } {
  let reportId: number | undefined;
  const words: string[] = [];
  for (const word of searchWords(raw)) {
    const prefixed = QUALIFIER.exec(word);
    const id = prefixed?.[1].toLowerCase() === 'report' ? ID.exec(prefixed[2]) : null;
    if (id && reportId === undefined) {
      reportId = Number(id[1]);
    } else {
      words.push(word);
    }
  }
  return { reportId, text: words.join(' ') };
}

/**
 * Projects whose name matches the query (text only, see matchesText), at most three: the exact name first.
 * Each one can be opened, or give its findings or its reports.
 */
export function projectTargets(raw: string, projects: readonly string[]): SearchTarget[] {
  const { plain, text } = parse(raw);
  const query = text.toLowerCase();
  if (!plain || !query) {
    return [];
  }
  return projects
    .filter((name) => matchesText(name, text))
    .sort((a, b) => Number(b.toLowerCase() === query) - Number(a.toLowerCase() === query))
    .slice(0, MAX_PROJECTS)
    .flatMap((name): SearchTarget[] => [
      { kind: 'project', name },
      { kind: 'projectFindings', name },
      { kind: 'projectReports', name },
    ]);
}

/** True when the query is exactly the name of one of the projects (it then comes first). */
export function isProjectName(raw: string, projects: readonly string[]): boolean {
  const query = raw.trim().toLowerCase();
  return projects.some((name) => name.toLowerCase() === query);
}
