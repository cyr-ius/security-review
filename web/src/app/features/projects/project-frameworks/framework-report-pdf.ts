import type {
  Content,
  ContentTable,
  CustomTableLayout,
  TableCell,
  TDocumentDefinitions,
} from 'pdfmake/interfaces';
import { SEVERITY_META } from '../../../core/constants/labels';
import { Language } from '../../../core/i18n/catalog';
import { MessageParams, interpolate } from '../../../core/i18n/i18n.service';
import { MessageKey } from '../../../core/i18n/messages';
import {
  ReportKey,
  frameworkReportDocument,
} from '../../../core/i18n/messages/framework-report-document';
import {
  ChecklistOutcome,
  FrameworkId,
  PROFILE_FIELDS,
  ProfileField,
  ProjectFrameworksReport,
  ProjectProfile,
  RequirementStatus,
  RiskLevel,
  Severity,
} from '../../../core/models/api.models';
import {
  FRAMEWORK_LABELS,
  PROOF_LABELS,
  PROOF_STATE_LABELS,
  REQUIREMENT_STATUS_LABELS,
  RISK_LEVEL_LABELS,
  requirementTitle,
} from './framework-labels';
import { FIELD_LABELS, fieldValueLabels } from '../project-profile/profile-labels';

/** What the person who creates the report chooses. */
export interface ReportOptions {
  recipient: string;
  author: string;
  /** Attach the list of the findings, of the vulnerable components and of the accepted risks. */
  findings: boolean;
  /** Show the URLs of the application, seen by the readers of the project only. */
  urls: boolean;
}

export type Translate = (key: MessageKey) => string;

/** Text of the report or of the interface. */
type ReportText = (key: MessageKey | ReportKey, params?: MessageParams) => string;

type Framework = ProjectFrameworksReport['frameworks'][number];

// Printed on white paper: fixed colors, whatever the theme of the interface
const INK = '#0b1220';
const MUTED = '#5b6473';
const LINE = '#d9dee7';
const SHADE = '#f1f4f9';
const ACCENT = '#1d4ed8';
const RISKS = ['critical', 'high', 'medium', 'low'] as const;
const SEVERITIES: readonly Severity[] = [...RISKS, 'info'];
const SEVERITY_COLORS: Record<Severity, string> = {
  critical: '#b42318',
  high: '#c2410c',
  medium: '#a15c07',
  low: '#475467',
  info: '#475467',
};
const STATUS_COLORS: Record<RequirementStatus, string> = {
  findings: '#b42318',
  not_assessed: '#667085',
  partial: '#a15c07',
  manual: '#3b5b92',
  reviewed: '#18794e',
};
const RISK_COLORS: Record<RiskLevel, string> = {
  critical: SEVERITY_COLORS.critical,
  high: SEVERITY_COLORS.high,
  moderate: SEVERITY_COLORS.medium,
  low: '#18794e',
};
const STATUSES = Object.keys(REQUIREMENT_STATUS_LABELS) as RequirementStatus[];
const OUTCOME_COLORS: Record<ChecklistOutcome, string> = {
  ok: STATUS_COLORS.reviewed,
  issue: STATUS_COLORS.findings,
  not_applicable: MUTED,
  not_verifiable: STATUS_COLORS.partial,
  not_covered: STATUS_COLORS.partial,
};

/** A4 page, in points. */
const PAGE_WIDTH = 595.28;
const MARGIN = 48;
/** Height of the band at the top of the first page. */
const BAND_HEIGHT = 132;

const TABLE_LAYOUT: CustomTableLayout = {
  hLineWidth: (i, node) => (i === 0 || i === node.table.body.length ? 0 : 0.6),
  vLineWidth: () => 0,
  hLineColor: () => LINE,
  fillColor: (row) => (row === 0 ? SHADE : null),
  paddingLeft: () => 6,
  paddingRight: () => 6,
  paddingTop: () => 5,
  paddingBottom: () => 5,
};

/** Create the PDF. The library and its fonts are loaded on demand: the report is rare. */
export async function createReportPdf(
  report: ProjectFrameworksReport,
  profile: ProjectProfile,
  options: ReportOptions,
  version: string,
  language: Language,
  translate: Translate,
): Promise<Blob> {
  const [pdfmakeModule, fontsModule] = await Promise.all([
    import('pdfmake/build/pdfmake'),
    import('pdfmake/build/vfs_fonts'),
  ]);
  // CommonJS modules: the bundler gives their exports as the default export
  const pdfmake = (pdfmakeModule as unknown as { default: typeof pdfmakeModule }).default;
  pdfmake.addVirtualFileSystem((fontsModule as unknown as { default: never }).default);
  // The document only holds its own text: it never loads anything
  pdfmake.setUrlAccessPolicy(() => false);
  const definition = reportDefinition(report, profile, options, version, language, translate);
  return pdfmake.createPdf(definition).getBlob();
}

/** Content of the report, from the summary to the annexes. */
export function reportDefinition(
  report: ProjectFrameworksReport,
  profile: ProjectProfile,
  options: ReportOptions,
  version: string,
  language: Language,
  translate: Translate,
): TDocumentDefinitions {
  const texts = frameworkReportDocument[language];
  const t: ReportText = (key, params) =>
    printable(
      interpolate(
        key in texts ? texts[key as ReportKey] : translate(key as MessageKey),
        params ?? {},
      ),
    );
  const date = (value: string, style: 'long' | 'medium' = 'medium'): string =>
    printable(new Intl.DateTimeFormat(language, { dateStyle: style }).format(new Date(value)));
  const open = report.findings.filter((finding) => finding.status === 'open');
  const accepted = report.findings.filter((finding) => finding.status === 'accepted');
  const total = openTotal(report);
  const truncated = report.findings.length < total + report.accepted_findings_total;

  let section = 0;
  const heading = (text: string, newPage = false): Content => ({
    text: `${++section}. ${text}`,
    style: 'h1',
    outline: true,
    ...(newPage ? { pageBreak: 'before' } : {}),
  });
  const annex = (text: string): Content => ({
    text,
    style: 'h1',
    outline: true,
    pageBreak: 'before',
  });

  const findingTitle = (finding: (typeof open)[number]): TableCell => ({
    stack: [
      printable(finding.title),
      {
        text: [
          finding.cwe,
          finding.dependency ? t('auditReport.dependency') : null,
          ...report.frameworks.map(({ id }) => {
            const ids = finding.requirements[id] ?? [];
            return ids.length ? `${shortName(id)} ${ids.join(', ')}` : null;
          }),
        ]
          .filter(Boolean)
          .join('  ·  '),
        style: 'note',
      },
    ],
  });
  const truncation: Content[] = truncated
    ? [{ text: t('auditReport.truncated', { count: report.findings.length }), style: 'note' }]
    : [];

  const annexes: Content[] = [];
  if (options.findings) {
    annexes.push(
      annex(t('auditReport.annexFindings')),
      ...truncation,
      open.length
        ? table(
            [44, '*', 62, 62],
            ['colId', 'colFinding', 'colSeverity', 'colSeen'].map((key) =>
              t(`auditReport.${key}` as ReportKey),
            ),
            open.map((finding) => [
              `F${finding.id}`,
              findingTitle(finding),
              severity(finding.severity, t),
              date(finding.first_seen_at),
            ]),
          )
        : { text: t('auditReport.noFinding') },
      annex(t('auditReport.annexComponents')),
      { text: t('auditReport.componentsText'), margin: [0, 0, 0, 8] },
      componentsTable(report, t),
      { ...(annex(t('auditReport.annexAccepted')) as object), pageBreak: undefined } as Content,
      accepted.length
        ? table(
            [44, '*', 62, 62, 66],
            ['colId', 'colFinding', 'colSeverity', 'colSeen', 'colUntil'].map((key) =>
              t(`auditReport.${key}` as ReportKey),
            ),
            accepted.map((finding) => [
              `F${finding.id}`,
              findingTitle(finding),
              severity(finding.severity, t),
              date(finding.first_seen_at),
              finding.accepted_until ? date(finding.accepted_until) : t('auditReport.noEnd'),
            ]),
          )
        : {
            text: report.accepted_findings_total
              ? t('auditReport.truncated', { count: report.findings.length })
              : t('auditReport.noAccepted'),
          },
    );
  }
  annexes.push(
    annex(t('auditReport.annexChecks')),
    ...(report.checks.length
      ? [
          { text: t('auditReport.checksText'), margin: [0, 0, 0, 8] } as Content,
          table(
            [58, '*', 74, 92],
            ['colId', 'colCheck', 'colDomain', 'colResult'].map((key) =>
              t(`auditReport.${key}` as ReportKey),
            ),
            report.checks.map((check) => [
              check.item_id,
              printable(check.title),
              check.domain === '*' ? '–' : check.domain,
              {
                text: t(`auditReport.outcome.${check.outcome}` as ReportKey),
                color: OUTCOME_COLORS[check.outcome],
                bold: true,
              },
            ]),
          ),
        ]
      : [{ text: t('auditReport.noChecks') } as Content]),
  );

  return {
    pageSize: 'A4',
    pageMargins: [MARGIN, 58, MARGIN, 54],
    language,
    displayTitle: true,
    info: {
      title: `${t('auditReport.title')} – ${report.project}`,
      subject: t('auditReport.subtitle'),
      author: options.author || undefined,
      creator: `Security Review ${version}`,
    },
    defaultStyle: { fontSize: 9.5, lineHeight: 1.2, color: INK },
    styles: {
      h1: { fontSize: 15, bold: true, margin: [0, 14, 0, 8], color: INK },
      h2: { fontSize: 11, bold: true, margin: [0, 10, 0, 5], color: INK },
      note: { fontSize: 8, color: MUTED },
      th: { fontSize: 8, bold: true, color: MUTED },
    },
    background: (page) => (page === 1 ? { canvas: [band()] } : null),
    header: (page) =>
      page === 1
        ? null
        : {
            columns: [
              { text: t('auditReport.title'), bold: true },
              { text: report.project, alignment: 'right' },
            ],
            style: 'note',
            margin: [MARGIN, 28, MARGIN, 0],
          },
    footer: (page, pages) => ({
      columns: [
        { text: `${t('auditReport.confidential')}  ·  ${date(report.generated_at, 'long')}` },
        { text: t('auditReport.page', { page, pages }), alignment: 'right' },
      ],
      style: 'note',
      margin: [MARGIN, 18, MARGIN, 0],
    }),
    // A heading never stays alone at the bottom of a page
    pageBreakBefore: (node, nodes) =>
      (node.style === 'h1' || node.style === 'h2') &&
      nodes.getFollowingNodesOnPage().length === 0 &&
      nodes.getNodesOnNextPage().length > 0,
    content: [
      cover(report, t),
      identity(report, options, version, t, date),
      heading(t('auditReport.summary')),
      severityTiles(report, t),
      riskEstimate(report, t),
      { text: t('auditReport.byFramework'), style: 'h2' },
      statesTable(report, t),
      { text: t('auditReport.keyPoints'), style: 'h2' },
      { ul: keyPoints(report, t), markerColor: ACCENT },
      heading(t('auditReport.application'), true),
      applicationTable(profile, options, t),
      heading(t('auditReport.scope')),
      { text: t('auditReport.scopeText') },
      { text: t('auditReport.classification'), style: 'h2' },
      {
        ul: [t('auditReport.classOwasp'), t('auditReport.classCra')],
        markerColor: ACCENT,
      },
      { text: t('auditReport.states'), style: 'h2' },
      statesLegend(t),
      { text: t('auditReport.limits'), style: 'h2' },
      {
        ul: [
          t('auditReport.limit1'),
          t('auditReport.limit2'),
          t('auditReport.limit3'),
          ...(options.findings ? [] : [t('auditReport.limitNoFindings')]),
        ],
        markerColor: ACCENT,
      },
      ...report.frameworks.flatMap((framework) => [
        heading(t('auditReport.results', { framework: t(FRAMEWORK_LABELS[framework.id]) }), true),
        requirementsTable(framework, t),
        ...(framework.unclassified_findings
          ? [
              {
                text: t('auditReport.unclassified', { count: framework.unclassified_findings }),
                margin: [0, 8, 0, 0],
              } as Content,
            ]
          : []),
        {
          text: [
            `${t('frameworks.source')} – `,
            { text: framework.url, link: framework.url, color: ACCENT },
          ],
          style: 'note',
          margin: [0, 8, 0, 0],
        } as Content,
      ]),
      ...annexes,
    ],
  };
}

/** Name of the downloaded file: the project and the date of the report. */
export function reportFilename(report: ProjectFrameworksReport): string {
  const project = report.project.replace(/[^\w.-]+/g, '_');
  return `${project}-security-report-${report.generated_at.slice(0, 10)}.pdf`;
}

/** Text for the fonts of the PDF, which lack the narrow no-break space of French dates, and
 * without control nor invisible characters (a finding title is written by an agent). */
function printable(text: string): string {
  return text.replace(/\u202f/g, '\u00a0').replace(/[\p{Cc}\p{Cf}]/gu, '');
}

function openTotal(report: ProjectFrameworksReport): number {
  return RISKS.reduce((sum, risk) => sum + (report.open_findings_by_severity[risk] ?? 0), 0);
}

function shortName(framework: FrameworkId): string {
  return framework === 'cra-annex-1' ? 'CRA' : 'OWASP';
}

function severity(value: Severity, t: ReportText): TableCell {
  return { text: t(SEVERITY_META[value].label), color: SEVERITY_COLORS[value], bold: true };
}

function band() {
  return { type: 'rect' as const, x: 0, y: 0, w: PAGE_WIDTH, h: BAND_HEIGHT, color: INK };
}

/** Title in the band, with the mark of Security Review. */
function cover(report: ProjectFrameworksReport, t: ReportText): Content {
  const mark =
    '<svg viewBox="0 0 64 64" width="40" height="40">' +
    '<path d="M32 4 55 11.5V30c0 14.5-9.5 24.5-23 30C18.5 54.5 9 44.5 9 30V11.5Z" fill="none" ' +
    'stroke="#6e9bff" stroke-width="3.2"/>' +
    '<path d="M24 21 16.5 32 24 43M40 21l7.5 11L40 43" fill="none" stroke="#6e9bff" ' +
    'stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>' +
    '<path d="m26.5 32.5 4 4 7-8.5" fill="none" stroke="#ffffff" stroke-width="4.5" ' +
    'stroke-linecap="round" stroke-linejoin="round"/></svg>';
  return {
    columns: [
      { svg: mark, width: 56 },
      {
        width: '*',
        stack: [
          { text: t('auditReport.title'), fontSize: 21, bold: true, color: '#ffffff' },
          { text: report.project, fontSize: 12, color: '#c7d6ff', margin: [0, 2, 0, 0] },
        ],
      },
      {
        width: 'auto',
        text: t('auditReport.confidential').toUpperCase(),
        fontSize: 8,
        bold: true,
        color: '#ffffff',
        margin: [0, 8, 0, 0],
      },
    ],
    columnGap: 6,
    // Starts in the band and leaves it before the next block
    margin: [0, -16, 0, 48],
  };
}

/** What the report is about: application, branch, commit, dates and people. */
function identity(
  report: ProjectFrameworksReport,
  options: ReportOptions,
  version: string,
  t: ReportText,
  date: (value: string, style?: 'long' | 'medium') => string,
): Content {
  const lines: [ReportKey, string][] = [
    ['auditReport.project', report.project],
    ['auditReport.date', date(report.generated_at, 'long')],
    ['auditReport.branch', report.branch ?? t('auditReport.branchUnknown')],
    [
      'auditReport.lastReview',
      report.last_codebase_review_at
        ? date(report.last_codebase_review_at, 'long')
        : t('auditReport.never'),
    ],
  ];
  if (report.last_codebase_review_at) {
    lines.push([
      'auditReport.commit',
      report.last_codebase_review_commit ?? t('auditReport.commitUnknown'),
    ]);
  }
  lines.push([
    'auditReport.lastScan',
    report.last_dependency_scan_at
      ? date(report.last_dependency_scan_at, 'long')
      : t('auditReport.never'),
  ]);
  if (options.author) {
    lines.push(['auditReport.preparedBy', printable(options.author)]);
  }
  if (options.recipient) {
    lines.push(['auditReport.preparedFor', printable(options.recipient)]);
  }
  lines.push(['auditReport.tool', `Security Review ${version}`]);
  return {
    table: {
      widths: [165, '*'],
      body: lines.map(([label, value]) => [{ text: t(label), color: MUTED }, value]),
    },
    layout: {
      ...TABLE_LAYOUT,
      fillColor: () => null,
      paddingLeft: () => 0,
      paddingTop: () => 3,
      paddingBottom: () => 3,
    },
  };
}

/** Identity card of the project, with who gives each value: an agent may be wrong. The files the
 * agent cites stay out of the report, as every location in the code. */
function applicationTable(profile: ProjectProfile, options: ReportOptions, t: ReportText): Content {
  return table(
    [130, '*', 130],
    [t('auditReport.colInformation'), t('auditReport.colValue'), t('auditReport.colOrigin')],
    // No line without a reference (many companies have no software inventory) nor a description
    PROFILE_FIELDS.filter(
      (field) => (field !== 'reference' && field !== 'description') || profile.fields[field],
    ).map((field) => {
      const known = profile.fields[field];
      if (!known || known.value === 'unknown') {
        return [t(FIELD_LABELS[field]), { text: t('profile.unknown'), color: MUTED }, '–'];
      }
      const values = [known.value].flat().map((value) => profileValue(field, value, t));
      return [
        t(FIELD_LABELS[field]),
        field === 'urls' && !options.urls
          ? { text: t('auditReport.urlsLeftOut'), color: MUTED }
          : values.join(field === 'urls' ? '\n' : ', '),
        t(known.source === 'person' ? 'auditReport.byPerson' : 'auditReport.byAgent'),
      ];
    }),
  );
}

function profileValue(field: ProfileField, value: string, t: ReportText): string {
  if (field === 'reference' || field === 'description' || field === 'urls') {
    return printable(value);
  }
  return t(fieldValueLabels(field)[value]);
}

function severityTiles(report: ProjectFrameworksReport, t: ReportText): Content {
  return {
    stack: [
      { text: t('auditReport.openBySeverity'), style: 'h2', margin: [0, 0, 0, 5] },
      {
        columnGap: 10,
        columns: RISKS.map((risk) => ({
          table: {
            widths: ['*'],
            body: [
              [
                {
                  stack: [
                    {
                      text: String(report.open_findings_by_severity[risk] ?? 0),
                      fontSize: 20,
                      bold: true,
                      color: SEVERITY_COLORS[risk],
                    },
                    { text: t(SEVERITY_META[risk].label), style: 'note' },
                  ],
                  fillColor: SHADE,
                },
              ],
            ],
          },
          layout: {
            hLineWidth: () => 0,
            vLineWidth: (i: number) => (i === 0 ? 3 : 0),
            vLineColor: () => SEVERITY_COLORS[risk],
            paddingLeft: () => 10,
            paddingTop: () => 6,
            paddingBottom: () => 4,
          },
        })),
      },
    ],
    unbreakable: true,
  };
}

/** Inherent and residual risks, with what lowers the first to the second. */
function riskEstimate({ risk }: ProjectFrameworksReport, t: ReportText): Content {
  const level = (value: RiskLevel | null): Content => ({
    text: t(value ? RISK_LEVEL_LABELS[value] : 'risk.unknown'),
    fontSize: 14,
    bold: true,
    color: value ? RISK_COLORS[value] : MUTED,
  });
  const fields = risk.missing.map((field) => t(FIELD_LABELS[field])).join(', ');
  return {
    stack: [
      { text: t('risk.title'), style: 'h2' },
      {
        columnGap: 10,
        columns: [
          {
            width: 125,
            stack: [
              { text: t('risk.inherent'), bold: true },
              level(risk.inherent),
              { text: t('risk.inherentHelp'), style: 'note' },
            ],
          },
          {
            width: 125,
            stack: [
              { text: t('risk.residual'), bold: true },
              level(risk.residual),
              { text: t('risk.residualHelp'), style: 'note' },
            ],
          },
          {
            width: '*',
            stack: [
              { text: t('risk.proofs'), bold: true, margin: [0, 0, 0, 2] },
              ...risk.proofs.map(({ id, state }) => ({
                text: [
                  `${t(PROOF_LABELS[id])}  ·  `,
                  {
                    text:
                      id === 'no_serious_finding' && state !== 'met'
                        ? t('risk.serious', { count: risk.serious_findings })
                        : t(PROOF_STATE_LABELS[state]),
                    color: state === 'met' ? STATUS_COLORS.reviewed : MUTED,
                  },
                ],
              })),
            ],
          },
        ],
      },
      ...(fields ? [{ text: t('risk.missing', { fields }), margin: [0, 4, 0, 0] } as Content] : []),
      { text: t('risk.disclaimer'), style: 'note', margin: [0, 4, 0, 0] },
    ],
    unbreakable: true,
  };
}

/** Vulnerable components, the highest score first within a severity. */
function componentsTable(report: ProjectFrameworksReport, t: ReportText): Content {
  const rows = report.findings
    .flatMap((finding) => (finding.component ? [{ ...finding, component: finding.component }] : []))
    .sort(
      (a, b) =>
        SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) ||
        (b.component.cvss_score ?? -1) - (a.component.cvss_score ?? -1),
    );
  if (!rows.length) {
    return { text: t('auditReport.noComponent') };
  }
  return table(
    [34, '*', 92, 38, 50, 50, 44],
    [
      t('auditReport.colId'),
      t('auditReport.colComponent'),
      t('auditReport.colAdvisory'),
      t('auditReport.colCvss'),
      t('auditReport.colSeverity'),
      t('auditReport.colFix'),
      t('auditReport.colState'),
    ],
    rows.map(({ id, title, severity: level, status, component }) => [
      `F${id}`,
      component.package
        ? {
            stack: [
              // A Maven name is longer than the column
              {
                text: printable(`${component.package} ${component.version}`),
                bold: true,
                wordBreak: 'break-all',
              },
              { text: component.ecosystem ?? '', style: 'note' },
            ],
          }
        : printable(title),
      (component.cves.length ? component.cves : [component.advisory_id]).map(printable).join('\n'),
      component.cvss_score === null ? '–' : component.cvss_score.toFixed(1),
      severity(level, t),
      { text: printable(component.fixed_version ?? '–'), wordBreak: 'break-all' },
      t(status === 'accepted' ? 'auditReport.stateAccepted' : 'auditReport.stateOpen'),
    ]),
  );
}

/** Number of requirements in each state, by framework. */
function statesTable(report: ProjectFrameworksReport, t: ReportText): Content {
  return table(
    ['*', ...STATUSES.map(() => 58)],
    [t('auditReport.framework'), ...STATUSES.map((status) => t(REQUIREMENT_STATUS_LABELS[status]))],
    report.frameworks.map((framework) => [
      { text: t(FRAMEWORK_LABELS[framework.id]), bold: true },
      ...STATUSES.map((status) => {
        const count = countStatus(framework, [status]);
        return {
          text: String(count),
          bold: count > 0,
          color: count ? STATUS_COLORS[status] : MUTED,
        };
      }),
    ]),
  );
}

function countStatus(framework: Framework, statuses: readonly RequirementStatus[]): number {
  return framework.requirements.filter((item) => statuses.includes(item.status)).length;
}

/** What the reader must know first, with what was not checked. */
function keyPoints(report: ProjectFrameworksReport, t: ReportText): string[] {
  const counts = report.open_findings_by_severity;
  const total = openTotal(report);
  const points = [
    total
      ? t('auditReport.pointOpen', {
          total,
          critical: counts['critical'] ?? 0,
          high: counts['high'] ?? 0,
        })
      : t('auditReport.pointNoOpen'),
  ];
  if (report.accepted_findings_total) {
    points.push(t('auditReport.pointAccepted', { count: report.accepted_findings_total }));
  }
  if (!report.last_codebase_review_at) {
    points.push(t('auditReport.pointNoReview'));
  }
  if (!report.last_dependency_scan_at) {
    points.push(t('auditReport.pointNoScan'));
  }
  for (const framework of report.frameworks) {
    // A requirement with open findings may also have checks that were not done
    const count = framework.requirements.filter(
      (item) =>
        item.status === 'not_assessed' ||
        item.status === 'partial' ||
        (item.status === 'findings' && item.checks_done < item.checks_total),
    ).length;
    if (count) {
      points.push(
        t('auditReport.pointUnchecked', { framework: t(FRAMEWORK_LABELS[framework.id]), count }),
      );
    }
  }
  return points;
}

function statesLegend(t: ReportText): Content {
  return {
    table: {
      widths: [120, '*'],
      body: STATUSES.map((status) => [
        { text: t(REQUIREMENT_STATUS_LABELS[status]), bold: true, color: STATUS_COLORS[status] },
        t(`auditReport.state.${status}` as ReportKey),
      ]),
    },
    layout: { ...TABLE_LAYOUT, fillColor: () => null, paddingLeft: () => 0 },
  };
}

function requirementsTable(framework: Framework, t: ReportText): Content {
  return table(
    [22, '*', 100, 66, 44, 46],
    [
      t('auditReport.colId'),
      t('frameworks.colRequirement'),
      t('frameworks.colStatus'),
      t('auditReport.colOpen'),
      t('auditReport.colAccepted'),
      t('frameworks.colChecks'),
    ],
    framework.requirements.map((item) => [
      { text: item.id, bold: true, color: ACCENT },
      t(requirementTitle(framework.id, item.id)),
      {
        text: t(REQUIREMENT_STATUS_LABELS[item.status]),
        bold: true,
        color: STATUS_COLORS[item.status],
      },
      item.worst_severity
        ? {
            text: [
              { text: `${item.open_findings}  `, bold: true },
              severity(item.worst_severity, t) as Content,
            ],
          }
        : '–',
      item.accepted_findings ? String(item.accepted_findings) : '–',
      item.checks_total ? `${item.checks_done} / ${item.checks_total}` : '–',
    ]),
  );
}

/** A table whose header is repeated on each page and whose rows are never cut. */
function table(
  widths: (string | number)[],
  header: string[],
  rows: TableCell[][],
): ContentTable & Content {
  return {
    table: {
      headerRows: 1,
      dontBreakRows: true,
      keepWithHeaderRows: 1,
      widths,
      body: [header.map((text) => ({ text, style: 'th' })), ...rows],
    },
    layout: TABLE_LAYOUT,
  };
}
