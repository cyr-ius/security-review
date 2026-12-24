import { DatePipe, NgTemplateOutlet } from '@angular/common';
import {
  Component,
  ElementRef,
  Injector,
  afterNextRender,
  computed,
  inject,
  input,
  linkedSignal,
  output,
  signal,
  viewChild,
} from '@angular/core';
import { FormField, form, maxLength, required, validate } from '@angular/forms/signals';
import { SEVERITY_META, STATUS_META, findingStatusMeta } from '../../../core/constants/labels';
import { I18nService } from '../../../core/i18n/i18n.service';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import {
  DISMISSED_STATUSES,
  FINDING_STATUSES,
  fitsSeverity,
  Finding,
  FindingDecision,
  FindingStatus,
  SEVERITIES,
  SEVERITY_RANK,
  Severity,
  ConnectorKind,
  plainAcceptance,
} from '../../../core/models/api.models';
import { TriageChange } from '../../../core/services/triage.service';
import { SeverityBadgeComponent } from '../severity-badge/severity-badge.component';
import { StatusBadgeComponent } from '../status-badge/status-badge.component';

/** Default validity of an acceptance or a false positive, in days (the server caps it). */
const DEFAULT_DISMISSAL_DAYS = 90;

/** Shortest reason of an acceptance or a false positive (services.MIN_STATUS_REASON_CHARS). */
const MIN_REASON_CHARS = 10;
/** Longest reason accepted by the server (models.MAX_STATUS_REASON_CHARS). */
const MAX_REASON_CHARS = 1000;

/** Reason and expiry of an acceptance or a false positive. */
interface DismissalFormModel {
  reason: string;
  expiresOn: string;
  /** Acceptance without an expiry date (only offered for ``accepted``). */
  noExpiry: boolean;
}

/** Severity raised by an analyst, with its justification. */
interface SeverityFormModel {
  severity: Severity;
  reason: string;
}

/** YYYY-MM-DD of today plus ``days``, in UTC like the server. */
function isoDay(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

/**
 * One finding: description, evidence and recommendation, with a status select for triagers.
 * Accepting a risk asks for a reason and an expiry date (none when ``permanentAcceptance`` is
 * set), except a risk less severe than ``riskAcceptanceMinSeverity``, accepted at once like a
 * fix; marking a false positive asks for an optional reason only, with no expiry date. A status
 * proposed by an agent is shown apart, for the triager to apply or reject. A triager (a security
 * analyst) may also raise the severity, with a justification, never below the report's one.
 * Extra details (report link...) can be projected at the end of the metadata line.
 *
 * The card only shows and asks: the page saves the decision it emits (see TriageService) and
 * passes the saved finding back, which closes the form. Likewise, it shows the exports of the
 * finding and offers to send it to the systems of ``exportKinds`` (see ExportService).
 */
@Component({
  selector: 'app-finding-card',
  imports: [
    DatePipe,
    FormField,
    NgTemplateOutlet,
    SeverityBadgeComponent,
    StatusBadgeComponent,
    TranslatePipe,
  ],
  templateUrl: './finding-card.component.html',
  styleUrl: './finding-card.component.css',
})
export class FindingCardComponent {
  private readonly i18n = inject(I18nService);
  private readonly injector = inject(Injector);
  private readonly reasonField = viewChild<ElementRef<HTMLTextAreaElement>>('reasonField');
  private readonly severityField = viewChild<ElementRef<HTMLSelectElement>>('severityField');

  readonly finding = input.required<Finding>();
  /** The user may record triage decisions (findings.triage). */
  readonly canTriage = input(false);
  /** A risk may be accepted without an expiry date (server setting). */
  readonly permanentAcceptance = input(false);
  /** Lowest severity whose acceptance needs a reason and an expiry date (null: every one). */
  readonly riskAcceptanceMinSeverity = input<Severity | null>(null);
  /** A decision on this finding is being saved. */
  readonly saving = input(false);
  /** Connectors the user may send this finding through (its project has a destination). */
  readonly exportKinds = input<readonly ConnectorKind[]>([]);
  /** The finding is being sent through a connector. */
  readonly exporting = input(false);
  /** Names of the connectors by kind (an export of an unknown kind shows its kind). */
  readonly systemNamesByKind = input<ReadonlyMap<string, string>>(new Map());
  /** The finding is the one a link points to (anchor ``#finding-<id>``). */
  readonly highlighted = input(false);
  /** Details under the row of a table that already shows the title, severity and place. */
  readonly embedded = input(false);
  /** Show a checkbox to pick the finding for a bulk decision (only when it can be triaged). */
  readonly selectable = input(false);
  /** The finding is picked for a bulk decision. */
  readonly selected = input(false);

  /** A triage decision (status or raised severity) to save. */
  readonly decided = output<TriageChange>();
  /** The status proposed by an agent is rejected. */
  readonly proposalRejected = output<void>();
  /** Send the finding through a connector. */
  readonly exportRequested = output<ConnectorKind>();
  /** The finding is picked (true) or left (false) for a bulk decision. */
  readonly selectedChange = output<boolean>();

  /** Statuses offered: an info finding is seen, never accepted; only it is seen (the current
   * status always stays listed). */
  readonly statuses = computed(() => {
    const finding = this.finding();
    return FINDING_STATUSES.filter(
      (status) => fitsSeverity(status, finding.severity) || finding.status === status,
    );
  });
  readonly statusMeta = STATUS_META;

  /** Label of ``status`` for this finding: an open ``info`` finding reads as unread. */
  statusLabel(status: FindingStatus): MessageKey {
    return findingStatusMeta(status, this.finding().severity).label;
  }
  readonly severityMeta = SEVERITY_META;

  /** Name of a connector. */
  systemName(kind: ConnectorKind): string {
    return this.systemNamesByKind().get(kind) ?? kind;
  }

  /** Triage offered: a finding reported again is triaged on its latest occurrence. */
  readonly triageable = computed(() => this.canTriage() && this.finding().superseded_by === null);

  /** Toggle the pick of the finding for a bulk decision. */
  toggleSelected(event: Event): void {
    this.selectedChange.emit((event.target as HTMLInputElement).checked);
  }

  /** Pick or leave the card from a click on its header, unless the click hit a control. */
  onHeaderClick(event: MouseEvent): void {
    if (!this.selectable() || !this.triageable()) {
      return;
    }
    if ((event.target as HTMLElement).closest('a, button, input, select, textarea, label')) {
      return;
    }
    this.selectedChange.emit(!this.selected());
  }

  /** Connectors offered: those without a record for this finding yet (none once reported again). */
  readonly sendableKinds = computed(() => {
    if (this.finding().superseded_by !== null) {
      return [];
    }
    const sent = new Set(
      this.finding()
        .exports.filter((e) => e.state === 'sent')
        .map((t) => t.kind),
    );
    return this.exportKinds().filter((kind) => !sent.has(kind));
  });

  /** Severity form open (closed when the page passes the saved finding back). */
  readonly severityOpen = linkedSignal<Finding, boolean>({
    source: this.finding,
    computation: () => false,
  });
  readonly severityModel = signal<SeverityFormModel>({ severity: 'critical', reason: '' });
  readonly severityForm = form(this.severityModel, (path) => {
    validate(path.reason, ({ value }) =>
      value().trim().length < MIN_REASON_CHARS
        ? { kind: 'minLength', message: this.i18n.translate('report.severityReasonHelp') }
        : undefined,
    );
    maxLength(path.reason, MAX_REASON_CHARS);
    validate(path.severity, ({ value }) =>
      value() === this.finding().severity
        ? { kind: 'unchanged', message: this.i18n.translate('report.severityHelp') }
        : undefined,
    );
  });

  /** Severity given by the report: the floor of an escalation. */
  readonly reportSeverity = computed(
    () => this.finding().original_severity ?? this.finding().severity,
  );

  /** Severities an analyst may choose: the report's one (undo) and every higher one. */
  readonly raisableSeverities = computed(() =>
    SEVERITIES.filter((s) => SEVERITY_RANK[s] >= SEVERITY_RANK[this.reportSeverity()]),
  );

  /**
   * Accepted or false positive being decided: the form asks for a reason and an expiry. It
   * closes when the page passes the saved finding back.
   */
  readonly pendingStatus = linkedSignal<Finding, FindingStatus | null>({
    source: this.finding,
    computation: () => null,
  });
  readonly minExpiry = isoDay(1);
  readonly dismissalModel = signal<DismissalFormModel>(newDismissal());
  readonly dismissalForm = form(this.dismissalModel, (path) => {
    // Counted without the surrounding spaces, like the server; optional for a false positive
    validate(path.reason, ({ value }) =>
      value().trim().length < MIN_REASON_CHARS && (this.reasonRequired() || value().trim())
        ? {
            kind: 'minLength',
            message: this.i18n.translate(this.reasonHelp()),
          }
        : undefined,
    );
    maxLength(path.reason, MAX_REASON_CHARS);
    required(path.expiresOn, { when: () => !this.withoutExpiry() });
    validate(path.expiresOn, ({ value }) =>
      !this.withoutExpiry() && value() && value() < this.minExpiry
        ? { kind: 'minDate', message: this.i18n.translate('report.dismissExpiryHelp') }
        : undefined,
    );
  });

  /** The "No expiry" choice is offered: an acceptance, while the server allows it. */
  readonly noExpiryOffered = computed(
    () => this.permanentAcceptance() && this.pendingStatus() === 'accepted',
  );

  /** Accepting this risk is a plain validation, saved at once with no reason and no expiry. */
  readonly plainAcceptance = computed(() =>
    plainAcceptance(this.finding().severity, this.riskAcceptanceMinSeverity()),
  );

  /** A false positive states a fact about the code: it is saved with no expiry date. */
  readonly expiryAsked = computed(() => this.pendingStatus() !== 'false_positive');

  /** Only an acceptance needs a reason: it is optional for a false positive. */
  readonly reasonRequired = computed(() => this.pendingStatus() !== 'false_positive');

  /** Help text of the reason field, which says whether the reason is required. */
  readonly reasonHelp = computed(() =>
    this.reasonRequired() ? 'report.dismissReasonHelp' : 'report.dismissReasonOptionalHelp',
  );

  /** The decision being made has no expiry date. */
  readonly withoutExpiry = computed(
    () => !this.expiryAsked() || (this.noExpiryOffered() && this.dismissalModel().noExpiry),
  );

  /** The acceptance or false positive has expired: the finding counts as open again. */
  readonly expired = computed(() => {
    const finding = this.finding();
    return (
      finding.status === 'open' &&
      !!finding.status_expires_at &&
      new Date(finding.status_expires_at).getTime() <= Date.now()
    );
  });

  /** "file.py:10-12" */
  readonly location = computed(() => {
    const finding = this.finding();
    if (!finding.file_path) {
      return null;
    }
    let location = finding.file_path;
    if (finding.line_start) {
      location += `:${finding.line_start}`;
      if (finding.line_end && finding.line_end !== finding.line_start) {
        location += `-${finding.line_end}`;
      }
    }
    return location;
  });

  /** Link to the MITRE description of the CWE ("CWE-89" -> .../89.html). */
  readonly cweUrl = computed(() => {
    const id = /^CWE-(\d+)$/.exec(this.finding().cwe ?? '')?.[1];
    return id ? `https://cwe.mitre.org/data/definitions/${id}.html` : null;
  });

  /** Status shown by the select: the one of the open form, else the stored one. */
  readonly shownStatus = computed(() => this.pendingStatus() ?? this.finding().status);

  /**
   * Status select: open, fixed and a plain acceptance are saved at once, a dismissal opens the
   * form.
   */
  changeStatus(event: Event): void {
    const finding = this.finding();
    const select = event.target as HTMLSelectElement;
    const status = select.value as FindingStatus;
    // The stored status is shown until a decision is saved, or its form is open (shownStatus)
    select.value = finding.status;
    this.pendingStatus.set(null);
    if (status === finding.status) {
      return;
    }
    this.decide(status);
  }

  /** Open the reason and expiry form for an acceptance or a false positive, ready to type. */
  openDismissal(status: FindingStatus): void {
    this.dismissalForm().reset(newDismissal());
    this.severityOpen.set(false);
    this.pendingStatus.set(status);
    afterNextRender(() => this.reasonField()?.nativeElement.focus(), { injector: this.injector });
  }

  cancelDismissal(): void {
    this.pendingStatus.set(null);
  }

  submitDismissal(event: Event): void {
    event.preventDefault();
    const status = this.pendingStatus();
    if (!status || this.dismissalForm().invalid()) {
      this.dismissalForm().markAsTouched();
      return;
    }
    const { reason, expiresOn } = this.dismissalModel();
    const expires_on = this.withoutExpiry() ? null : expiresOn;
    this.save({ status, reason: reason.trim(), expires_on });
  }

  /** Open the severity form on the next severity above the current one. */
  openSeverity(): void {
    const current = this.finding().severity;
    const higher = SEVERITIES.filter((s) => SEVERITY_RANK[s] > SEVERITY_RANK[current]);
    this.severityForm().reset({ severity: higher.at(-1) ?? current, reason: '' });
    this.pendingStatus.set(null);
    this.severityOpen.set(true);
    // The button that opened the form is now disabled: the focus would be lost
    afterNextRender(() => this.severityField()?.nativeElement.focus(), {
      injector: this.injector,
    });
  }

  cancelSeverity(): void {
    this.severityOpen.set(false);
  }

  submitSeverity(event: Event): void {
    event.preventDefault();
    if (this.severityForm().invalid()) {
      this.severityForm().markAsTouched();
      return;
    }
    const { severity, reason } = this.severityModel();
    this.decided.emit({ severity, reason: reason.trim() });
  }

  /** Apply the status proposed by an agent: a dismissal still needs the triager's reason. */
  applyProposal(): void {
    const proposed = this.finding().proposed_status;
    if (!proposed) {
      return;
    }
    this.decide(proposed);
  }

  rejectProposal(): void {
    this.proposalRejected.emit();
  }

  /** Save ``status`` at once, or open the form when it needs a reason and an expiry. */
  private decide(status: FindingStatus): void {
    const plain = status === 'accepted' && this.plainAcceptance();
    if (DISMISSED_STATUSES.includes(status) && !plain) {
      this.openDismissal(status);
    } else {
      this.save({ status });
    }
  }

  private save(decision: FindingDecision): void {
    this.decided.emit(decision);
  }
}

/** Empty reason, default expiry. */
function newDismissal(): DismissalFormModel {
  return { reason: '', expiresOn: isoDay(DEFAULT_DISMISSAL_DAYS), noExpiry: false };
}
