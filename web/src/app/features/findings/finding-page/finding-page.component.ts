import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, computed, inject, input, linkedSignal, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { of } from 'rxjs';
import { REVIEW_TYPE_META } from '../../../core/constants/labels';
import { Message } from '../../../core/i18n/i18n.service';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { ConnectorKind, Finding, ProjectFinding } from '../../../core/models/api.models';
import { ApiService } from '../../../core/services/api.service';
import { AuthService } from '../../../core/services/auth.service';
import { ExportService, kindsByProject, systemNames } from '../../../core/services/export.service';
import { TriageChange, TriageService } from '../../../core/services/triage.service';
import { FindingCardComponent } from '../../../shared/components/finding-card/finding-card.component';

/**
 * One finding opened directly by its number (``/findings/<id>``, the address given by the IDE
 * extension), with the same card and triage actions as the Findings page of its project.
 */
@Component({
  selector: 'app-finding-page',
  imports: [DatePipe, FindingCardComponent, RouterLink, TranslatePipe],
  templateUrl: './finding-page.component.html',
})
export class FindingPageComponent {
  private readonly api = inject(ApiService);
  readonly auth = inject(AuthService);
  readonly triage = inject(TriageService);
  readonly exports = inject(ExportService);

  /** Route parameter :id. */
  readonly id = input.required<string>();

  readonly reviewTypeMeta = REVIEW_TYPE_META;
  readonly noKinds: readonly ConnectorKind[] = [];
  readonly triageError = signal<Message | null>(null);

  private readonly numericId = computed(() => (/^\d+$/.test(this.id()) ? Number(this.id()) : null));

  readonly loaded = rxResource({
    params: () => ({ id: this.numericId() }),
    stream: ({ params }) =>
      params.id === null ? of<ProjectFinding | null>(null) : this.api.projectFinding(params.id),
  });

  /** The finding, kept up to date after a triage decision or an export. */
  readonly finding = linkedSignal<ProjectFinding | null>(() => this.loaded.value() ?? null);

  /** Unknown, malformed or out-of-scope id: one message, no distinction. */
  readonly notFound = computed(() => {
    if (this.numericId() === null) {
      return true;
    }
    const error = this.loaded.error();
    return error instanceof HttpErrorResponse && error.status === 404;
  });

  readonly systems = rxResource({ stream: () => this.api.connectorSystems() });
  readonly systemNames = computed(() => systemNames(this.systems.value() ?? []));

  readonly destinations = rxResource({
    params: () => ({ triage: this.auth.canTriage() }),
    stream: ({ params }) => (params.triage ? this.api.connectorDestinations() : of([])),
  });
  readonly exportKinds = computed(() => kindsByProject(this.destinations.value() ?? []));

  /** Save the triage decision of the card (``null``: reject the agent proposal). */
  async decide(finding: Finding, decision: TriageChange | null): Promise<void> {
    this.triageError.set(null);
    const result = await this.triage.decide(finding, decision);
    if ('error' in result) {
      this.triageError.set(result.error);
    } else {
      this.onUpdated(result.finding);
    }
  }

  /** Send the finding through a connector and show its record. */
  async exportFinding(finding: ProjectFinding, kind: ConnectorKind): Promise<void> {
    this.triageError.set(null);
    const result = await this.exports.send(finding, kind);
    if ('error' in result) {
      this.triageError.set(result.error);
    } else {
      this.onUpdated(result.finding);
    }
  }

  /** Keep the saved finding, and the report context of the page. */
  onUpdated(updated: Finding): void {
    this.finding.update((current) => (current ? { ...current, ...updated } : current));
  }
}
