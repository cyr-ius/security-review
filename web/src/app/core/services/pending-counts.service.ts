import { Injectable, signal } from '@angular/core';

/**
 * Version of the items waiting for a decision (findings, OpenGrep rule proposals, project
 * requests), whose counts are shown as badges in the sidebar and on the tabs. A page that decides one calls
 * ``changed()``: the badges, which read ``version()`` in their resource parameters, load again.
 */
@Injectable({ providedIn: 'root' })
export class PendingCountsService {
  private readonly versionValue = signal(0);
  readonly version = this.versionValue.asReadonly();

  changed(): void {
    this.versionValue.update((version) => version + 1);
  }
}
