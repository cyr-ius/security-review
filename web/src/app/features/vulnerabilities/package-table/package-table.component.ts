import { DatePipe, PercentPipe } from '@angular/common';
import { Component, computed, input, linkedSignal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { PackageSortKey, VulnerablePackage } from '../../../core/models/api.models';
import { SeverityBadgeComponent } from '../../../shared/components/severity-badge/severity-badge.component';
import { SortHeaderComponent } from '../../../shared/components/sort-header/sort-header.component';
import { TableSort } from '../../../shared/utils/table-sort';

/**
 * Vulnerable package versions used by the projects: what to upgrade, then, once a row is unfolded,
 * the projects that use it and its advisories.
 */
@Component({
  selector: 'app-package-table',
  imports: [
    DatePipe,
    PercentPipe,
    RouterLink,
    SeverityBadgeComponent,
    SortHeaderComponent,
    TranslatePipe,
  ],
  templateUrl: './package-table.component.html',
  styleUrl: '../vulnerability-list/vulnerability-list.component.css',
})
export class PackageTableComponent {
  readonly rows = input.required<readonly VulnerablePackage[]>();
  readonly sort = input.required<TableSort<PackageSortKey>>();
  /** Public page of the advisories, completed with their id. */
  readonly osvUrl = input.required<string>();
  /** Up to this number of rows, they are unfolded at once. */
  readonly expandedUpTo = input.required<number>();

  private readonly expanded = linkedSignal<ReadonlySet<string>>(() => {
    const rows = this.rows();
    return new Set(rows.length <= this.expandedUpTo() ? rows.map((row) => this.keyOf(row)) : []);
  });
  readonly allExpanded = computed(() => this.rows().every((row) => this.isExpanded(row)));

  keyOf(row: VulnerablePackage): string {
    return `${row.ecosystem}:${row.name}@${row.version}`;
  }

  isExpanded(row: VulnerablePackage): boolean {
    return this.expanded().has(this.keyOf(row));
  }

  toggle(row: VulnerablePackage): void {
    this.expanded.update((keys) => {
      const next = new Set(keys);
      if (!next.delete(this.keyOf(row))) {
        next.add(this.keyOf(row));
      }
      return next;
    });
  }

  /** The whole row folds or unfolds, except its links and its button, or to select text. */
  onRowClick(row: VulnerablePackage, event: MouseEvent): void {
    const onControl = (event.target as HTMLElement).closest('a, button');
    if (!onControl && !window.getSelection()?.toString()) {
      this.toggle(row);
    }
  }

  toggleAll(): void {
    this.expanded.set(new Set(this.allExpanded() ? [] : this.rows().map((row) => this.keyOf(row))));
  }
}
