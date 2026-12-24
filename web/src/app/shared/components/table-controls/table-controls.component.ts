import { Component, DestroyRef, OnInit, inject, input, output } from '@angular/core';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { PageSearch, PageSearchService } from '../../../core/services/page-search.service';
import { MultiSelectDropdownComponent } from '../multi-select-dropdown/multi-select-dropdown.component';

export interface TableControlOption {
  value: string;
  label: string;
}

/** Filter keeping several values at once (none selected: no filter, ``allLabel``). */
export interface TableControlMultiFilter {
  key: string;
  label: string;
  allLabel: string;
  values: readonly string[];
  options: TableControlOption[];
}

export interface TableControlMultiFilterChange {
  key: string;
  values: string[];
}

/** A filter menu offers a search field only beyond this number of options. */
const FILTER_SEARCH_FROM = 5;

/**
 * Search and filters shared by collection tables (columns sort: SortHeaderComponent). The search is
 * typed in the field of the top bar, linked to the list while these controls are shown. The rest is
 * on one line: the projected content (count), a magnifier that leads to this field, then the
 * filters. An element marked ``control`` (a filter the page handles itself) comes before the
 * filters, one marked ``heading`` (title of the list) goes to the left end of the line.
 */
@Component({
  selector: 'app-table-controls',
  imports: [MultiSelectDropdownComponent, TranslatePipe],
  templateUrl: './table-controls.component.html',
  styleUrl: './table-controls.component.css',
})
export class TableControlsComponent implements OnInit {
  readonly idPrefix = input.required<string>();
  readonly search = input('');
  /** Placeholder and accessible name of the search in the top bar (empty: the default ones). */
  readonly searchPlaceholder = input('');
  readonly multiFilters = input<TableControlMultiFilter[]>([]);
  /** Narrow fields without a bottom margin, to share a line with other elements. */
  readonly compact = input(false);
  readonly searchFrom = FILTER_SEARCH_FROM;

  readonly searchChange = output<string>();
  readonly multiFilterChange = output<TableControlMultiFilterChange>();

  private readonly pageSearch = inject(PageSearchService);
  private readonly registration: PageSearch = {
    value: this.search,
    placeholder: this.searchPlaceholder,
    change: (value) => this.searchChange.emit(value),
  };

  constructor() {
    inject(DestroyRef).onDestroy(() => this.pageSearch.unregister(this.registration));
  }

  ngOnInit(): void {
    this.pageSearch.register(this.registration);
  }

  /** Search this list in the top bar, even when the page shows several ones. */
  focusSearch(): void {
    this.pageSearch.focus(this.registration);
  }
}

/** The known values among those of a filter, in the order of ``known`` (others dropped). */
export function knownValues<T extends string>(values: readonly string[], known: readonly T[]): T[] {
  return known.filter((value) => values.includes(value));
}

/** True when no value is selected (no filter) or when ``value`` is one of them. */
export function matchesFilter<T>(selected: readonly T[], value: T): boolean {
  return selected.length === 0 || selected.includes(value);
}
