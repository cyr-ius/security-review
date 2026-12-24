import { Injectable, Signal, computed, signal } from '@angular/core';

/** Search of the open page, typed in the field of the top bar. */
export interface PageSearch {
  readonly value: Signal<string>;
  /** Placeholder and accessible name of the field (empty: the default ones). */
  readonly placeholder: Signal<string>;
  change(value: string): void;
}

/**
 * Link between the search field of the top bar and the list of the open page: the controls of a
 * list register their search while they are shown. Without one, the field searches the whole site.
 */
@Injectable({ providedIn: 'root' })
export class PageSearchService {
  private readonly searches = signal<readonly PageSearch[]>([]);

  /** List whose magnifier was clicked last. */
  private readonly chosen = signal<PageSearch | null>(null);

  /** Search of the page: the list chosen with its magnifier, else the first one shown. */
  readonly current = computed<PageSearch | null>(() => {
    const searches = this.searches();
    return searches.find((search) => search === this.chosen()) ?? searches[0] ?? null;
  });

  private focusField: (() => void) | null = null;

  /** Set by the field of the top bar: gives it the focus, on the search of the page. */
  connectField(focus: (() => void) | null): void {
    this.focusField = focus;
  }

  /** Send the user to the field of the top bar to search a list, from its magnifier. */
  focus(search: PageSearch): void {
    this.chosen.set(search);
    this.focusField?.();
  }

  register(search: PageSearch): void {
    this.searches.update((searches) => [...searches, search]);
  }

  unregister(search: PageSearch): void {
    this.searches.update((searches) => searches.filter((entry) => entry !== search));
  }
}
