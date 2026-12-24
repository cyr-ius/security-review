import { Directive, ElementRef, Injector, afterNextRender, inject } from '@angular/core';
import { isPageKey } from '../utils/page-keys';

/**
 * Browse the rows of a table with the up and down arrows, from anywhere on the page: the focus goes
 * to the link or button of the row marked ``data-row-link``, which Enter then activates. The space
 * bar ticks the box of the row, if it has one. Up, from the first row, goes to the open tab of the
 * navigation marked ``data-row-tabs``, if any. The rows without a mark are the details of the row
 * above them.
 */
@Directive({
  selector: 'table[appRowNavigation]',
  host: { class: 'row-navigation', '(document:keydown)': 'onKeydown($event)' },
})
export class RowNavigationDirective {
  private readonly table = inject<ElementRef<HTMLTableElement>>(ElementRef).nativeElement;
  private readonly injector = inject(Injector);

  onKeydown(event: KeyboardEvent): void {
    if (event.key === ' ') {
      this.tick(event);
    } else if ((event.key === 'ArrowDown' || event.key === 'ArrowUp') && isPageKey(event, true)) {
      this.move(event);
    }
  }

  private move(event: KeyboardEvent): void {
    const down = event.key === 'ArrowDown';
    const links = Array.from(
      this.table.querySelectorAll<HTMLElement>(':scope > tbody > tr [data-row-link]'),
    );
    const { index, inDetails } = this.current(links);
    if (index < 0 && !down) {
      return;
    }
    // Up, from the details of a row, goes back to this row
    const next = links[down ? index + 1 : inDetails ? index : index - 1];
    if (!next && !down) {
      // Above the first row: the open tab of the page, if it has tabs
      document.querySelector<HTMLElement>('[data-row-tabs] [aria-current="page"]')?.focus();
    }
    if (next || index >= 0) {
      // At either end, the focus stays on the row and the page does not scroll
      event.preventDefault();
    }
    if (next) {
      next.focus({ preventScroll: true });
      this.reveal(next);
    }
  }

  /** Tick or untick the box of the row that has the focus. */
  private tick(event: KeyboardEvent): void {
    const link = document.activeElement;
    if (!isPageKey(event) || !link?.matches('[data-row-link]') || !this.table.contains(link)) {
      return;
    }
    const box = link.closest('tr')?.querySelector<HTMLInputElement>('input[type="checkbox"]');
    if (box || this.table.querySelector('tbody input[type="checkbox"]')) {
      // A row that cannot be ticked, among others that can, does nothing
      event.preventDefault();
      if (box && !event.repeat) {
        box.click();
        // The form of the ticked rows, above the table, may push the row out of view
        afterNextRender(() => this.reveal(link), { injector: this.injector });
      }
    }
  }

  /** Row that has the focus, itself or in its details (-1: none). */
  private current(links: readonly HTMLElement[]): { index: number; inDetails: boolean } {
    const active = document.activeElement;
    let row = Array.from(this.table.tBodies)
      .flatMap((body) => Array.from(body.rows))
      .find((candidate) => candidate.contains(active)) as Element | null | undefined;
    let inDetails = false;
    while (row && !row.querySelector('[data-row-link]')) {
      row = row.previousElementSibling;
      inDetails = true;
    }
    return { index: links.findIndex((link) => row?.contains(link)), inDetails };
  }

  /** Scroll to a row, with as much of its details as fits. */
  private reveal(link: Element): void {
    const row = link.closest('tr');
    const details = row?.nextElementSibling;
    if (details && !details.querySelector('[data-row-link]')) {
      details.scrollIntoView({ block: 'nearest' });
    }
    row?.scrollIntoView({ block: 'nearest' });
  }
}
