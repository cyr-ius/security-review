/** Elements that use the keys themselves: fields (a box only uses the space bar), open menus. */
const FIELDS =
  'input:not([type="checkbox"]), select, textarea, [contenteditable], .dropdown, [role="menu"]';

/** Id of the search field of the top bar, which filters the list of the page. */
const SEARCH_FIELD = 'global-search';

/**
 * A key pressed anywhere on the page may act on the page: nothing used it yet, without a modifier,
 * no dialog is open, and the focus is not in a field (``fromSearch``: but the search is allowed).
 */
export function isPageKey(event: KeyboardEvent, fromSearch = false): boolean {
  const target = event.target;
  return !(
    event.defaultPrevented ||
    event.ctrlKey ||
    event.metaKey ||
    event.altKey ||
    event.shiftKey ||
    document.querySelector('dialog[open]') ||
    (target instanceof Element &&
      target.closest(FIELDS) &&
      !(fromSearch && target.id === SEARCH_FIELD))
  );
}

/** A text is being written on the page: a key that leaves the page would lose it. */
export function hasDraft(): boolean {
  return Array.from(document.querySelectorAll('textarea')).some((field) => field.value);
}
