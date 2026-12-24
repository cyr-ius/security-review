import { Signal, TemplateRef } from '@angular/core';

/**
 * A tab of a page with tabs (Rules...) whose buttons belong on the line of the page title, and
 * its search and filters on the line of the tabs: the page shows the templates of the open tab
 * there, still bound to it.
 */
export interface TabWithHeader {
  readonly headerActions: Signal<TemplateRef<unknown> | undefined>;
  readonly controls: Signal<TemplateRef<unknown> | undefined>;
}

export function hasTabHeader(component: object): component is TabWithHeader {
  return 'headerActions' in component && 'controls' in component;
}
