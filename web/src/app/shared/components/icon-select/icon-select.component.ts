import {
  Component,
  ElementRef,
  Injector,
  afterNextRender,
  computed,
  inject,
  input,
  model,
  signal,
  viewChild,
} from '@angular/core';
import { FormValueControl } from '@angular/forms/signals';

export interface IconSelectOption {
  value: string;
  label: string;
  /** Class of the icon (``bi-globe2``). */
  icon: string;
}

/**
 * Drop-down list of one value whose options show an icon, which a native select cannot do in
 * every browser. Same keys as a native one: arrows, Home, End, Enter, space bar and Escape.
 */
@Component({
  selector: 'app-icon-select',
  templateUrl: './icon-select.component.html',
  styleUrl: './icon-select.component.css',
  host: { '(focusout)': 'onFocusOut($event)' },
})
export class IconSelectComponent implements FormValueControl<string> {
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly injector = inject(Injector);

  /** Id of the button; the list derives its own from it. */
  readonly buttonId = input.required<string>();
  /** Id of the element that names the field. */
  readonly labelledBy = input.required<string>();
  readonly options = input.required<readonly IconSelectOption[]>();
  readonly value = model('');
  readonly disabled = input(false);

  readonly open = signal(false);
  readonly current = computed(() => this.options().find((o) => o.value === this.value()));

  private readonly button = viewChild.required<ElementRef<HTMLButtonElement>>('button');

  toggle(): void {
    if (this.open()) {
      this.close();
    } else {
      this.show();
    }
  }

  choose(value: string): void {
    this.value.set(value);
    this.close();
  }

  /** The arrows open the list from the button, as they do on a native select. */
  onButtonKey(event: KeyboardEvent): void {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      this.show();
    }
  }

  onListKey(event: KeyboardEvent): void {
    const items = this.items();
    const index = items.indexOf(document.activeElement as HTMLElement);
    const targets: Record<string, number> = {
      ArrowDown: Math.min(index + 1, items.length - 1),
      ArrowUp: Math.max(index - 1, 0),
      Home: 0,
      End: items.length - 1,
    };
    if (event.key in targets) {
      event.preventDefault();
      items[targets[event.key]]?.focus();
    } else if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      this.close();
    }
  }

  /** Close when the focus leaves the field: a click elsewhere, the Tab key. */
  onFocusOut(event: FocusEvent): void {
    if (!this.host.nativeElement.contains(event.relatedTarget as Node | null)) {
      this.open.set(false);
    }
  }

  /** Open the list with the focus on the selected option. */
  private show(): void {
    this.open.set(true);
    afterNextRender(
      () => {
        const items = this.items();
        (items.find((item) => item.ariaSelected === 'true') ?? items[0])?.focus();
      },
      { injector: this.injector },
    );
  }

  /** Close and give the focus back to the button. */
  private close(): void {
    this.button().nativeElement.focus();
    this.open.set(false);
  }

  private items(): HTMLElement[] {
    return Array.from(this.host.nativeElement.querySelectorAll<HTMLElement>('[role="option"]'));
  }
}
