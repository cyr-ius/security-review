import { Component, computed, input } from '@angular/core';

/**
 * Round avatar with the initials of a user, placed before its name (hidden from screen readers,
 * which read the name). ``small``: at the size of a line of text, in a table.
 */
@Component({
  selector: 'app-user-avatar',
  templateUrl: './user-avatar.component.html',
  styleUrl: './user-avatar.component.css',
  host: { 'aria-hidden': 'true', '[class.small-avatar]': 'small()' },
})
export class UserAvatarComponent {
  readonly name = input.required<string>();
  readonly small = input(false);

  /** Up to two initials: those of the first two words, else the first two letters. */
  readonly initials = computed(() => {
    const words = this.name()
      .split(/[^\p{L}\p{N}]+/u)
      .filter(Boolean);
    const letters = words.length > 1 ? words[0][0] + words[1][0] : (words[0] ?? '?').slice(0, 2);
    return letters.toUpperCase();
  });
}
