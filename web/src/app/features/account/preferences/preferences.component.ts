import { Component, inject } from '@angular/core';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { MessageKey } from '../../../core/i18n/messages';
import { ThemeChoice } from '../../../core/models/api.models';
import { ThemeService } from '../../../core/services/theme.service';
import { BrandSelectComponent } from '../../../shared/components/brand-select/brand-select.component';
import { LanguageSelectComponent } from '../../../shared/components/language-select/language-select.component';

/** Icon and label of each theme choice, in the order of the buttons. */
const THEMES: readonly { value: ThemeChoice; icon: string; label: MessageKey }[] = [
  { value: 'auto', icon: 'bi-circle-half', label: 'account.themeAuto' },
  { value: 'light', icon: 'bi-sun', label: 'account.themeLight' },
  { value: 'dark', icon: 'bi-moon-stars', label: 'account.themeDark' },
];

/** Display preferences of My account: language, visual identity and theme, applied at once. */
@Component({
  selector: 'app-account-preferences',
  imports: [BrandSelectComponent, LanguageSelectComponent, TranslatePipe],
  templateUrl: './preferences.component.html',
})
export class AccountPreferencesComponent {
  readonly theme = inject(ThemeService);
  readonly themes = THEMES;

  choose(choice: ThemeChoice): void {
    void this.theme.choose(choice);
  }
}
