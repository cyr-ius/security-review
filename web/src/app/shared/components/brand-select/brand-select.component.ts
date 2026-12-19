import { Component, inject } from '@angular/core';
import { MessageKey } from '../../../core/i18n/messages';
import { TranslatePipe } from '../../../core/i18n/translate.pipe';
import { BRANDS, Brand, BrandService, isBrand } from '../../../core/services/brand.service';

/** Name of each identity in the picker. */
const NAMES: Record<Brand, MessageKey> = {
  cobalt: 'brand.cobalt',
  classic: 'brand.classic',
};

/** Picker of the visual identity of the web interface (cobalt, classic). */
@Component({
  selector: 'app-brand-select',
  imports: [TranslatePipe],
  templateUrl: './brand-select.component.html',
  styleUrl: './brand-select.component.css',
})
export class BrandSelectComponent {
  readonly service = inject(BrandService);
  readonly brands = BRANDS;
  readonly names = NAMES;

  onChange(event: Event): void {
    const value = (event.target as HTMLSelectElement).value;
    if (isBrand(value)) {
      this.service.choose(value);
    }
  }
}
