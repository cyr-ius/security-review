import { Component, inject, input } from '@angular/core';
import { BrandService } from '../../../core/services/brand.service';

/**
 * Logo of the web interface (sidebar, login page), drawn after the visual identity: the two code
 * chevrons and the check mark for cobalt, the shield icon for classic. Decorative: the product
 * name always sits next to it, or the page says it.
 */
@Component({
  selector: 'app-brand-mark',
  templateUrl: './brand-mark.component.html',
  host: { class: 'd-inline-flex', 'aria-hidden': 'true' },
})
export class BrandMarkComponent {
  readonly service = inject(BrandService);
  /** Larger mark of the login page. */
  readonly large = input(false);
}
