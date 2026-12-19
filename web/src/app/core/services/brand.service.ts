import { Injectable, effect, signal } from '@angular/core';

/** Visual identity of the web interface: palette, fonts, logo and favicon. */
export type Brand = 'cobalt' | 'classic';

/** Identities offered by the picker, the default first. */
export const BRANDS: readonly Brand[] = ['cobalt', 'classic'];

const BRAND_KEY = 'secreview.brand';
const DEFAULT_BRAND: Brand = 'cobalt';

/** Favicon of the classic identity, served by the Controller server. */
const CLASSIC_FAVICON = '/api/favicon.svg';

/**
 * Favicon of the cobalt identity: the two code chevrons alone, the check mark of the logo being
 * unreadable at 16 px. A data URI, allowed by the CSP of the interface (img-src data:).
 */
const COBALT_FAVICON =
  'data:image/svg+xml,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
      '<rect width="32" height="32" rx="7" fill="#0b1220"/>' +
      '<path d="M11.5 9 6.5 16l5 7M20.5 9l5 7-5 7" fill="none" stroke="#6e9bff" ' +
      'stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  );

/**
 * Visual identity chosen in the picker of the top bar and of the login page.
 *
 * The browser remembers it; ``data-app-brand`` on the root element selects the design tokens of
 * ``styles.css``, so that every component follows without knowing the identity.
 */
@Injectable({ providedIn: 'root' })
export class BrandService {
  private readonly brandValue = signal<Brand>(storedBrand());
  /** Identity applied to the page. */
  readonly brand = this.brandValue.asReadonly();

  constructor() {
    effect(() => {
      const brand = this.brandValue();
      document.documentElement.setAttribute('data-app-brand', brand);
      document
        .querySelector('link[rel="icon"]')
        ?.setAttribute('href', brand === 'cobalt' ? COBALT_FAVICON : CLASSIC_FAVICON);
      try {
        localStorage.setItem(BRAND_KEY, brand);
      } catch {
        // Choice not remembered by the browser
      }
    });
  }

  /** Apply ``brand``. */
  choose(brand: Brand): void {
    this.brandValue.set(brand);
  }
}

/** Type guard for a value read from the picker or the browser storage. */
export function isBrand(value: unknown): value is Brand {
  return typeof value === 'string' && (BRANDS as readonly string[]).includes(value);
}

function storedBrand(): Brand {
  try {
    const stored = localStorage.getItem(BRAND_KEY);
    if (isBrand(stored)) {
      return stored;
    }
  } catch {
    // Fall back on the default identity
  }
  return DEFAULT_BRAND;
}
