import { Component, inject } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { BrandService } from './core/services/brand.service';
import { ThemeService } from './core/services/theme.service';

/** Root component: applies the theme and the visual identity, and hosts the routes. */
@Component({
  selector: 'app-root',
  imports: [RouterOutlet],
  template: '<router-outlet />',
})
export class App {
  // Instantiated here so that the theme and the identity apply before the first page renders
  private readonly theme = inject(ThemeService);
  private readonly brand = inject(BrandService);
}
