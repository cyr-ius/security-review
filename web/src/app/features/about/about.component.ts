import { Component, inject, resource } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { TranslatePipe } from '../../core/i18n/translate.pipe';
import { ApiService } from '../../core/services/api.service';
import { HealthService } from '../../core/services/health.service';
import { BrandMarkComponent } from '../../shared/components/brand-mark/brand-mark.component';

/** About page: version, documentation, source code, issues, Swagger and Controller server status. */
@Component({
  selector: 'app-about',
  imports: [BrandMarkComponent, TranslatePipe],
  templateUrl: './about.component.html',
  styleUrl: './about.component.css',
})
export class AboutComponent {
  private readonly api = inject(ApiService);
  private readonly health = inject(HealthService);

  readonly about = rxResource({ stream: () => this.api.about() });
  /** Latest release on GitHub (SECREVIEW_UPDATE_CHECK_ENABLED, cached by the controller). */
  readonly update = rxResource({ stream: () => this.api.aboutUpdate() });
  /** Live check of the backend, done when the page opens and on demand. */
  readonly backend = resource({ loader: () => this.health.check(true) });

  /** Link to open a new issue on the repository. */
  newIssueUrl(issues: string): string {
    return `${issues}/new`;
  }

  /** ``url`` without its scheme nor trailing slash, for the link tiles. */
  shortUrl(url: string): string {
    return url.replace(/^https?:\/\//, '').replace(/\/$/, '');
  }
}
