import { HttpErrorResponse } from '@angular/common/http';

/** Reason of a refused request, as the server gives it (in English), else its HTTP status. */
export function errorDetail(error: unknown): string {
  if (!(error instanceof HttpErrorResponse)) {
    return '';
  }
  const detail = error.error?.detail;
  return typeof detail === 'string' ? detail : `HTTP ${error.status}`;
}
