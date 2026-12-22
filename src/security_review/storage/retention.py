"""Retention (controller): daily purge of the reports without findings, of the old New Code
evaluations and of the old audit events."""

import logging
import threading

from ..observability import audit
from ..reports import services
from ..reports.services import diff_gate
from .database import STOP_WAIT_SECONDS

logger = logging.getLogger("security_review.retention")

# Seconds between two purges
PRUNE_INTERVAL_SECONDS = 24 * 3600


class ReportPruner:
    """Background thread of the controller that deletes the old reports without findings and
    the old audit events, by age and by number (each purge is skipped when its bound is 0)."""

    def __init__(
        self,
        retention_days: int,
        interval: float = PRUNE_INTERVAL_SECONDS,
        audit_retention_days: int = 0,
        audit_max_events: int = 0,
        new_code_retention_days: int = 0,
    ) -> None:
        """Prepare the pruner; ``start`` launches the thread."""
        self.retention_days = retention_days
        self.new_code_retention_days = new_code_retention_days
        self.audit_retention_days = audit_retention_days
        self.audit_max_events = audit_max_events
        self.interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self.run, name="report-pruner", daemon=True)

    def prune_once(self) -> None:
        """Run one purge; an error is logged and retried at the next interval."""
        if self.retention_days:
            try:
                services.prune_empty_reports(self.retention_days)
            except Exception:
                logger.exception("Purge of the reports without findings failed")
        if self.new_code_retention_days:
            try:
                diff_gate.prune_evaluations(self.new_code_retention_days)
            except Exception:
                logger.exception("Purge of the New Code evaluations failed")
        if self.audit_retention_days or self.audit_max_events:
            try:
                audit.prune_events(self.audit_retention_days, self.audit_max_events)
            except Exception:
                logger.exception("Purge of the audit events failed")

    def run(self) -> None:
        """Purge at once, then every interval, until ``stop`` is called."""
        self.prune_once()
        while not self._stop.wait(self.interval):
            self.prune_once()

    def start(self) -> None:
        """Start the background thread."""
        if self.retention_days:
            logger.info(
                "Reports without findings are deleted after %d days (latest report of each "
                "project kept)",
                self.retention_days,
            )
        if self.new_code_retention_days:
            logger.info(
                "New Code evaluations are deleted after %d days", self.new_code_retention_days
            )
        if self.audit_retention_days:
            logger.info("Audit events are deleted after %d days", self.audit_retention_days)
        if self.audit_max_events:
            logger.info("At most %d audit events are kept", self.audit_max_events)
        self._thread.start()

    def stop(self) -> None:
        """Stop the thread, waiting for a purge in progress to end."""
        self._stop.set()
        if self._thread.ident is not None:  # started
            self._thread.join(timeout=STOP_WAIT_SECONDS)
