"""Bounded background executor for asynchronous VEX imports (Phase 2 completion, workstream F).

The SAME bounded in-process pattern as the Phase 2A analyses (sbom_vulnerabilities.executor.AnalysisExecutor), as a
separate instance so a VEX import never waits behind an analysis and vice versa. No second queue system: the
`vex_documents` row IS the job record (import_status queued -> processing -> completed | failed, with
processing_started_at / processing_finished_at / error_code). Per API process ONE import runs and at most FOUR wait;
an upload beyond that is refused at once (HTTP 503, Retry-After). A slot is reserved before the document row is
created. Rows left queued/processing by a restarted process are failed as "abandoned" after ABANDON_AFTER_MINUTES.
"""
from __future__ import annotations

from app.modules.sbom_vulnerabilities.executor import AnalysisCapacityExceeded, AnalysisExecutor

ImportCapacityExceeded = AnalysisCapacityExceeded


class VexImportExecutor(AnalysisExecutor):
    def __init__(self, concurrency: int = 1, max_waiting: int = 4) -> None:
        super().__init__(concurrency, max_waiting)
        # distinct thread names in logs
        self._pool._thread_name_prefix = "sbom-vex-import"     # noqa: SLF001 (ThreadPoolExecutor has no setter)


executor = VexImportExecutor()
