"""Project-level SBOM vulnerability analysis (Phase 2A, checkpoint 2A.4).

Feature module `sbom-vulnerabilities` (FEATURE_SBOM_VULNERABILITIES_ENABLED,
default false; requires FEATURE_SBOM_ENABLED). Uses the Phase 1 component
inventory, the 2A.2 pure matching engine (app.modules.sbom.vulnerabilities)
and the 2A.3 offline catalogue (app.models.vulnerability).

* evaluation.py  pure: catalogue rows -> engine records, one component -> result + matches, evidence bounds, staleness
* executor.py    bounded background executor (1 running + 2 waiting per process)
* repository.py  SQL: inventory, candidates (<= 500 identities per chunk), inserts, reads
* service.py     request-side checks and the analysis run (own session in the executor thread)
* schemas.py / routes.py / module.py
"""
