"""Report-import adapters: results produced elsewhere, uploaded by an analyst.

Nothing is executed. An import is accepted only for an approved, in-scope
asset (same authorization and scope gate as a scan), and every result is
re-checked against that asset and the project's address exclusions before
it can become a finding.
"""
