"""SBOM vulnerability matching engine (Phase 2A, checkpoint 2A.2).

Pure and database-free: no SQLAlchemy, no network, no filesystem, no
subprocess. Everything here works on plain values so it can be tested in
isolation (`pytest --noconftest`) and reused by the catalogue importers and
the project analysis of later checkpoints.

* purl.py            Package URL parsing and package identity per ecosystem
* cpe.py             CPE 2.3 formatted strings (and CPE 2.2 URIs converted)
* versions/          ecosystem version comparators (npm, PyPI, Maven, Go, SemVer)
* ranges.py          OSV range events and NVD version bounds
* identifiers.py     vulnerability identifiers, aliases, canonical id
* classification.py  match classes and the fixed reason codes
* matching.py        component identification and per-record matching
* evidence.py        the structured evidence stored with every result

Nothing here decides that a component is exploitable: a CONFIRMED match
means only that the component's stated package and version fall inside a
range the source declares affected.
"""
