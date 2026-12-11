# SBOM parser test fixtures

All files in this directory are **synthetic documents written for this
repository** (Phase 1, checkpoint 3A). They are not copies of third-party
SBOMs and contain no real products, people or systems; names, URLs and e-mail
addresses use `example.com` / `example.org`. Nothing was downloaded.

Their **structure is modelled on the official specifications and their
published examples**:

* CycloneDX 1.4, 1.5 and 1.6 JSON and XML: cyclonedx.org/docs/1.4 to 1.6
  (component types, hash algorithms, `metadata.tools` legacy array (1.4) and
  object form (1.5+), dependencies `dependsOn`, compositions, XML namespace
  `http://cyclonedx.org/schema/bom/<version>`).
* SPDX 2.2 and 2.3 JSON and tag-value: spdx.github.io/spdx-spec v2.2.2 and
  v2.3.1 (document creation information, packages, files, external document
  references, relationships, `documentDescribes`, `hasFiles`, external
  references with `PACKAGE_MANAGER` (2.2) and `PACKAGE-MANAGER` (2.3)
  categories).

| File | Purpose |
| --- | --- |
| `cyclonedx-1.6.json` / `cyclonedx-1.6.xml` | the same BOM in both serializations: primary component, nested components, a component without bom-ref, services, hashes, licences, CPE, purl, external references, dependencies incl. one unresolved, compositions |
| `cyclonedx-1.5.xml` | 1.5 object-form tools, `manufacture`, licence expression |
| `cyclonedx-1.4.json` | 1.4 legacy tools array, deprecated `author` |
| `spdx-2.3.json` / `spdx-2.3.spdx` | the same document in JSON and tag-value: packages, a file, external document reference, document-level, external, NONE and unresolved relationships, extracted licence |
| `spdx-2.2.json` | 2.2 `documentDescribes`, `hasFiles`, `PACKAGE_MANAGER` category |
| `cyclonedx-1.4.xml` | the BOM of `cyclonedx-1.4.json` in XML: legacy `<tool>`, deprecated `<author>` (RW-13, 2026-12-09) |
| `cyclonedx-1.5.json` | the BOM of `cyclonedx-1.5.xml` in JSON: object-form `tools`, `manufacture` (RW-13) |
| `spdx-2.2.spdx` | the document of `spdx-2.2.json` in tag-value; `documentDescribes`/`hasFiles` become DESCRIBES/CONTAINS relationships (RW-13) |

Edge cases (malformed, hostile, oversized, ambiguous documents) are built
inline in the tests so each test shows exactly the input it checks.
