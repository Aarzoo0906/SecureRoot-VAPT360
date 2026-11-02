"""Scanner-specific severity labels -> platform `Severity`.

Rules
-----
* Mapping is explicit per scanner. An unknown label raises
  `InvalidScannerOutput`; nothing is guessed.
* A scanner that provides no label at all gets `Severity.INFORMATIONAL`
  with `severity_source="default"` on the finding, so reports can tell a
  real "informational" from "the tool said nothing".
* CVSS-driven scanners (Greenbone) map the numeric score with the standard
  v3 qualitative bands; the finding records `severity_source="cvss"`.
"""
from app.models.enums import Severity
from app.scanners.errors import InvalidScannerOutput

_COMMON = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFORMATIONAL,
    "informational": Severity.INFORMATIONAL,
}

SEVERITY_LABELS: dict[str, dict[str, Severity]] = {
    # OWASP ZAP risk codes/names
    "zap-baseline": {**_COMMON, "3": Severity.HIGH, "2": Severity.MEDIUM, "1": Severity.LOW, "0": Severity.INFORMATIONAL},
    # Nuclei template severities
    "nuclei-api": {**_COMMON, "unknown": Severity.INFORMATIONAL},
    # MobSF static analysis
    "mobsf-static": {**_COMMON, "warning": Severity.MEDIUM, "secure": Severity.INFORMATIONAL, "good": Severity.INFORMATIONAL},
    # Nmap has no severity concept; ports/services are informational facts.
    "nmap-discovery": {"open": Severity.INFORMATIONAL, "info": Severity.INFORMATIONAL},
    # Prowler check status/severity
    "prowler": {**_COMMON},
    # Kubescape control severity scores/names
    "kubescape": {**_COMMON, "unknown": Severity.INFORMATIONAL},
    # OpenAPI conformance checks
    "openapi-checks": {**_COMMON},
    # Greenbone exports a threat label as well as a CVSS score.
    "greenbone-import": {**_COMMON, "log": Severity.INFORMATIONAL, "alarm": Severity.HIGH, "debug": Severity.INFORMATIONAL},
    # Imported private-cloud assessments (VMware, generic CSV)
    "private-cloud-import": {**_COMMON},
    # Synthetic
    "mock": {**_COMMON},
}


def map_severity(scanner_id: str, label: str | int | None) -> tuple[Severity, str]:
    """Return (severity, severity_source). Raises InvalidScannerOutput for a
    label the scanner's table does not know."""
    if label is None or (isinstance(label, str) and not label.strip()):
        return Severity.INFORMATIONAL, "default"
    table = SEVERITY_LABELS.get(scanner_id)
    if table is None:
        raise InvalidScannerOutput(f"no severity mapping registered for scanner '{scanner_id}'")
    key = str(label).strip().lower()
    try:
        return table[key], "scanner"
    except KeyError:
        raise InvalidScannerOutput(f"unknown severity label '{key}' from scanner '{scanner_id}'") from None


def severity_from_cvss(score: float) -> Severity:
    """CVSS v3.x qualitative bands. 0.0 is 'None' in the spec; the platform
    has no such level, so it is reported as informational."""
    if not 0.0 <= score <= 10.0:
        raise InvalidScannerOutput(f"CVSS score {score} is outside 0.0-10.0")
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.INFORMATIONAL
