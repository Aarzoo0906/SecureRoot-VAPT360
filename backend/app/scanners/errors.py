"""Adapter error categories.

Every adapter failure is one of these. `detail` is written for API consumers:
adapters must never put command lines, file paths, tracebacks, credentials or
raw scanner output into it. The category is what the job lifecycle and the
public result schema expose.
"""
import enum


class ErrorCategory(str, enum.Enum):
    INVALID_CONFIGURATION = "invalid_configuration"
    UNSUPPORTED_TARGET = "unsupported_target"
    ADAPTER_UNAVAILABLE = "adapter_unavailable"
    EXECUTION_TIMEOUT = "execution_timeout"
    SCANNER_EXECUTION_FAILURE = "scanner_execution_failure"
    OUTPUT_PARSING_FAILURE = "output_parsing_failure"
    INVALID_SCANNER_OUTPUT = "invalid_scanner_output"
    UNSUPPORTED_SCANNER_VERSION = "unsupported_scanner_version"
    # Operational readiness: the worker was asked to stop (SIGTERM/SIGINT)
    # while the scanner ran; the process tree was stopped, no result kept.
    EXECUTION_INTERRUPTED = "execution_interrupted"
    # The scanner ran but no target answered, or the name did not resolve.
    TARGET_UNREACHABLE = "target_unreachable"


MAX_DETAIL_LENGTH = 300


def safe_detail(message: str) -> str:
    """One line, bounded, whitespace-collapsed and secret-redacted. Adapters
    must not put credentials in errors; Day 27 makes that enforced here
    instead of trusted (redaction happens before truncation)."""
    from app.workers.redaction import redact_text  # local: keep this module dependency-free at import

    message = redact_text(message) or ""
    first = message.strip().splitlines()[0] if message.strip() else "adapter error"
    return " ".join(first.split())[:MAX_DETAIL_LENGTH]


class AdapterError(Exception):
    """Base class. Subclasses fix the category; `detail` is API-safe."""

    category: ErrorCategory

    def __init__(self, detail: str) -> None:
        self.detail = safe_detail(detail)
        super().__init__(self.detail)


class InvalidConfiguration(AdapterError):
    category = ErrorCategory.INVALID_CONFIGURATION


class UnsupportedTarget(AdapterError):
    category = ErrorCategory.UNSUPPORTED_TARGET


class AdapterUnavailable(AdapterError):
    """Registered but not implemented, or its tool is not installed."""

    category = ErrorCategory.ADAPTER_UNAVAILABLE


class ExecutionTimeout(AdapterError):
    category = ErrorCategory.EXECUTION_TIMEOUT


class ScannerExecutionFailure(AdapterError):
    category = ErrorCategory.SCANNER_EXECUTION_FAILURE


class OutputParsingFailure(AdapterError):
    """Output could not be decoded at all (not JSON/XML, truncated...)."""

    category = ErrorCategory.OUTPUT_PARSING_FAILURE


class InvalidScannerOutput(AdapterError):
    """Decoded, but the content violates the scanner's expected shape or
    vocabulary (unknown severity label, missing required keys...)."""

    category = ErrorCategory.INVALID_SCANNER_OUTPUT


class UnsupportedScannerVersion(AdapterError):
    category = ErrorCategory.UNSUPPORTED_SCANNER_VERSION


class ExecutionInterrupted(AdapterError):
    """The worker is shutting down; the scanner was stopped before it finished."""
    category = ErrorCategory.EXECUTION_INTERRUPTED


class TargetUnreachable(AdapterError):
    """Nothing answered (or the name did not resolve): never a clean result."""
    category = ErrorCategory.TARGET_UNREACHABLE
