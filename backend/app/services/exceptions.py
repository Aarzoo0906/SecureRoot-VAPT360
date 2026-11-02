"""Domain errors shared by services. Routes map them to HTTP responses."""


class ServiceError(Exception):
    """Base class; `detail` is safe to show to API clients."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail


class NotFoundError(ServiceError):
    pass


class ConflictError(ServiceError):
    pass


class ValidationFailed(ServiceError):
    """Input that only the service can validate (against stored state)."""


class PermissionDenied(ServiceError):
    """The caller is authenticated but may not act on this resource."""


class QueueUnavailable(ServiceError):
    """The queue backend refused the job; the job row records the failure."""


class ScanNotAuthorized(ServiceError):
    """The target failed authorization/scope validation. `reason` is the
    machine-readable code from the evaluation; `detail` explains it."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
