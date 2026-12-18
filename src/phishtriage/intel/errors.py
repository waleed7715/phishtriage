class IntelError(Exception):
    """Base class for intel lookup failures."""

    def __init__(self, source: str, reason: str) -> None:
        self.source = source
        self.reason = reason
        super().__init__(f"{source}: {reason}")


class IntelUnavailable(IntelError):
    """The source couldn't be reached or didn't answer usefully, after retries."""


class IntelQuotaExceeded(IntelError):
    """The source's budget for today is spent; try again after it resets."""
