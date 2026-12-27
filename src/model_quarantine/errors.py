"""Errors raised by the library interface."""


class ModelQuarantineError(Exception):
    """Base error for tool failures (maps to exit code 4)."""


class UnverifiedModelError(ModelQuarantineError):
    """Raised by ensure_verified when a model is not usable."""

    def __init__(self, message: str, result: object | None = None) -> None:
        super().__init__(message)
        self.result = result
