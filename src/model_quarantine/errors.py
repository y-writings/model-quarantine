"""Tool failures map to exit code 4."""


class ModelQuarantineError(Exception):
    """Raised when the tool cannot complete a request."""
