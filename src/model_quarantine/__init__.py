"""model-quarantine: pre-use checks for Hugging Face models.

Library entry points for later mlx-d1 / comfyui-workflows integration:

    from model_quarantine import check_path, ensure_verified, CheckResult
"""

from model_quarantine.api import check, ensure_verified, lookup
from model_quarantine.checker import check_path
from model_quarantine.models import CheckResult, Verdict
from model_quarantine.names import CLI_NAME, PACKAGE_NAME
from model_quarantine.version import __version__

__all__ = [
    "CLI_NAME",
    "PACKAGE_NAME",
    "CheckResult",
    "Verdict",
    "__version__",
    "check",
    "check_path",
    "ensure_verified",
    "lookup",
]
