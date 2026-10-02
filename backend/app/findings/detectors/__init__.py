from app.findings.detectors import dockerfile, secrets, solidity, workflows  # noqa: F401  (register detectors)
from app.findings.detectors.base import REGISTRY, run_all  # noqa: F401
