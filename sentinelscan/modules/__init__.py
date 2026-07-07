"""Detection modules exposed to the scanner orchestrator."""
from . import (
    dns_module,
    dom_module,
    exposure_module,
    injection_module,
    js_module,
    secrets_module,
    transport_module,
    web3_module,
)

__all__ = [
    "dns_module",
    "dom_module",
    "exposure_module",
    "injection_module",
    "js_module",
    "secrets_module",
    "transport_module",
    "web3_module",
]
