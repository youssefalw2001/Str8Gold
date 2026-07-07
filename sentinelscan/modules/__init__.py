"""Detection modules exposed to the scanner orchestrator."""
from . import (
    dependency_module,
    dns_module,
    dom_module,
    exposure_module,
    injection_module,
    intel_module,
    js_module,
    jwt_module,
    obfuscation_module,
    runtime_module,
    secrets_module,
    transport_module,
    wallet_intent_module,
    web3_module,
)

__all__ = [
    "dependency_module",
    "dns_module",
    "dom_module",
    "exposure_module",
    "injection_module",
    "intel_module",
    "js_module",
    "jwt_module",
    "obfuscation_module",
    "runtime_module",
    "secrets_module",
    "transport_module",
    "wallet_intent_module",
    "web3_module",
]
