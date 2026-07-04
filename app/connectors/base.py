"""Connector framework: each provider implements checks keyed by control code.

A "check" receives the decrypted credentials/config and returns:
    (status, detail, evidence_dict)
status ∈ {'pass', 'warn', 'fail', 'unknown'}
"""
from abc import ABC
from typing import Callable

CheckResult = tuple[str, str, dict]

# Global registry: {provider: {control_code: check_fn}}
CHECK_REGISTRY: dict[str, dict[str, Callable[..., CheckResult]]] = {}


def register_check(provider: str, control_code: str):
    def deco(fn):
        CHECK_REGISTRY.setdefault(provider, {})[control_code] = fn
        return fn
    return deco


class BaseConnector(ABC):
    provider: str = ""

    def __init__(self, credentials: dict, config: dict):
        self.credentials = credentials
        self.config = config

    def run_check(self, control_code: str) -> CheckResult:
        fn = CHECK_REGISTRY.get(self.provider, {}).get(control_code)
        if fn is None:
            return ("unknown", f"No automated check registered for {control_code}", {})
        try:
            return fn(self)
        except Exception as exc:  # never let one check kill the loop
            return ("unknown", f"Check errored: {exc}", {"error": str(exc)})
