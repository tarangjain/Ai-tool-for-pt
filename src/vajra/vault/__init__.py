"""Secret storage and the capability resolver.

Named ``vault`` (not ``secrets``) to avoid shadowing Python's stdlib ``secrets``.
"""

from vajra.vault.capability import (
    Capability,
    KEY_CATALOG,
    ToolOption,
    missing_keys_report,
    resolve,
    resolve_all,
)
from vajra.vault.store import InMemoryBackend, KeyringBackend, SecretStore

__all__ = [
    "Capability",
    "InMemoryBackend",
    "KEY_CATALOG",
    "KeyringBackend",
    "SecretStore",
    "ToolOption",
    "missing_keys_report",
    "resolve",
    "resolve_all",
]
