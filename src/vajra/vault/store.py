"""Secret storage.

Secrets are held in the OS keychain (Windows Credential Manager / macOS Keychain /
Secret Service) via ``keyring`` when available, and never written to prompts or logs.
An in-memory backend is provided for tests and for dev machines without a keyring.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

SERVICE = "vajra-pentest"


@runtime_checkable
class SecretBackend(Protocol):
    def get(self, service: str, name: str) -> str | None: ...
    def set(self, service: str, name: str, value: str) -> None: ...
    def delete(self, service: str, name: str) -> None: ...


class InMemoryBackend:
    """Process-local secret store. Not persisted — for tests and ephemeral runs."""

    def __init__(self) -> None:
        self._data: dict[tuple[str, str], str] = {}

    def get(self, service: str, name: str) -> str | None:
        return self._data.get((service, name))

    def set(self, service: str, name: str, value: str) -> None:
        self._data[(service, name)] = value

    def delete(self, service: str, name: str) -> None:
        self._data.pop((service, name), None)


class KeyringBackend:
    """OS-keychain backed store. Requires the optional ``keyring`` dependency."""

    def __init__(self) -> None:
        import keyring  # imported lazily so the core stays dependency-light

        self._keyring = keyring

    def get(self, service: str, name: str) -> str | None:
        return self._keyring.get_password(service, name)

    def set(self, service: str, name: str, value: str) -> None:
        self._keyring.set_password(service, name, value)

    def delete(self, service: str, name: str) -> None:
        try:
            self._keyring.delete_password(service, name)
        except Exception:  # keyring raises PasswordDeleteError when absent
            pass


def _default_backend() -> SecretBackend:
    try:
        return KeyringBackend()
    except Exception:
        # keyring not installed or no usable backend on this host.
        return InMemoryBackend()


class SecretStore:
    """Facade over a backend. All access to credentials goes through this."""

    def __init__(self, backend: SecretBackend | None = None, service: str = SERVICE) -> None:
        self._backend = backend or _default_backend()
        self._service = service

    def get(self, name: str) -> str | None:
        value = self._backend.get(self._service, name)
        return value or None

    def set(self, name: str, value: str) -> None:
        if value is None:
            raise ValueError("refusing to store a None secret")
        self._backend.set(self._service, name, value)

    def has(self, name: str) -> bool:
        return self.get(name) is not None

    def delete(self, name: str) -> None:
        self._backend.delete(self._service, name)

    def has_all(self, names: list[str]) -> bool:
        return all(self.has(n) for n in names)

    @property
    def backend_name(self) -> str:
        return type(self._backend).__name__
