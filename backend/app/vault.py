"""Secret-store boundary.

The API persists opaque references only. A deployment must provide a managed
SecretStore implementation (cloud secret manager or KMS-backed vault) before
integration credentials can be connected or used.
"""
from typing import Protocol

from fastapi import HTTPException


class SecretStore(Protocol):
    def put(self, *, scope: str, name: str, value: str) -> str: ...
    def get(self, reference: str) -> str: ...
    def delete(self, reference: str) -> None: ...


class UnconfiguredSecretStore:
    """Fail-closed default; never falls back to plaintext database storage."""

    def put(self, *, scope: str, name: str, value: str) -> str:
        raise HTTPException(status_code=503, detail="Managed credential vault is not configured")

    def get(self, reference: str) -> str:
        raise HTTPException(status_code=503, detail="Managed credential vault is not configured")

    def delete(self, reference: str) -> None:
        raise HTTPException(status_code=503, detail="Managed credential vault is not configured")


def validate_secret_reference(reference: str) -> str:
    if not reference.startswith(("aws-sm://", "gcp-sm://", "azure-kv://", "vault://")):
        raise ValueError("Credential records must contain an opaque managed-vault reference")
    if len(reference) > 512:
        raise ValueError("Credential reference is too long")
    return reference
