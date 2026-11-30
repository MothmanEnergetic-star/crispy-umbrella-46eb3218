import pytest
from fastapi import HTTPException

from app.vault import UnconfiguredSecretStore, validate_secret_reference


def test_vault_fails_closed_when_not_configured():
    with pytest.raises(HTTPException) as error:
        UnconfiguredSecretStore().put(scope="workspace:1", name="crm", value="secret")
    assert error.value.status_code == 503


def test_vault_never_accepts_plaintext_as_reference():
    with pytest.raises(ValueError):
        validate_secret_reference("sk-live-super-secret")


def test_vault_accepts_opaque_reference():
    assert validate_secret_reference("aws-sm://app-flame/workspace-1/crm")
