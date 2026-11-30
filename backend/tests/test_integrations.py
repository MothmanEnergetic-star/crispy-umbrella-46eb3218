from app.vault import validate_secret_reference


def test_integration_records_require_managed_vault_reference():
    assert validate_secret_reference("gcp-sm://project/secret/version") == "gcp-sm://project/secret/version"
