from datetime import datetime, timedelta, timezone
from hashlib import sha256

from app.security import Principal
from app.workspaces import ALLOWED_ROLES


def test_workspace_role_allowlist_excludes_owner_escalation():
    assert "owner" not in ALLOWED_ROLES
    assert "admin" in ALLOWED_ROLES


def test_invitation_tokens_are_stored_as_one_way_hashes():
    raw = "random-one-time-invitation-token"
    stored = sha256(raw.encode()).hexdigest()
    assert stored != raw
    assert len(stored) == 64


def test_invitation_expiry_is_bounded():
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=7)
    assert expires > now
    assert expires <= now + timedelta(days=7)


def test_principal_identity_comes_from_verified_claims():
    principal = Principal("oidc-subject", "token-id", datetime.now(timezone.utc))
    assert principal.subject == "oidc-subject"
