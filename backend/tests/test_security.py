from datetime import datetime, timedelta, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.config import Settings
from app.security import verify_access_token
from app.main import app


class FakeSigningKey:
    def __init__(self, key):
        self.key = key


class FakeJwks:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token):
        return FakeSigningKey(self.key)


class FakeRevocations:
    def __init__(self, revoked=False):
        self.revoked = revoked

    def find_one(self, query):
        return {"jti": "token-1"} if self.revoked else None


@pytest.fixture
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def settings():
    return Settings(
        oidc_issuer="https://issuer.example/",
        oidc_audience="app-flame-api",
        oidc_jwks_url="https://issuer.example/jwks",
        mongodb_uri="mongodb://localhost",
        oidc_algorithms="RS256",
    )


def make_token(key, **overrides):
    claims = {
        "iss": "https://issuer.example/", "aud": "app-flame-api",
        "sub": "user-1", "jti": "token-1",
        "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        "email": "person@example.com", "email_verified": True,
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256")


def test_valid_oidc_token_returns_verified_principal(signing_key, settings):
    token = make_token(signing_key)
    principal = verify_access_token(token, settings, FakeRevocations(), FakeJwks(signing_key.public_key()))
    assert principal.subject == "user-1"
    assert principal.token_id == "token-1"
    assert principal.email_verified is True


def test_revoked_session_is_rejected(signing_key, settings):
    token = make_token(signing_key)
    with pytest.raises(HTTPException) as error:
        verify_access_token(token, settings, FakeRevocations(True), FakeJwks(signing_key.public_key()))
    assert error.value.status_code == 401


def test_wrong_audience_is_rejected(signing_key, settings):
    token = make_token(signing_key, aud="another-api")
    with pytest.raises(HTTPException):
        verify_access_token(token, settings, FakeRevocations(), FakeJwks(signing_key.public_key()))


def test_unsigned_algorithm_is_rejected(settings):
    token = jwt.encode(
        {"iss": settings.oidc_issuer, "aud": settings.oidc_audience,
         "sub": "user-1", "jti": "token-1", "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
        key="", algorithm="none",
    )
    with pytest.raises(HTTPException):
        verify_access_token(token, settings, FakeRevocations(), FakeJwks("unused"))


def test_hmac_algorithm_configuration_is_rejected(settings):
    settings.oidc_algorithms = "HS256"
    with pytest.raises(HTTPException):
        verify_access_token("not-a-token", settings, FakeRevocations(), FakeJwks("unused"))

def test_wrong_issuer_is_rejected(signing_key, settings):
    token = make_token(signing_key, iss="https://attacker.example/")
    with pytest.raises(HTTPException):
        verify_access_token(token, settings, FakeRevocations(), FakeJwks(signing_key.public_key()))


def test_expired_token_is_rejected(signing_key, settings):
    token = make_token(signing_key, exp=datetime.now(timezone.utc) - timedelta(minutes=1))
    with pytest.raises(HTTPException):
        verify_access_token(token, settings, FakeRevocations(), FakeJwks(signing_key.public_key()))


def test_anonymous_request_is_rejected():
    response = TestClient(app).get("/v1/me")
    assert response.status_code == 401
