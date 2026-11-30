from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import PyJWKClient

from .config import Settings, get_settings

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class Principal:
    subject: str
    token_id: str
    expires_at: datetime
    email: str | None = None


def verify_access_token(
    token: str,
    settings: Settings,
    revocations: Any,
    jwks_client: Any | None = None,
) -> Principal:
    """Verify an OIDC access token and enforce server-side jti revocation.

    Tokens must be signed with an explicitly configured asymmetric algorithm and
    contain exp, iss, aud, sub and jti. Provider passwords and client-supplied
    identity headers are never accepted as authentication.
    """
    try:
        client = jwks_client or PyJWKClient(settings.oidc_jwks_url)
        signing_key = client.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=[item.strip() for item in settings.oidc_algorithms.split(",")],
            issuer=settings.oidc_issuer,
            audience=settings.oidc_audience,
            options={"require": ["exp", "iss", "aud", "sub", "jti"]},
        )
        exp = datetime.fromtimestamp(int(claims["exp"]), tz=timezone.utc)
        if revocations.find_one({"jti": claims["jti"], "expires_at": {"$gt": datetime.now(timezone.utc)}}):
            raise jwt.InvalidTokenError("Session has been revoked")
        return Principal(
            subject=str(claims["sub"]),
            token_id=str(claims["jti"]),
            expires_at=exp,
            email=claims.get("email"),
        )
    except (jwt.PyJWTError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def get_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    settings: Settings = Depends(get_settings),
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authentication required")
    db = request.app.state.db
    return verify_access_token(credentials.credentials, settings, db.session_revocations)
