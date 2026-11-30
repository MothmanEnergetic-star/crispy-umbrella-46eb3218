from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .audit import write_audit_event
from .security import Principal, get_principal
from .vault import validate_secret_reference

router = APIRouter(prefix="/v1", tags=["integrations"])


class IntegrationRegister(BaseModel):
    provider: str = Field(min_length=2, max_length=80, pattern=r"^[a-zA-Z0-9_.-]+$")
    secret_reference: str = Field(min_length=8, max_length=512)
    scopes: list[str] = Field(default_factory=list, max_length=100)


def _require_admin(db: Any, workspace_id: str, subject: str) -> None:
    membership = db.memberships.find_one({
        "workspace_id": workspace_id, "user_id": subject, "status": "active"
    })
    if not membership or membership.get("role") not in {"owner", "admin"}:
        raise HTTPException(status_code=403, detail="Integration administration denied")


@router.post("/workspaces/{workspace_id}/integrations", status_code=201)
def register_integration(
    workspace_id: str, payload: IntegrationRegister, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    _require_admin(db, workspace_id, principal.subject)
    try:
        reference = validate_secret_reference(payload.secret_reference)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    connection_id = str(uuid4())
    now = datetime.now(timezone.utc)
    # Registration is pending until an actual provider handshake is performed.
    db.integration_connections.insert_one({
        "_id": connection_id, "workspace_id": workspace_id,
        "provider": payload.provider.lower(), "status": "pending_verification",
        "secret_reference": reference, "scopes": sorted(set(payload.scopes)),
        "created_by": principal.subject, "created_at": now,
    })
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, action="integration.register",
        outcome="pending_verification", target_type="integration",
        target_id=connection_id, metadata={"provider": payload.provider.lower()},
    )
    return {"connection_id": connection_id, "provider": payload.provider.lower(),
            "status": "pending_verification"}


@router.post("/workspaces/{workspace_id}/integrations/{connection_id}/disconnect")
def disconnect_integration(
    workspace_id: str, connection_id: str, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    _require_admin(db, workspace_id, principal.subject)
    result = db.integration_connections.update_one(
        {"_id": connection_id, "workspace_id": workspace_id,
         "status": {"$in": ["pending_verification", "connected", "expired"]}},
        {"$set": {"status": "revoked", "revoked_at": datetime.now(timezone.utc),
                  "revoked_by": principal.subject}},
    )
    if result.modified_count != 1:
        raise HTTPException(status_code=404, detail="Integration connection not found")
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, action="integration.disconnect",
        outcome="success", target_type="integration", target_id=connection_id,
    )
    return {"connection_id": connection_id, "status": "revoked"}
