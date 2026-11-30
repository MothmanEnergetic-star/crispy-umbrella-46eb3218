from datetime import datetime, timedelta, timezone
from hashlib import sha256
import secrets
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, EmailStr, Field

from .audit import write_audit_event
from .security import Principal, get_principal

router = APIRouter(prefix="/v1", tags=["workspaces"])
ALLOWED_ROLES = {"admin", "member", "analyst", "operator", "auditor"}


class WorkspaceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class InvitationCreate(BaseModel):
    email: EmailStr
    role: str = "member"


class InvitationAccept(BaseModel):
    token: str = Field(min_length=24, max_length=256)


class RoleUpdate(BaseModel):
    role: str


class BusinessCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)


class BusinessAccessUpdate(BaseModel):
    user_id: str = Field(min_length=1, max_length=200)
    status: str = "active"


def _membership(db: Any, workspace_id: str, user_id: str) -> dict:
    membership = db.memberships.find_one({
        "workspace_id": workspace_id, "user_id": user_id, "status": "active"
    })
    if not membership:
        raise HTTPException(status_code=403, detail="Active workspace membership required")
    return membership


def _admin(db: Any, workspace_id: str, principal: Principal) -> dict:
    membership = _membership(db, workspace_id, principal.subject)
    if membership.get("role") not in {"owner", "admin"}:
        raise HTTPException(status_code=403, detail="Workspace administration denied")
    return membership


@router.post("/workspaces", status_code=201)
def create_workspace(
    payload: WorkspaceCreate, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    workspace_id = str(uuid4())
    now = datetime.now(timezone.utc)
    db.workspaces.insert_one({
        "_id": workspace_id, "name": payload.name, "status": "active",
        "created_at": now, "created_by": principal.subject,
    })
    db.memberships.insert_one({
        "workspace_id": workspace_id, "user_id": principal.subject,
        "role": "owner", "status": "active", "created_at": now,
    })
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, action="workspace.create", outcome="success",
        target_type="workspace", target_id=workspace_id,
    )
    return {"workspace_id": workspace_id, "name": payload.name, "role": "owner"}


@router.post("/workspaces/{workspace_id}/invitations", status_code=201)
def create_invitation(
    workspace_id: str, payload: InvitationCreate, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    actor = _admin(db, workspace_id, principal)
    role = payload.role.strip().lower()
    if role not in ALLOWED_ROLES:
        raise HTTPException(status_code=422, detail="Unsupported invitation role")
    if actor.get("role") != "owner" and role == "admin":
        raise HTTPException(status_code=403, detail="Only the workspace owner may invite an admin")
    email = str(payload.email).strip().casefold()
    if db.invitations.find_one({
        "workspace_id": workspace_id, "email": email, "status": "pending",
        "expires_at": {"$gt": datetime.now(timezone.utc)},
    }):
        raise HTTPException(status_code=409, detail="A pending invitation already exists")
    raw_token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    invitation_id = str(uuid4())
    db.invitations.insert_one({
        "_id": invitation_id, "workspace_id": workspace_id, "email": email,
        "role": role, "token_hash": sha256(raw_token.encode()).hexdigest(),
        "status": "pending", "created_by": principal.subject,
        "created_at": now, "expires_at": now + timedelta(days=7),
    })
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, action="membership.invitation.create",
        outcome="success", target_type="invitation", target_id=invitation_id,
        metadata={"email": email, "role": role},
    )
    # The token is returned once so the caller can deliver it through an approved channel.
    return {"invitation_id": invitation_id, "token": raw_token, "expires_at": (now + timedelta(days=7)).isoformat()}


@router.post("/invitations/accept", status_code=200)
def accept_invitation(
    payload: InvitationAccept, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    if not principal.email or not principal.email_verified:
        raise HTTPException(status_code=403, detail="Provider-verified account email required")
    digest = sha256(payload.token.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    invitation = db.invitations.find_one({
        "token_hash": digest, "status": "pending", "expires_at": {"$gt": now},
    })
    if not invitation or invitation["email"] != principal.email.casefold():
        raise HTTPException(status_code=404, detail="Invitation not found or expired")
    updated = db.invitations.update_one(
        {"_id": invitation["_id"], "status": "pending", "token_hash": digest},
        {"$set": {"status": "accepted", "accepted_by": principal.subject, "accepted_at": now}},
    )
    if updated.modified_count != 1:
        raise HTTPException(status_code=409, detail="Invitation has already been used")
    db.memberships.update_one(
        {"workspace_id": invitation["workspace_id"], "user_id": principal.subject},
        {"$set": {"role": invitation["role"], "status": "active", "updated_at": now},
         "$setOnInsert": {"created_at": now}},
        upsert=True,
    )
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=invitation["workspace_id"], action="membership.invitation.accept",
        outcome="success", target_type="membership", target_id=principal.subject,
    )
    return {"workspace_id": invitation["workspace_id"], "role": invitation["role"]}


@router.patch("/workspaces/{workspace_id}/members/{user_id}/role")
def update_member_role(
    workspace_id: str, user_id: str, payload: RoleUpdate, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    actor = _admin(db, workspace_id, principal)
    role = payload.role.strip().lower()
    if role not in ALLOWED_ROLES:
        raise HTTPException(status_code=422, detail="Unsupported role")
    target = _membership(db, workspace_id, user_id)
    if target.get("role") == "owner" or user_id == principal.subject:
        raise HTTPException(status_code=409, detail="Owner and self-role changes are restricted")
    if actor.get("role") != "owner" and role == "admin":
        raise HTTPException(status_code=403, detail="Only the workspace owner may grant admin")
    db.memberships.update_one(
        {"workspace_id": workspace_id, "user_id": user_id, "status": "active"},
        {"$set": {"role": role, "updated_at": datetime.now(timezone.utc)}},
    )
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, action="membership.role.update", outcome="success",
        target_type="membership", target_id=user_id, metadata={"role": role},
    )
    return {"workspace_id": workspace_id, "user_id": user_id, "role": role}


@router.post("/workspaces/{workspace_id}/businesses", status_code=201)
def create_business(
    workspace_id: str, payload: BusinessCreate, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    _admin(db, workspace_id, principal)
    business_id = str(uuid4())
    now = datetime.now(timezone.utc)
    db.businesses.insert_one({
        "_id": business_id, "workspace_id": workspace_id, "name": payload.name,
        "status": "active", "created_at": now, "created_by": principal.subject,
    })
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, business_id=business_id,
        action="business.create", outcome="success",
        target_type="business", target_id=business_id,
    )
    return {"business_id": business_id, "workspace_id": workspace_id, "name": payload.name}


@router.put("/workspaces/{workspace_id}/businesses/{business_id}/access")
def set_business_access(
    workspace_id: str, business_id: str, payload: BusinessAccessUpdate,
    request: Request, principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    _admin(db, workspace_id, principal)
    if not db.businesses.find_one({"_id": business_id, "workspace_id": workspace_id, "status": "active"}):
        raise HTTPException(status_code=404, detail="Business not found")
    _membership(db, workspace_id, payload.user_id)
    if payload.status not in {"active", "revoked"}:
        raise HTTPException(status_code=422, detail="Access status must be active or revoked")
    db.business_access.update_one(
        {"workspace_id": workspace_id, "business_id": business_id, "user_id": payload.user_id},
        {"$set": {"status": payload.status, "updated_at": datetime.now(timezone.utc)},
         "$setOnInsert": {"created_at": datetime.now(timezone.utc)}},
        upsert=True,
    )
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, business_id=business_id,
        action="business.access.update", outcome="success",
        target_type="business_access", target_id=payload.user_id,
        metadata={"status": payload.status},
    )
    return {"workspace_id": workspace_id, "business_id": business_id,
            "user_id": payload.user_id, "status": payload.status}
