from datetime import datetime, timezone
from uuid import uuid4
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .audit import write_audit_event
from .security import Principal, get_principal

router = APIRouter(prefix="/v1", tags=["agents"])


class AgentCreate(BaseModel):
    agent_type: str = Field(min_length=2, max_length=80)


class GrantCreate(BaseModel):
    tool_name: str = Field(min_length=1, max_length=100)
    allowed_actions: list[str] = Field(min_length=1, max_length=100)


class ApprovalRequest(BaseModel):
    tool_name: str
    action: str
    rationale: str = Field(min_length=5, max_length=1000)


class ApprovalDecision(BaseModel):
    approved: bool
    note: str | None = Field(default=None, max_length=1000)


def _admin(db: Any, workspace_id: str, subject: str) -> None:
    member = db.memberships.find_one({
        "workspace_id": workspace_id, "user_id": subject, "status": "active"
    })
    if not member or member.get("role") not in {"owner", "admin"}:
        raise HTTPException(status_code=403, detail="Agent administration denied")


def _business(db: Any, workspace_id: str, business_id: str) -> None:
    if not db.businesses.find_one({
        "_id": business_id, "workspace_id": workspace_id, "status": "active"
    }):
        raise HTTPException(status_code=404, detail="Business not found")


@router.post("/workspaces/{workspace_id}/businesses/{business_id}/agents", status_code=201)
def create_agent(
    workspace_id: str, business_id: str, payload: AgentCreate, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    _admin(db, workspace_id, principal.subject)
    _business(db, workspace_id, business_id)
    agent_id = str(uuid4())
    now = datetime.now(timezone.utc)
    db.agent_identities.insert_one({
        "_id": agent_id, "workspace_id": workspace_id, "business_id": business_id,
        "agent_type": payload.agent_type, "status": "active",
        "created_by": principal.subject, "created_at": now,
    })
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, business_id=business_id,
        action="agent.create", outcome="success", target_type="agent", target_id=agent_id,
    )
    return {"agent_id": agent_id, "status": "active"}


@router.put("/workspaces/{workspace_id}/businesses/{business_id}/agents/{agent_id}/grants")
def set_agent_grant(
    workspace_id: str, business_id: str, agent_id: str, payload: GrantCreate,
    request: Request, principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    _admin(db, workspace_id, principal.subject)
    _business(db, workspace_id, business_id)
    if not db.agent_identities.find_one({
        "_id": agent_id, "workspace_id": workspace_id, "business_id": business_id,
        "status": "active",
    }):
        raise HTTPException(status_code=404, detail="Agent not found")
    actions = sorted(set(payload.allowed_actions))
    grant_id = str(uuid4())
    db.agent_tool_grants.update_one(
        {"agent_id": agent_id, "workspace_id": workspace_id,
         "business_id": business_id, "tool_name": payload.tool_name},
        {"$set": {"allowed_actions": actions, "status": "active",
                  "updated_at": datetime.now(timezone.utc), "updated_by": principal.subject},
         "$setOnInsert": {"_id": grant_id, "created_at": datetime.now(timezone.utc)}},
        upsert=True,
    )
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, business_id=business_id,
        action="agent.grant.update", outcome="success", target_type="agent_grant",
        target_id=agent_id, metadata={"tool_name": payload.tool_name, "allowed_actions": actions},
    )
    return {"agent_id": agent_id, "tool_name": payload.tool_name, "allowed_actions": actions}


@router.post("/workspaces/{workspace_id}/businesses/{business_id}/agents/{agent_id}/approvals", status_code=201)
def request_agent_approval(
    workspace_id: str, business_id: str, agent_id: str, payload: ApprovalRequest,
    request: Request, principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    member = db.memberships.find_one({
        "workspace_id": workspace_id, "user_id": principal.subject, "status": "active"
    })
    if not member:
        raise HTTPException(status_code=403, detail="Workspace membership required")
    _business(db, workspace_id, business_id)
    if member.get("role") not in {"owner", "admin"} and not db.business_access.find_one({
        "workspace_id": workspace_id, "business_id": business_id,
        "user_id": principal.subject, "status": "active",
    }):
        raise HTTPException(status_code=403, detail="Business access denied")
    if not db.agent_identities.find_one({
        "_id": agent_id, "workspace_id": workspace_id, "business_id": business_id,
        "status": "active",
    }):
        raise HTTPException(status_code=404, detail="Agent not found")
    approval_id = str(uuid4())
    db.agent_approvals.insert_one({
        "_id": approval_id, "workspace_id": workspace_id, "business_id": business_id,
        "agent_id": agent_id, "tool_name": payload.tool_name, "action": payload.action,
        "rationale": payload.rationale, "status": "pending",
        "requested_by": principal.subject, "created_at": datetime.now(timezone.utc),
    })
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, business_id=business_id,
        action="agent.approval.request", outcome="pending",
        target_type="agent_approval", target_id=approval_id,
    )
    return {"approval_id": approval_id, "status": "pending"}


@router.post("/workspaces/{workspace_id}/businesses/{business_id}/agents/{agent_id}/approvals/{approval_id}/decision")
def decide_agent_approval(
    workspace_id: str, business_id: str, agent_id: str, approval_id: str,
    payload: ApprovalDecision, request: Request,
    principal: Principal = Depends(get_principal),
):
    db = request.app.state.db
    _admin(db, workspace_id, principal.subject)
    approval = db.agent_approvals.find_one({
        "_id": approval_id, "workspace_id": workspace_id,
        "business_id": business_id, "agent_id": agent_id, "status": "pending",
    })
    if not approval:
        raise HTTPException(status_code=404, detail="Pending approval not found")
    if approval.get("requested_by") == principal.subject:
        raise HTTPException(status_code=403, detail="Requester cannot approve their own action")
    now = datetime.now(timezone.utc)
    status_value = "approved" if payload.approved else "rejected"
    changed = db.agent_approvals.update_one(
        {"_id": approval_id, "status": "pending"},
        {"$set": {"status": status_value, "decided_by": principal.subject,
                  "decided_at": now, "decision_note": payload.note}},
    )
    if changed.modified_count != 1:
        raise HTTPException(status_code=409, detail="Approval has already been decided")
    write_audit_event(
        db.audit_events, actor_type="user", actor_id=principal.subject,
        workspace_id=workspace_id, business_id=business_id,
        action="agent.approval.decision", outcome=status_value,
        target_type="agent_approval", target_id=approval_id,
    )
    return {"approval_id": approval_id, "status": status_value}
