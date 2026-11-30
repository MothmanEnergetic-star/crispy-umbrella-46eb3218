from typing import Any

from fastapi import HTTPException
from pymongo import ReturnDocument

HIGH_IMPACT_ACTIONS = {
    "send_external_message", "publish_content", "charge_payment",
    "issue_refund", "spend_funds", "delete_customer_data",
}


def authorize_agent_tool(
    grants: Any,
    *,
    agent_id: str,
    workspace_id: str,
    business_id: str,
    tool_name: str,
    action: str,
    human_approval_id: str | None = None,
    approvals: Any | None = None,
) -> None:
    """Re-check the scoped grant and atomically consume a persisted approval."""
    grant = grants.find_one({
        "agent_id": agent_id, "workspace_id": workspace_id,
        "business_id": business_id, "tool_name": tool_name, "status": "active",
    })
    if not grant or action not in grant.get("allowed_actions", []):
        raise HTTPException(status_code=403, detail="Agent tool action is not authorized")
    if action in HIGH_IMPACT_ACTIONS:
        if not human_approval_id or approvals is None:
            raise HTTPException(status_code=409, detail="Human approval required before execution")
        consume = getattr(approvals, "find_one_and_update", None)
        if consume is None:
            raise HTTPException(status_code=409, detail="Approval store does not support one-time consumption")
        approval = consume(
            {
                "_id": human_approval_id, "agent_id": agent_id,
                "workspace_id": workspace_id, "business_id": business_id,
                "tool_name": tool_name, "action": action, "status": "approved",
            },
            {"$set": {"status": "consumed"}},
            return_document=ReturnDocument.AFTER,
        )
        if not approval:
            raise HTTPException(status_code=409, detail="A valid unused scoped approval is required")
