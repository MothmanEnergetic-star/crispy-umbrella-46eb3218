from typing import Any
from fastapi import HTTPException

HIGH_IMPACT_ACTIONS = {
    "send_external_message",
    "publish_content",
    "charge_payment",
    "issue_refund",
    "spend_funds",
    "delete_customer_data",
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
) -> None:
    """Fail-closed agent authorization check; grants are looked up per invocation."""
    grant = grants.find_one({
        "agent_id": agent_id,
        "workspace_id": workspace_id,
        "business_id": business_id,
        "tool_name": tool_name,
        "status": "active",
    })
    if not grant or action not in grant.get("allowed_actions", []):
        raise HTTPException(status_code=403, detail="Agent tool action is not authorized")
    if action in HIGH_IMPACT_ACTIONS and not human_approval_id:
        raise HTTPException(status_code=409, detail="Human approval required before execution")
