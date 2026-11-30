from fastapi import HTTPException
import pytest

from app.authorization import authorize_agent_tool


class FakeCollection:
    def __init__(self, document):
        self.document = document
        self.query = None

    def find_one(self, query):
        self.query = query
        return self.document

    def find_one_and_update(self, query, update, return_document=None):
        self.query = query
        if not self.document or self.document.get("status") != "approved":
            return None
        self.document.update(update["$set"])
        return self.document


def test_high_impact_action_requires_matching_persisted_approval_and_consumes_it():
    grants = FakeCollection({"allowed_actions": ["charge_payment"]})
    approvals = FakeCollection({
        "_id": "approval-1", "agent_id": "agent-1",
        "workspace_id": "ws-1", "business_id": "biz-1",
        "tool_name": "payments", "action": "charge_payment", "status": "approved",
    })
    authorize_agent_tool(
        grants, agent_id="agent-1", workspace_id="ws-1", business_id="biz-1",
        tool_name="payments", action="charge_payment",
        human_approval_id="approval-1", approvals=approvals,
    )
    assert approvals.query["status"] == "approved"
    assert approvals.document["status"] == "consumed"


def test_approval_from_another_scope_is_not_accepted():
    grants = FakeCollection({"allowed_actions": ["charge_payment"]})
    approvals = FakeCollection(None)
    with pytest.raises(HTTPException) as error:
        authorize_agent_tool(
            grants, agent_id="agent-1", workspace_id="ws-1", business_id="biz-1",
            tool_name="payments", action="charge_payment",
            human_approval_id="approval-from-other-tenant", approvals=approvals,
        )
    assert error.value.status_code == 409
    assert approvals.query["workspace_id"] == "ws-1"


def test_approval_cannot_be_replayed():
    grants = FakeCollection({"allowed_actions": ["charge_payment"]})
    approvals = FakeCollection({
        "_id": "approval-1", "agent_id": "agent-1",
        "workspace_id": "ws-1", "business_id": "biz-1",
        "tool_name": "payments", "action": "charge_payment", "status": "consumed",
    })
    with pytest.raises(HTTPException) as error:
        authorize_agent_tool(
            grants, agent_id="agent-1", workspace_id="ws-1", business_id="biz-1",
            tool_name="payments", action="charge_payment",
            human_approval_id="approval-1", approvals=approvals,
        )
    assert error.value.status_code == 409
