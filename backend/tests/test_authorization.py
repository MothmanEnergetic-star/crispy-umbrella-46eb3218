from fastapi import HTTPException
import pytest

from app.authorization import authorize_agent_tool


class FakeGrants:
    def __init__(self, grant):
        self.grant = grant
        self.query = None

    def find_one(self, query):
        self.query = query
        return self.grant


def test_agent_tool_requires_explicit_workspace_scoped_grant():
    grants = FakeGrants(None)
    with pytest.raises(HTTPException) as error:
        authorize_agent_tool(
            grants, agent_id="agent-1", workspace_id="ws-1", business_id="biz-1",
            tool_name="email", action="send_draft",
        )
    assert error.value.status_code == 403
    assert grants.query["workspace_id"] == "ws-1"


def test_high_impact_action_requires_human_approval():
    grants = FakeGrants({"allowed_actions": ["send_external_message"]})
    with pytest.raises(HTTPException) as error:
        authorize_agent_tool(
            grants, agent_id="agent-1", workspace_id="ws-1", business_id="biz-1",
            tool_name="email", action="send_external_message",
        )
    assert error.value.status_code == 409


def test_granted_low_impact_action_can_pass_authorization():
    grants = FakeGrants({"allowed_actions": ["draft_message"]})
    authorize_agent_tool(
        grants, agent_id="agent-1", workspace_id="ws-1", business_id="biz-1",
        tool_name="email", action="draft_message",
    )
