from app.audit import redact, write_audit_event


class FakeCollection:
    def __init__(self):
        self.document = None

    def insert_one(self, document):
        self.document = document


def test_redacts_nested_credentials():
    result = redact({"access_token": "abc", "nested": {"api_key": "secret", "ok": 1}})
    assert result["access_token"] == "[REDACTED]"
    assert result["nested"]["api_key"] == "[REDACTED]"
    assert result["nested"]["ok"] == 1


def test_audit_event_never_persists_secret_values():
    collection = FakeCollection()
    write_audit_event(
        collection,
        actor_type="user",
        actor_id="u1",
        action="integration.connect",
        outcome="success",
        metadata={"refresh_token": "sensitive"},
    )
    assert collection.document["safe_metadata"]["refresh_token"] == "[REDACTED]"
