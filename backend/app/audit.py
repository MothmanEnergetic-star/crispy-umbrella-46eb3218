from datetime import datetime, timezone
from typing import Any

SENSITIVE_KEY_PARTS = ("password", "token", "secret", "api_key", "authorization", "credential")


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            if any(part in str(key).lower() for part in SENSITIVE_KEY_PARTS):
                clean[key] = "[REDACTED]"
            else:
                clean[key] = redact(item)
        return clean
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    if isinstance(value, str) and len(value) > 2000:
        return value[:2000] + "…"
    return value


def write_audit_event(
    collection: Any,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    outcome: str,
    workspace_id: str | None = None,
    business_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    correlation_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    collection.insert_one({
        "actor_type": actor_type,
        "actor_id": actor_id,
        "workspace_id": workspace_id,
        "business_id": business_id,
        "action": action,
        "outcome": outcome,
        "target_type": target_type,
        "target_id": target_id,
        "correlation_id": correlation_id,
        "timestamp": datetime.now(timezone.utc),
        "safe_metadata": redact(metadata or {}),
    })
