from dataclasses import dataclass
from typing import Any, Mapping

from fastapi import Depends, Header, HTTPException, Request

from .security import Principal, get_principal


@dataclass(frozen=True)
class TenantScope:
    workspace_id: str
    business_id: str
    user_id: str
    role: str


def resolve_scope(
    request: Request,
    principal: Principal,
    workspace_id: str,
    business_id: str,
) -> TenantScope:
    db = request.app.state.db
    membership = db.memberships.find_one({
        "workspace_id": workspace_id,
        "user_id": principal.subject,
        "status": "active",
    })
    if not membership:
        raise HTTPException(status_code=403, detail="Active workspace membership required")

    business = db.businesses.find_one({
        "_id": business_id,
        "workspace_id": workspace_id,
        "status": "active",
    })
    if not business:
        # Do not disclose whether a business exists in another tenant.
        raise HTTPException(status_code=404, detail="Business not found")

    role = str(membership.get("role", "member"))
    if role not in {"owner", "admin"}:
        access = db.business_access.find_one({
            "workspace_id": workspace_id,
            "business_id": business_id,
            "user_id": principal.subject,
            "status": "active",
        })
        if not access:
            raise HTTPException(status_code=403, detail="Business access denied")

    return TenantScope(workspace_id, business_id, principal.subject, role)


def get_tenant_scope(
    request: Request,
    principal: Principal = Depends(get_principal),
    workspace_id: str = Header(..., alias="X-Workspace-ID"),
    business_id: str = Header(..., alias="X-Business-ID"),
) -> TenantScope:
    return resolve_scope(request, principal, workspace_id, business_id)


class ScopedRepository:
    """Tenant-bound Mongo collection wrapper.

    Every operation injects workspace_id and business_id on the server. Callers
    cannot override scope through filters or update documents.
    """

    def __init__(self, collection: Any, scope: TenantScope):
        self._collection = collection
        self._scope = scope

    def _filter(self, query: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return {"$and": [
            dict(query or {}),
            {"workspace_id": self._scope.workspace_id, "business_id": self._scope.business_id},
        ]}

    def find(self, query: Mapping[str, Any] | None = None, **kwargs: Any):
        return self._collection.find(self._filter(query), **kwargs)

    def find_one(self, query: Mapping[str, Any] | None = None, **kwargs: Any):
        return self._collection.find_one(self._filter(query), **kwargs)

    def insert_one(self, document: Mapping[str, Any]):
        item = dict(document)
        for key, expected in (
            ("workspace_id", self._scope.workspace_id),
            ("business_id", self._scope.business_id),
        ):
            if key in item and item[key] != expected:
                raise ValueError(f"Cannot write outside authorized {key}")
            item[key] = expected
        item["created_by"] = self._scope.user_id
        return self._collection.insert_one(item)

    def update_one(self, query: Mapping[str, Any], update: Mapping[str, Any], **kwargs: Any):
        if not isinstance(update, Mapping) or not update:
            raise ValueError("Only explicit Mongo update documents are supported")
        update_doc = dict(update)
        allowed_operators = {
            "$set", "$unset", "$inc", "$min", "$max", "$mul",
            "$addToSet", "$pop", "$pull", "$pullAll", "$push", "$currentDate",
        }
        if not all(key in allowed_operators for key in update_doc):
            raise ValueError("Unsupported or unsafe Mongo update operator")
        immutable = {"workspace_id", "business_id", "created_by"}
        for fields in update_doc.values():
            if not isinstance(fields, Mapping):
                raise ValueError("Mongo update operator values must be objects")
            if any(key.split(".")[0] in immutable for key in fields):
                raise ValueError("Tenant ownership fields are immutable")
        return self._collection.update_one(self._filter(query), update_doc, **kwargs)

    def delete_one(self, query: Mapping[str, Any], **kwargs: Any):
        return self._collection.delete_one(self._filter(query), **kwargs)
