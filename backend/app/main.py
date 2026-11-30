from fastapi import Depends, FastAPI, HTTPException, Request
from pymongo import MongoClient

from .audit import write_audit_event
from .config import get_settings
from .security import Principal, get_principal
from .tenancy import TenantScope, ScopedRepository, get_tenant_scope
from .workspaces import router as workspaces_router
from .integrations import router as integrations_router
from .agents import router as agents_router


def create_app() -> FastAPI:
    app = FastAPI(title="App Flame Identity & Security Foundation", version="0.2.0")
    app.include_router(workspaces_router)
    app.include_router(integrations_router)
    app.include_router(agents_router)

    @app.on_event("startup")
    def connect_database() -> None:
        settings = get_settings()
        client = MongoClient(settings.mongodb_uri, serverSelectionTimeoutMS=5000, tz_aware=True)
        client.admin.command("ping")
        app.state.mongo_client = client
        app.state.db = client[settings.mongodb_database]
        app.state.db.session_revocations.create_index("expires_at", expireAfterSeconds=0)
        app.state.db.audit_events.create_index([("workspace_id", 1), ("timestamp", -1)])
        app.state.db.memberships.create_index([("workspace_id", 1), ("user_id", 1)], unique=True)
        app.state.db.invitations.create_index("token_hash", unique=True)
        app.state.db.invitations.create_index("expires_at", expireAfterSeconds=0)
        app.state.db.integration_connections.create_index([("workspace_id", 1), ("provider", 1)])

    @app.on_event("shutdown")
    def close_database() -> None:
        client = getattr(app.state, "mongo_client", None)
        if client:
            client.close()

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/me")
    def current_identity(principal: Principal = Depends(get_principal)) -> dict:
        return {
            "subject": principal.subject,
            "email": principal.email,
            "token_expires_at": principal.expires_at.isoformat(),
        }

    @app.post("/v1/sessions/current/revoke", status_code=204)
    def revoke_current_session(request: Request, principal: Principal = Depends(get_principal)):
        request.app.state.db.session_revocations.update_one(
            {"jti": principal.token_id},
            {"$set": {"jti": principal.token_id, "expires_at": principal.expires_at}},
            upsert=True,
        )
        write_audit_event(
            request.app.state.db.audit_events,
            actor_type="user",
            actor_id=principal.subject,
            action="session.revoke",
            outcome="success",
            metadata={"token_id": principal.token_id},
        )
        return None

    @app.get("/v1/workspaces")
    def list_workspaces(request: Request, principal: Principal = Depends(get_principal)):
        memberships = request.app.state.db.memberships.find(
            {"user_id": principal.subject, "status": "active"},
            {"_id": 0, "workspace_id": 1, "role": 1},
        )
        return list(memberships)

    @app.get("/v1/businesses")
    def list_businesses(
        request: Request,
        scope: TenantScope = Depends(get_tenant_scope),
    ):
        repo = ScopedRepository(request.app.state.db.businesses, scope)
        business = repo.find_one({"_id": scope.business_id})
        if not business:
            raise HTTPException(status_code=404, detail="Business not found")
        business.pop("_id", None)
        return business

    @app.get("/v1/audit")
    def list_audit_events(
        request: Request,
        scope: TenantScope = Depends(get_tenant_scope),
        limit: int = 100,
    ):
        if scope.role not in {"owner", "admin", "auditor"}:
            raise HTTPException(status_code=403, detail="Audit access denied")
        safe_limit = max(1, min(limit, 250))
        return list(request.app.state.db.audit_events.find(
            {"workspace_id": scope.workspace_id, "business_id": scope.business_id},
            {"_id": 0},
        ).sort("timestamp", -1).limit(safe_limit))

    return app


app = create_app()
