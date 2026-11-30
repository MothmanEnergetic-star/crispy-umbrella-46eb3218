# Gate 1 implementation status

Status: **IN PROGRESS — NOT ACCEPTED**

This branch now contains a broader executable FastAPI + MongoDB identity/security backend slice. A passing CI run is necessary but is not production acceptance.

## Implemented in this branch
- OIDC JWT signature, issuer, audience, expiry, required-claim and asymmetric-algorithm verification.
- Server-side session revocation denylist with MongoDB TTL expiry.
- Workspace creation and owner membership bootstrap.
- One-time, hashed workspace invitations with seven-day expiry and provider-verified-email acceptance.
- Workspace role administration with owner/admin restrictions and self-escalation protections.
- Business creation and explicit member-to-business access grants/revocation.
- Tenant-scoped Mongo repository wrapper and immutable tenant ownership fields.
- Integration connection metadata lifecycle; records accept only opaque managed-vault references and remain pending verification.
- Fail-closed secret-store interface; no plaintext database fallback.
- Agent identities, scoped tool grants, approval request/decision records, and atomic one-time consumption of persisted approvals for high-impact actions.
- Workspace admins cannot grant admin privileges or invite additional admins; owner-only admin elevation is enforced.
- Audit event creation with recursive credential-key redaction.
- Unit tests for token verification, tenant scoping, approval enforcement, invitation token hashing, and vault fail-closed behavior.
- CI now provisions MongoDB and runs persisted cross-workspace boundary tests.

## Not yet implemented / must not be treated as complete
- Actual managed identity-provider issuer/audience/JWKS configuration and a real provider handshake.
- Provider login UI, OAuth callback, recovery, MFA policy, and provider logout/revocation integration.
- A production managed-secret-store adapter, provider credential exchange, rotation, expiry monitoring, and real connect/disconnect handshake.
- Worker/agent execution-service integration that calls `authorize_agent_tool` on every tool invocation.
- Audit tamper-evidence, retention policy, alerting, and hardened audit administration.
- Full API-level authorization test matrix and a successful run of the newly added live MongoDB integration test on this branch.
- Production deployment, security review, and reviewer sign-off.

## Required external configuration
The deployment owner must select/provide the managed OIDC provider and exact issuer, API audience, JWKS endpoint, and MongoDB deployment. A managed secret-store provider and runtime identity/permissions must also be selected. Store values in the deployment secret manager; never commit credentials.

## Acceptance
Gate 1 remains blocked until the actual identity provider is verified, the live MongoDB boundary suite passes, a managed vault adapter is connected, all agent execution paths enforce grants and persisted approvals, and the complete acceptance matrix in `identity-security-foundation.md` is reviewed.
