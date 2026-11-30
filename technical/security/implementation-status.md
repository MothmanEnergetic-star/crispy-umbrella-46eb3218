# Gate 1 implementation status

Status: **IN PROGRESS — NOT ACCEPTED**

This branch introduces the first executable backend slice for Identity & Security Foundation.

## Implemented in this slice
- FastAPI backend scaffold using MongoDB.
- OIDC JWT verification against configured issuer, audience and JWKS endpoint.
- Required signed-token claims: `iss`, `aud`, `exp`, `sub`, and `jti`.
- Server-side session revocation using a MongoDB denylist with TTL expiry.
- Workspace membership and business-access checks derived from the verified subject.
- Tenant-scoped Mongo repository wrapper for reads, inserts, updates and deletes.
- Immutable tenant ownership fields on update.
- Audit-event writer with recursive credential-key redaction.
- Agent tool-grant authorization helper with approval gates for high-impact actions.
- Initial unit tests and GitHub Actions CI.

## Not yet implemented / must not be treated as complete
- The OIDC issuer, audience and JWKS URL have not been configured against the actual managed identity provider.
- No login UI, OAuth redirect/callback, account recovery or MFA policy is included; these remain with the selected managed identity provider.
- Session revocation requires the provider-issued token to include a unique `jti` and the API to receive revocation requests. Provider logout/revocation webhook integration is not yet configured.
- Workspace creation, invitations, role administration and business-access management routes are not yet implemented.
- A production managed-secret-store adapter and integration credential lifecycle are not yet connected.
- Agent grant persistence, human-approval records and execution-service enforcement are not yet wired into workers.
- Audit retention, tamper-evidence, alerting, and restricted audit administration remain deployment tasks.
- No live MongoDB integration tests or cross-tenant persisted-data tests have run.
- No production deployment or provider handshake has been performed.

## Required configuration
Copy `backend/.env.example` to a secret-managed runtime configuration and set the exact issuer, API audience, JWKS endpoint and MongoDB URI from the selected host/provider. Do not use the example identity URL. Do not commit real credentials.

## Acceptance
The CI unit tests are necessary but insufficient. Gate 1 remains blocked until the managed identity provider is verified, live MongoDB boundary tests pass, credential storage is connected to a managed vault, and all acceptance evidence in `identity-security-foundation.md` is reviewed.
