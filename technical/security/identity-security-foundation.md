# Milestone 1 — Identity & Security Foundation

Status: **PLANNED — NOT IMPLEMENTED OR PASSED**

Branch: `milestone/identity-security-foundation`

This milestone implements Gate 1 from the foundational acceptance issue. It is deliberately limited to identity, authorization, tenant isolation, credential handling, agent permissions, and security auditability. Business Graph and Finance OS work must not be represented as complete by this milestone.

## 1. Repository baseline

The supplied authentication audit reports that this repository is currently a documentation/architecture blueprint for an AI Revenue Agent and does not contain application authentication, session management, JWT issuance/validation, OAuth login, or role-based authorization. External integrations and a credential vault are described but not implemented.

Before coding, confirm the actual target runtime and deployment environment. Do not add a parallel authentication stack if the eventual Pindola host already provides managed authentication. Prefer the platform-managed identity provider; Google sign-in is the preferred initial user experience where supported. The backend must still independently verify identity and authorize every request.

## 2. Scope and deliverables

### A. Identity and sessions
- User identity records reference the identity provider's stable subject; do not store provider passwords.
- Secure sign-in, sign-out, session expiration, revocation, account recovery, and account status handling.
- Verify issuer, audience, signature, expiry, and relevant claims on every protected API request.
- Use secure, HttpOnly, SameSite cookies for browser sessions where the chosen architecture supports them.
- Do not invent a custom token format or accept unsigned/unverified identity claims.

### B. Workspace and business authorization
- Workspace, Business, Membership, Role, Permission, and AgentIdentity models.
- A user must have an active membership in the target workspace and business.
- Enforce least privilege and deny by default.
- Separate workspace ownership from business-level access where multiple businesses share a workspace.

### C. Tenant isolation
- Implement a single scoped repository/data-access boundary.
- All tenant-owned reads and writes require an authorized workspace and business context.
- Derive scope from the verified principal and membership lookup, never from an untrusted request body alone.
- Reject cross-workspace and cross-business references.
- Prohibit direct unscoped collection access in application code; add static checks or lint rules where feasible.

### D. Credential vault
- Store provider secrets in a managed secret store or KMS-backed encrypted vault, not plaintext MongoDB fields.
- Persist only provider metadata and opaque secret references in application records.
- Scope every integration connection to a workspace and provider.
- Never return secret material to frontend clients or include it in logs.
- Support connect, disconnect, rotation, expiry, and revocation lifecycle states.
- Do not claim an integration is connected until a real provider handshake succeeds.

### E. Agent identities and permissions
- Give each agent a stable identity, workspace/business scope, and explicit tool grants.
- Agents inherit no owner or administrator privileges.
- Tool execution re-checks authorization server-side at invocation time.
- Require human approval for external communications, payments, refunds, spending, publishing, and other consequential actions until separately authorized.

### F. Audit
- Record sign-in/out, failed authentication, authorization denials, membership/role changes, credential lifecycle events, privileged writes, and agent tool invocations.
- Include actor, workspace, business, action, target, timestamp, outcome, and correlation ID.
- Never log passwords, tokens, API keys, OAuth secrets, or raw credential payloads.
- Restrict audit-log access and make records tamper-evident to the extent supported by the selected storage architecture.

## 3. Proposed data model

Minimum logical entities:
- UserIdentity: id, provider, provider_subject, status, created_at, updated_at.
- Workspace: id, name, status, created_at, created_by.
- Business: id, workspace_id, name, status, created_at, created_by.
- Membership: id, workspace_id, user_id, status, created_at.
- BusinessAccess: id, workspace_id, business_id, user_id or role_id, permissions.
- Role / Permission: stable identifiers and explicit grants.
- AgentIdentity: id, workspace_id, business_id, agent_type, status.
- AgentToolGrant: agent_id, tool_name, allowed_actions, approval_policy.
- IntegrationConnection: id, workspace_id, provider, status, secret_reference, scopes, connected_at, expires_at.
- AuditEvent: actor_type, actor_id, workspace_id, business_id, action, target, outcome, timestamp, correlation_id, safe_metadata.

Adapt names and fields to existing repository conventions after the implementation inventory. Do not create duplicate models if equivalent secure models already exist.

## 4. Required API capabilities

Exact route naming may follow the chosen framework, but the backend must provide equivalent capabilities:
- Current authenticated principal and session status.
- Sign-out and session revocation.
- Workspace creation and listing for authorized memberships.
- Membership invitation/acceptance and revocation.
- Business access and role administration.
- Integration connection metadata and connect/disconnect lifecycle.
- Authorized audit-event querying.
- Agent identity and tool-grant administration.

Every route must have authentication and resource-level authorization tests.

## 5. Acceptance test plan

Run against the actual backend and persisted test database, not only mocks.

1. Protected endpoints reject anonymous requests with 401.
2. Invalid signature, wrong issuer/audience, expired and revoked sessions are rejected.
3. Sign-out invalidates the relevant session.
4. Users without membership cannot enumerate or access a workspace.
5. Cross-workspace and cross-business reads and writes are denied.
6. A lower-privilege member cannot grant themselves roles or permissions.
7. Tenant-owned queries cannot execute without server-derived scope.
8. Integration secrets are encrypted or held by the managed vault; secret material never appears in API responses or logs.
9. Workspace A cannot read, overwrite, disconnect, or use Workspace B's integration credentials.
10. Revoked/expired integration credentials cannot be used.
11. Agents cannot invoke tools outside explicit grants.
12. Sensitive actions create audit events with no credential leakage.
13. Automated tests include negative cases and verify persisted data boundaries.

## 6. Evidence required for PASS

Attach all of the following to the foundational acceptance issue:
- Commit SHA and reviewed pull request.
- CI run URL and complete test summary.
- Test database/environment description.
- Evidence for cross-tenant denial tests.
- Evidence for credential secrecy and revocation.
- Reviewer sign-off for backend authorization and data-access enforcement.

A green build, documentation, mocked tests, placeholder routes, or this plan file alone is not a PASS.

## 7. Exit criteria and release gates

Gate 1 passes only when every required security test passes and a reviewer confirms enforcement at the backend/data-access boundary.

Until then:
- Do not onboard production customers or import production customer data.
- Do not connect live financial accounts or enable payment-driven automation.
- Do not enable autonomous external outreach, publishing, charges, refunds, or spending.
- Use synthetic/demo data only, clearly segregated from real data.

After Gate 1 passes, proceed to Gate 2 (Business Graph). Gate 3 (Finance OS) remains blocked until the Business Graph and its ownership boundaries are verified.
