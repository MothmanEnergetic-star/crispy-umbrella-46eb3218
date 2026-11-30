# App Flame Identity & Security API

This is an in-progress Gate 1 backend foundation, not a production-ready deployment.

## Local setup

1. Create a Python 3.11 virtual environment.
2. Install dependencies: `pip install -e ".[dev]"`.
3. Copy `.env.example` to `.env` and configure the actual managed OIDC issuer, API audience, JWKS URL, and MongoDB URI.
4. Start MongoDB and run `uvicorn app.main:app --reload`.

The example identity URL is intentionally invalid. Do not commit real credentials.

## Tests

Run `ruff check app tests` and `pytest -q`. To run the persisted tenant-isolation test locally, set `MONGODB_TEST_URI` to a disposable MongoDB instance. CI starts MongoDB automatically.

## API foundation

- `/v1/me`, `/v1/sessions/current/revoke`, and `/v1/workspaces`
- Workspace creation, one-time invitations, acceptance, role administration, business creation, and business access administration
- Integration metadata registration/disconnection using opaque managed-vault references only
- Agent identity and tool-grant administration, plus persisted human-approval requests/decisions
- `/v1/audit` restricted to owner/admin/auditor roles

Protected business endpoints require a verified bearer access token and `X-Workspace-ID` / `X-Business-ID`. The server resolves membership and business access from MongoDB. Never trust client-supplied user IDs or roles.

## Security limits

- OIDC provider compatibility is unverified until configured and tested against the actual provider.
- The default secret store fails closed. It does not store plaintext credentials or provide a real provider adapter.
- Integration records remain `pending_verification`; registration is not a provider handshake.
- Agent authorization helpers and approval records are present, but every production worker must be wired to re-check them before execution.
- Audit tamper-evidence, retention, monitoring, and full production hardening remain outstanding.
- Do not connect production customer data, financial accounts, payments, or autonomous external actions until Gate 1 has passed its full acceptance matrix.
