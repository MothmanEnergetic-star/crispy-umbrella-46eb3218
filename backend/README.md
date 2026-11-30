# Identity Foundation API

This is the first backend slice for Gate 1. It is not a production-ready deployment.

## Local setup

1. Create a Python 3.11 virtual environment.
2. Install dependencies:

   ```bash
   pip install -e ".[dev]"
   ```

3. Copy `.env.example` to `.env` and configure the exact OIDC issuer, API audience, JWKS URL and MongoDB URI supplied by the selected managed identity provider and deployment host. The example issuer is intentionally invalid.
4. Ensure MongoDB is reachable.
5. Start the API:

   ```bash
   uvicorn app.main:app --reload
   ```

## Tests

```bash
ruff check app tests
pytest -q
```

The unit tests use fakes for collection-boundary checks. They do not replace live MongoDB integration tests, OIDC provider verification, or cross-tenant persistence tests.

## Tenant request context

Protected business routes require a verified bearer access token and these request headers:

- `X-Workspace-ID`
- `X-Business-ID`

The backend resolves membership and business access from MongoDB. Never trust a client-provided user ID or role. Tenant-owned application collections must be accessed through `ScopedRepository`; raw collection access must not be introduced in business feature routes.

## Current limits

- OIDC provider settings and token claim compatibility are unverified.
- The provider must issue a unique `jti` for the current revocation implementation.
- The managed secret vault, user invitation/role-management workflows, production audit hardening, and agent execution integration remain incomplete.
- Do not connect live customer data or enable autonomous external actions until Gate 1 has passed its full acceptance matrix.
