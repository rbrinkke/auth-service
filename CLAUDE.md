# Auth Service

Enterprise IdP: RS256 JWT, MFA/TOTP, PII encryption, email verification.

## Commands

```bash
uv sync                          # Install deps
uv run uvicorn app.main:app --reload --port 8000
uv run pytest                    # Tests
docker build -t auth-service . && k3d image import auth-service -c activity-local
kubectl rollout restart deployment/auth-service -n activity-prod
```

## Dev Config

```
Port: 8000 → auth.localhost:8080
JWKS: /.well-known/jwks (RS256)
Test password: SecurePass123!@# (12+ chars, upper/lower/number/special)
```

```env
DATABASE_URL=postgresql://postgres:postgres_secure_password_change_in_prod@localhost:5432/idp_db
ACTIVITY_DATABASE_URL=postgresql://...@localhost:5432/activitydb
REDIS_URL=redis://localhost:6379
MFA_ENCRYPTION_KEY=<32-byte base64>
PII_ENCRYPTION_KEY=<32-byte base64>
BLIND_INDEX_KEY=<hex for email lookups>
```

## Dual Database

- **idp_db**: Auth-owned (users, credentials, MFA, sessions)
- **activitydb**: Read-only (org memberships, profiles)

## Critical Gotchas

1. **Encryption keys EXACT 32-byte base64** - or startup fails
2. **BLIND_INDEX_KEY for email lookups** - emails never stored plaintext
3. **5 failed logins = 30min lockout** - no bypass
4. **Soft onboarding**: 24h grace period before email verification required
5. **Encryption keys CANNOT be reset** after user creation

## API Endpoints

| Endpoint | Purpose |
|----------|---------|
| `POST /api/v1/auth/signup` | Register |
| `POST /api/v1/auth/login` | Login → token or MFA challenge |
| `POST /api/v1/auth/verify-email` | 6-digit code |
| `POST /api/v1/auth/refresh` | Rotate refresh token |
| `GET /.well-known/jwks` | Public keys (RS256) |

## MCP Testing

```
create_test_user("mytest")  # Creates verified user with tokens
login_as("abbas")           # Quick login for saved users
```
