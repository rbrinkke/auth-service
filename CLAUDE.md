# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**auth-service** is an enterprise-grade identity provider (IdP) microservice built with FastAPI and PostgreSQL. It provides JWT-based authentication with RS256 signing, multi-factor authentication (TOTP), organization-based RBAC, and security-hardened features including blind indexing for PII, Argon2id password hashing, and account lockout protection.

## Architecture

### Security-First Design

**PII Protection**:
- Email addresses are encrypted using Fernet (AES-128) and stored in `email_encrypted`
- Blind indexing with HMAC-SHA256 enables lookups without exposing plaintext (`email_blind_index`)
- MFA secrets encrypted at rest with separate encryption key
- All encryption keys must be cryptographically random (see `.env.example`)

**JWT Token Strategy**:
- RS256 asymmetric signing with 2048-bit RSA keys
- Access tokens: 15-minute expiry, contain user claims (roles, org_id, verified status)
- Refresh tokens: 7-day expiry, single-use with automatic rotation
- Token refresh invalidates old refresh token (prevents reuse attacks)
- JWK Set exposed at `/.well-known/jwks.json` for token verification by other services

**Password Security**:
- Argon2id hashing (PHC winner) with 64MB memory cost, 3 iterations, 4-way parallelism
- Automatic breach detection (Have I Been Pwned API integration)
- Password strength validation with zxcvbn
- Account lockout: 5 failed attempts → 30-minute lockout

**Authentication Flow**:
1. User signs up → email verification code sent (24-hour expiry)
2. User verifies email via 6-digit code
3. User logs in → access token + refresh token returned
4. Protected endpoints require `Authorization: Bearer <access_token>` header
5. Access token expiry → refresh via `/api/v1/auth/refresh` → new access + refresh tokens

### Database Architecture

**Models** (SQLAlchemy ORM with async support):
- `User`: Core identity with encrypted email, password hash, MFA settings, account lockout state
- `Organization`: Multi-tenant organization management
- `OrganizationMember`: User-to-organization relationship with RBAC roles
- `RefreshToken`: Single-use refresh tokens with device tracking
- `AuditLog`: Security event logging (login attempts, password changes, etc.)
- `EmailVerificationCode`, `PasswordResetCode`: Short-lived verification codes
- `ServiceAccount`: Machine-to-machine (M2M) authentication with client credentials

**Database Connection**:
- PostgreSQL with asyncpg driver
- Connection pooling: 20 pool size, 40 max overflow
- Pool pre-ping enabled for connection health checks
- Migrations managed via Alembic

**Migrations**:
- Located in `alembic/versions/`
- Key migrations:
  - `80d0e1921d39`: Initial schema (users, orgs, tokens, audit)
  - `c28bfac163dc`: Blind indexing for email encryption
  - `91234abcde56`: Account lockout fields
  - `add_service_accounts`: M2M authentication support

### Service Layer Pattern

All business logic resides in service modules:
- `auth_service.py`: Registration, login, token refresh, password reset
- `user_service.py`: User CRUD, email updates, profile management
- `mfa_service.py`: TOTP secret generation, enrollment, verification (pure Python RFC 6238 implementation)
- `audit_service.py`: Security event logging
- `email.py`: Email dispatch integration with email-service

**No Direct DB Access in Routes**: API routes (`app/api/v1/`) delegate to service layer, which handles database operations.

### Dependency Injection

**Key Dependencies** (`app/api/deps.py`):
- `get_db()`: Provides async database session
- `get_current_user()`: Extracts JWT, validates signature, verifies user exists and is email-verified
- `require_role(role)`: RBAC enforcement (e.g., `require_role("admin")`)

**Usage Pattern**:
```python
@router.get("/me")
async def get_me(current_user: User = Depends(get_current_user)):
    return {"user_id": str(current_user.id)}
```

### API Structure

**Routers** (`app/api/v1/`):
- `auth.py`: Signup, login, refresh, logout, password reset, email verification
- `users.py`: User profile, MFA enrollment, email updates
- `admin.py`: Admin-only endpoints (user management, audit logs) - requires `admin` role
- `wellknown.py`: OIDC discovery endpoints (`/.well-known/jwks.json`, `/.well-known/openid-configuration`)

**Response Format**:
```json
{
  "success": true,
  "data": { ... },
  "message": "Optional message"
}
```

**Error Format**:
```json
{
  "success": false,
  "error": {
    "code": "AuthenticationError",
    "message": "Invalid credentials"
  }
}
```

## Development Commands

### Setup and Running

```bash
# Start infrastructure (PostgreSQL + Redis)
docker compose up -d

# Initialize database (create tables + run migrations)
docker exec -it <container-name> python scripts/init_db.py
docker exec -it <container-name> alembic upgrade head

# Run locally (outside Docker)
python -m uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

# Check health
curl http://localhost:8012/health
```

### Testing

**Test Configuration** (`tests/conftest.py`):
- 100% real infrastructure (PostgreSQL + Redis, no mocks)
- Auto-cleanup before/after each test (TRUNCATE tables, clear Redis)
- Fixtures provide verified users and admin users with real login tokens
- Tests use in-process HTTP client (ASGITransport) for coverage measurement

**Run Tests**:
```bash
# All tests
pytest

# With coverage
pytest --cov=app --cov-report=html

# Specific test file
pytest tests/test_auth.py

# Specific test function
pytest tests/test_auth.py::test_signup_success -v

# Run in parallel (faster)
pytest -n auto
```

**Test Files**:
- `test_auth.py`: Signup, login, refresh, password reset, email verification
- `test_admin.py`: Admin endpoints, user management, audit logs
- `test_security.py`: Rate limiting, account lockout, token security
- `test_m2m_auth.py`: Service account (M2M) authentication
- `test_flows.py`: End-to-end user journeys
- `test_integration_full.py`: Complete integration tests with real infrastructure

**Test User Fixtures**:
```python
async def test_example(test_user, real_client):
    # test_user provides: email, password, user_id, access_token
    headers = {"Authorization": f"Bearer {test_user['access_token']}"}
    response = await real_client.get("/api/v1/users/me", headers=headers)
    assert response.status_code == 200
```

### Database Operations

```bash
# Run migrations
alembic upgrade head

# Rollback one migration
alembic downgrade -1

# Create new migration
alembic revision --autogenerate -m "description"

# View migration history
alembic history

# Direct database access (via Docker)
docker exec -it <container-name> psql -U postgres -d idp_db
```

### Scripts

**Utility Scripts** (`scripts/`):
- `init_db.py`: Initialize database schema (run before migrations)
- `create_admin_user.py`: Create admin user with organization membership
- `create_service_account.py`: Create M2M service account with client credentials
- `debug_jwt.py`: Decode and inspect JWT tokens
- `totp_generator.py`: Generate TOTP codes for testing MFA flows
- `test_*.sh`: Shell scripts for manual endpoint testing

**Example Usage**:
```bash
# Create admin user
python scripts/create_admin_user.py \
  --email admin@example.com \
  --password AdminPass123! \
  --org-name "Admin Org"

# Debug JWT token
python scripts/debug_jwt.py <token>
```

### Docker Operations

**Rebuild Container** (CRITICAL: Always rebuild after code changes):
```bash
# Using rebuild script (recommended)
./rebuild.sh

# Manual rebuild
docker compose down
docker compose build --no-cache app
docker compose up -d

# View logs
docker compose logs -f app
```

**Why Rebuild is Required**:
- `docker compose restart` uses OLD image from cache
- Code changes require rebuilding the image to take effect
- Use `--no-cache` to ensure all layers are rebuilt

## Configuration

### Environment Variables

**Required** (`.env.example` has examples):
```bash
# RSA Key Protection
PRIVATE_KEY_PASSWORD=<strong-password>

# Encryption Keys (must be Fernet-compatible: 32 bytes base64-encoded)
MFA_ENCRYPTION_KEY=<fernet-key>
PII_ENCRYPTION_KEY=<fernet-key>
BLIND_INDEX_KEY=<random-string>

# Database
DATABASE_URL=postgresql+asyncpg://user:pass@host:5432/idp_db

# Redis
REDIS_URL=redis://:password@host:6379/0

# Email Service Integration
EMAIL_SERVICE_URL=http://email-api:8010
SERVICE_AUTH_TOKEN=<shared-secret>
```

**Generate Encryption Keys**:
```python
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())  # For MFA_ENCRYPTION_KEY and PII_ENCRYPTION_KEY
```

**JWT Configuration**:
- RSA keys auto-generated on first startup if missing
- Keys stored in `keys/` directory with 600 permissions (private key)
- Production: Use external key management (Vault, AWS Secrets Manager)

### Rate Limiting

**Redis-based rate limiting**:
- Login: 5 attempts per 15 minutes per IP
- Configured via `LOGIN_RATE_LIMIT` and `LOGIN_RATE_WINDOW` env vars
- Rate limits enforced in `app/utils/rate_limiter.py`

## Security Considerations

### Generic Error Messages

**CRITICAL**: Never reveal user existence in error messages before authentication:
```python
# RIGHT (before authentication)
raise InvalidCredentialsError()  # Returns "Invalid credentials"

# WRONG (information leakage)
raise Exception("User not found")  # Reveals email doesn't exist
raise Exception("Password incorrect")  # Reveals email exists
```

**After authentication**: Specific errors are OK (user already verified):
```python
# OK (user authenticated)
if not user.is_verified:
    raise HTTPException(403, detail="Email not verified")
```

### Token Security

**Access Token Claims**:
- `sub`: User UUID
- `org_id`: Organization UUID (nullable)
- `roles`: List of role strings
- `email`: User email (for logging/audit)
- `verified`: Email verification status
- `exp`: Expiration timestamp
- `iat`: Issued at timestamp
- `jti`: Unique token ID (prevents replay)

**Refresh Token Storage**:
- Only SHA-256 hash stored in database
- Original token never stored
- Single-use: Token invalidated after refresh

### TOTP Implementation

**Pure Python RFC 6238**:
- No external TOTP library dependencies (previously used pyotp, now removed)
- Base32 secret encoding/decoding
- 30-second time window
- 6-digit codes
- ±1 window tolerance (90-second total validity)
- Implementation in `app/core/security.py` (`verify_totp`, `generate_totp_secret`)

## Common Patterns

### Adding New Protected Endpoint

```python
from fastapi import APIRouter, Depends
from app.api.deps import get_current_user
from app.models import User

router = APIRouter()

@router.get("/protected")
async def protected_route(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # current_user is already validated and email-verified
    return {"user_id": str(current_user.id)}
```

### Role-Based Access Control

```python
from app.api.deps import require_role

@router.post("/admin/action")
async def admin_action(
    current_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db)
):
    # Only users with 'admin' role can access
    return {"status": "success"}
```

### Service Layer Pattern

```python
# In app/services/my_service.py
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models import User

async def get_user_by_id(db: AsyncSession, user_id: str) -> Optional[User]:
    stmt = select(User).where(User.id == user_id)
    result = await db.execute(stmt)
    return result.scalar_one_or_none()

# In app/api/v1/my_route.py
from app.services.my_service import get_user_by_id

@router.get("/users/{user_id}")
async def get_user(user_id: str, db: AsyncSession = Depends(get_db)):
    user = await get_user_by_id(db, user_id)
    if not user:
        raise HTTPException(404, detail="User not found")
    return {"user": user}
```

### Audit Logging

```python
from app.services.audit_service import log_audit_event

await log_audit_event(
    db=db,
    event_type="password_change",
    user_id=current_user.id,
    ip_address=request.client.host,
    success=True,
    details={"method": "password_reset"}
)
```

## Troubleshooting

### Code Changes Not Applied

**Problem**: Changes to Python code don't appear after restart.

**Solution**: Always rebuild Docker image:
```bash
docker compose build --no-cache app
docker compose restart app
```

### Database Connection Errors

**Check**:
1. PostgreSQL container is running: `docker ps | grep postgres`
2. Database URL is correct in `.env`
3. Database exists: `docker exec -it <container> psql -U postgres -l`
4. Migrations applied: `docker exec -it <container> alembic current`

### Redis Connection Errors

**Check**:
1. Redis container is running: `docker ps | grep redis`
2. Redis URL includes password: `redis://:password@host:6379/0`
3. Test connection: `docker exec -it <redis-container> redis-cli -a <password> ping`

### JWT Validation Failures

**Common Issues**:
1. Token expired (15-minute access token lifetime)
2. RSA keys missing or regenerated (check `keys/` directory)
3. ISSUER_URL mismatch in config
4. Token format incorrect (must be `Bearer <token>`)

**Debug**:
```bash
python scripts/debug_jwt.py <token>
```

### Test Failures Due to Rate Limiting

**Problem**: Tests fail because Redis still has rate limit keys from previous test.

**Solution**: Tests auto-cleanup Redis rate limits before/after each test. If issues persist:
```bash
# Flush Redis manually
docker exec -it <redis-container> redis-cli -a <password> FLUSHDB
```

### Migration Conflicts

**Problem**: Alembic detects schema changes but migrations already exist.

**Solution**:
```bash
# Check current state
alembic current

# If out of sync, drop and recreate (DEVELOPMENT ONLY)
docker exec -it <container> psql -U postgres -d idp_db -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker exec -it <container> python scripts/init_db.py
docker exec -it <container> alembic upgrade head
```

## Testing Best Practices

### Always Use Real Infrastructure

- Never mock database or Redis
- Tests use same PostgreSQL/Redis as production
- Ensures bugs are caught before production
- Auto-cleanup ensures test isolation

### Test User Fixtures Already Include Login

```python
# test_user fixture already calls login API
async def test_example(test_user, real_client):
    # DON'T call login again (causes rate limiting)
    # token = await login(...)  # WRONG

    # DO use token from fixture
    headers = {"Authorization": f"Bearer {test_user['access_token']}"}  # RIGHT
```

### Rate Limit Aware Testing

- Fixtures reuse login tokens to avoid rate limiting
- Tests clean up Redis rate limit keys automatically
- If testing rate limiting specifically, use `wait_for_rate_limit_reset()` fixture

### Email Verification in Tests

- `test_user` fixture auto-marks user as verified (via direct DB update)
- This is test setup, not the test itself
- Test email verification flow separately in `test_auth.py`

## Production Deployment Checklist

**Security**:
- [ ] Change all encryption keys to production values
- [ ] Use external key management (Vault, AWS Secrets Manager)
- [ ] Set strong `PRIVATE_KEY_PASSWORD`
- [ ] Configure HTTPS/TLS termination
- [ ] Review CORS origins

**Database**:
- [ ] Use managed PostgreSQL (RDS, Cloud SQL)
- [ ] Configure automated backups
- [ ] Tune connection pool sizes for production load
- [ ] Enable SSL for database connections

**Redis**:
- [ ] Use managed Redis (ElastiCache, Cloud Memorystore)
- [ ] Enable persistence (AOF or RDB)
- [ ] Configure password authentication

**Email Service**:
- [ ] Configure production SMTP or email service
- [ ] Set correct `EMAIL_SERVICE_URL` and `SERVICE_AUTH_TOKEN`
- [ ] Test email delivery

**Monitoring**:
- [ ] Configure audit log retention
- [ ] Set up alerts for failed login spikes
- [ ] Monitor token refresh rates
- [ ] Track database connection pool usage

## Key Files Reference

- `app/main.py`: FastAPI app initialization, CORS, exception handlers, startup/shutdown
- `app/core/config.py`: Pydantic settings with env var loading
- `app/core/security.py`: JWT, password hashing, TOTP, encryption, blind indexing
- `app/core/exceptions.py`: Custom exception classes
- `app/db/session.py`: SQLAlchemy async engine and session factory
- `app/models/__init__.py`: All database models (User, Organization, etc.)
- `app/api/deps.py`: Dependency injection (auth, DB session)
- `tests/conftest.py`: Test fixtures and infrastructure setup
- `alembic.ini`: Alembic configuration
- `pyproject.toml`: Project dependencies and pytest config
- `docker-compose.yml`: Local development Docker setup
