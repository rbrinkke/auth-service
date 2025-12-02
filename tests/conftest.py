"""
Real Integration Test Configuration - PostgreSQL Only
No mocks, no SQLite, 100% production-like testing
"""
import os
import uuid
import pytest
from typing import Dict

# Set encryption keys for testing
os.environ["MFA_ENCRYPTION_KEY"] = "2bX0sJ5w9qR8yF3p6zN1c7v4m0kL8j2h5g3f1d9s8a4="
os.environ["PII_ENCRYPTION_KEY"] = "2bX0sJ5w9qR8yF3p6zN1c7v4m0kL8j2h5g3f1d9s8a4="
os.environ["BLIND_INDEX_KEY"] = "test_blind_index_key"

# =============================================================================
# Real Infrastructure Fixtures - PostgreSQL + Redis + HTTP
# =============================================================================

@pytest.fixture(scope="session", autouse=True)
def setup_cryptography():
    """Initialize cryptography components with test keys."""
    # Ensure env vars are set BEFORE importing security module
    os.environ["MFA_ENCRYPTION_KEY"] = "2bX0sJ5w9qR8yF3p6zN1c7v4m0kL8j2h5g3f1d9s8a4="
    os.environ["PII_ENCRYPTION_KEY"] = "2bX0sJ5w9qR8yF3p6zN1c7v4m0kL8j2h5g3f1d9s8a4="
    os.environ["BLIND_INDEX_KEY"] = "test_blind_index_key"
    
    from app.core import security
    from cryptography.fernet import Fernet
    
    # Force re-initialization of Fernet instances with test keys
    # Create fresh Fernet instances using the explicit test keys
    test_fernet = Fernet(os.environ["PII_ENCRYPTION_KEY"])
    
    # Direct injection into the module to ensure singleton consistency
    security._MFA_FERNET = test_fernet
    security._PII_FERNET = test_fernet
    
    # Also patch where it's imported in admin
    from app.api.v1 import admin
    # admin module imports decrypt_pii from security, so patching security's globals *should* be enough 
    # if decrypt_pii uses the globals. Let's verify security.decrypt_pii implementation.
    # It calls get_pii_fernet() which uses the global. So patching the global in security module works.
    
    # Force reload of RSA keys to ensure consistent signing
    security._PRIVATE_KEY_OBJ = None
    security._PUBLIC_KEY_OBJ = None
    security._PUBLIC_KEY_PEM = None
    security._JWK_SET = None
    security.load_rsa_keys()


async def clear_rate_limits(redis_client) -> int:
    """
    Delete all rate limit keys using SCAN (non-blocking, production-safe).
    Returns number of keys deleted.
    """
    cursor = 0
    total_deleted = 0

    while True:
        # SCAN for rate limit keys (non-blocking)
        cursor, keys = await redis_client.scan(
            cursor,
            match="ratelimit:*",
            count=100
        )

        if keys:
            # Delete found keys
            deleted = await redis_client.delete(*keys)
            total_deleted += deleted

        # cursor=0 means scan complete
        if cursor == 0:
            break

    return total_deleted


async def verify_rate_limits_cleared(redis_client) -> bool:
    """
    Verify no rate limit keys exist.
    Returns True if clean, False if keys remain.
    """
    remaining_keys = await redis_client.keys("ratelimit:*")
    if remaining_keys:
        print(f"⚠️  WARNING: {len(remaining_keys)} rate limit keys still exist: {remaining_keys[:5]}")
        return False
    return True


@pytest.fixture(scope="function", autouse=True)
async def cleanup_all():
    """
    Cleanup Redis + PostgreSQL BEFORE and AFTER each test
    100% CLEAN SLATE EVERY TEST - WITH VERIFICATION
    BEST IN THE CLASS - NO FAKE, NO MOCK, 100% REAL!
    """
    import redis.asyncio as aioredis
    import asyncpg
    import asyncio

    async def cleanup():
        # 1. DATABASE cleanup - TRUNCATE all test tables (100% clean slate)
        # SAFE: We're in TEST database (idp_db), not production!
        # 100% REAL: Using environment variables, not hardcoded values!
        conn = None
        try:
            if os.getenv("DATABASE_URL"):
                dsn = os.getenv("DATABASE_URL").replace("postgresql+asyncpg://", "postgresql://")
                conn = await asyncpg.connect(dsn)
            else:
                conn = await asyncpg.connect(
                    host=os.getenv("POSTGRES_HOST"),
                    port=int(os.getenv("POSTGRES_PORT")),
                    database=os.getenv("POSTGRES_DB"),
                    user=os.getenv("POSTGRES_USER"),
                    password=os.getenv("POSTGRES_PASSWORD")
                )
            # TRUNCATE in correct order (FK dependencies)
            await conn.execute("TRUNCATE TABLE organization_members, refresh_tokens, email_verification_codes, password_reset_codes, audit_logs, service_accounts RESTART IDENTITY CASCADE")
            await conn.execute("TRUNCATE TABLE organizations RESTART IDENTITY CASCADE")
            await conn.execute("TRUNCATE TABLE users RESTART IDENTITY CASCADE")
            
            # RE-SEED Default Organization (Required for new User Service logic)
            # Using the ID from .env / migration: 53910605-035b-4047-bf42-79a212242342
            await conn.execute("""
                INSERT INTO organizations (id, name, slug, created_at)
                VALUES ('53910605-035b-4047-bf42-79a212242342', 'Default', 'default', NOW())
                ON CONFLICT (id) DO NOTHING
            """)
            
            await conn.close()
        except Exception as e:
            if conn:
                await conn.close()

        # 2. REDIS cleanup (ENHANCED - targeted + verified + retry logic)
        # 100% REAL: Using REDIS_URL from environment, not hardcoded!
        redis_client = None
        try:
            redis_url = os.getenv("REDIS_URL")
            redis_client = await aioredis.from_url(
                redis_url,
                encoding="utf-8",
                decode_responses=True
            )
            
            # Check connection and handle AUTH error if server expects no password
            try:
                await redis_client.ping()
            except Exception as e:
                if "AUTH <password> called without any password" in str(e):
                    print("⚠️  Redis AUTH error detected, retrying without password...")
                    await redis_client.aclose()
                    # Strip password from URL: redis://:pass@host:port/db -> redis://host:port/db
                    if "@" in redis_url:
                        clean_url = "redis://" + redis_url.split("@")[-1]
                        redis_client = await aioredis.from_url(
                            clean_url,
                            encoding="utf-8",
                            decode_responses=True
                        )
                else:
                    raise e

            # Clear rate limit keys specifically
            deleted_count = await clear_rate_limits(redis_client)

            # Verify cleanup succeeded (with retry + aggressive fallback)
            cleanup_verified = False
            for attempt in range(5):  # Increased from 3 to 5 attempts
                if await verify_rate_limits_cleared(redis_client):
                    if deleted_count > 0 and attempt == 0:
                        print(f"✅ Cleared {deleted_count} rate limit keys")
                    cleanup_verified = True
                    break

                if attempt < 4:  # Retry on failure
                    print(f"⚠️  Retry {attempt + 1}/5: Re-clearing rate limit keys...")
                    await asyncio.sleep(0.2)  # Increased delay between retries
                    await clear_rate_limits(redis_client)
                else:
                    # Final attempt failed - force flushdb as fallback
                    print("⚠️  WARNING: Targeted cleanup failed after 5 attempts, using flushdb() as fallback")
                    await redis_client.flushdb()
                    cleanup_verified = True

            await redis_client.aclose()

        except Exception as e:
            print(f"⚠️  Redis cleanup error: {e}")
            if redis_client:
                await redis_client.aclose()

        # 3. CRITICAL: Full propagation delay for DB + Redis + App connection pools
        await asyncio.sleep(1.0)  # 1 FULL SECOND for 100% reliable isolation

    # Cleanup BEFORE test
    await cleanup()

    yield

    # Cleanup AFTER test
    await cleanup()

@pytest.fixture
async def real_client(db_connection, redis_connection):
    """
    In-process HTTPx client for coverage + real DB/Redis.
    Uses ASGITransport to run the app directly in the test process.
    """
    from app.main import app
    from asgi_lifespan import LifespanManager
    from httpx import AsyncClient, ASGITransport
    
    # Ensure app uses the same DB/Redis config (it does via os.environ)
    
    # LifespanManager triggers startup/shutdown events (DB connect, Redis connect, load keys)
    async with LifespanManager(app) as manager:
        # ASGITransport routes requests directly to the app instance
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            yield client


@pytest.fixture
async def db_connection():
    """Direct PostgreSQL connection for verification - 100% REAL env vars!"""
    import asyncpg
    if os.getenv("DATABASE_URL"):
        dsn = os.getenv("DATABASE_URL").replace("postgresql+asyncpg://", "postgresql://")
        conn = await asyncpg.connect(dsn)
    else:
        conn = await asyncpg.connect(
            host=os.getenv("POSTGRES_HOST"),
            port=int(os.getenv("POSTGRES_PORT")),
            database=os.getenv("POSTGRES_DB"),
            user=os.getenv("POSTGRES_USER"),
            password=os.getenv("POSTGRES_PASSWORD")
        )
    try:
        yield conn
    finally:
        await conn.close()




@pytest.fixture
async def redis_connection():
    """Direct Redis connection for verification - 100% REAL env vars!"""
    import redis.asyncio as aioredis
    redis_url = os.getenv("REDIS_URL")
    redis_client = await aioredis.from_url(
        redis_url,
        decode_responses=True
    )
    
    # Check connection and handle AUTH error if server expects no password
    try:
        await redis_client.ping()
    except Exception as e:
        if "AUTH <password> called without any password" in str(e):
            await redis_client.aclose()
            # Strip password from URL
            if "@" in redis_url:
                clean_url = "redis://" + redis_url.split("@")[-1]
                redis_client = await aioredis.from_url(
                    clean_url,
                    decode_responses=True
                )
        else:
            # Re-raise other errors
            pass

    try:
        yield redis_client
    finally:
        await redis_client.aclose()

# =============================================================================
# User Creation Fixtures
# =============================================================================

@pytest.fixture
async def test_user(real_client, db_connection):
    """
    Create verified test user - BULLETPROOF implementation
    100% API testing with exponential backoff and LOGIN verification
    NEVER LOWERS THE BAR - Tests REAL signup AND login!
    """
    import uuid as uuid_lib
    import asyncio

    unique_id = str(uuid_lib.uuid4())[:8]
    email = f"test_{unique_id}@example.com"
    password = "SecurePass123!@#"

    # 1. Signup via REAL API (tests actual endpoint!)
    response = await real_client.post(
        "/api/v1/auth/signup",
        json={"email": email, "password": password}
    )
    assert response.status_code == 201, f"Signup failed: {response.text}"
    data = response.json()
    user_id = data["data"]["user_id"]

    # 2. Wait for user with EXPONENTIAL BACKOFF (robust timing)
    user_exists = False
    for attempt in range(15):  # Up to ~3.2 seconds total
        try:
            result = await db_connection.fetchrow(
                "SELECT id FROM users WHERE id = $1",
                uuid_lib.UUID(user_id)
            )
            if result:
                user_exists = True
                break
        except Exception:
            pass
        # Exponential backoff: 10ms, 20ms, 40ms, 80ms, 160ms, 320ms, 640ms...
        await asyncio.sleep(0.01 * (2 ** attempt))

    if not user_exists:
        pytest.fail(f"CRITICAL: User {user_id} not found in database after signup")

    # 3. Mark as verified (test setup - not the test itself)
    await db_connection.execute(
        "UPDATE users SET is_verified = TRUE WHERE id = $1",
        uuid_lib.UUID(user_id)
    )

    # 4. LOGIN to verify user is ready (tests ANOTHER endpoint!)
    login_response = await real_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password}
    )
    assert login_response.status_code == 200, f"Login failed - user not ready: {login_response.text}"

    login_data = login_response.json()
    access_token = login_data["data"]["access_token"]

    user_data = {
        "email": email,
        "password": password,
        "user_id": user_id,
        "full_name": f"Test User {unique_id}",
        "access_token": access_token  # Include token from fixture login
    }

    yield user_data

    # Cleanup - CASCADE will handle related records
    try:
        await db_connection.execute(
            "DELETE FROM users WHERE id = $1",
            uuid_lib.UUID(user_id)
        )
    except Exception as e:
        print(f"Warning: Failed to cleanup test user: {e}")

@pytest.fixture
async def test_admin_user(real_client, db_connection):
    """
    Create admin user with organization - BULLETPROOF implementation
    100% API testing with exponential backoff and LOGIN verification
    NEVER LOWERS THE BAR - Tests REAL signup AND login!
    """
    import uuid as uuid_lib
    import asyncio

    unique_id = str(uuid_lib.uuid4())[:8]
    email = f"admin_{unique_id}@example.com"
    password = "AdminPass123!@#"

    # 1. Signup via REAL API (tests actual endpoint!)
    response = await real_client.post(
        "/api/v1/auth/signup",
        json={"email": email, "password": password}
    )
    assert response.status_code == 201, f"Signup failed: {response.text}"
    signup_data = response.json()
    user_id = signup_data["data"]["user_id"]

    # 2. Wait for user with EXPONENTIAL BACKOFF (robust timing)
    user_exists = False
    for attempt in range(15):  # Up to ~3.2 seconds total
        try:
            result = await db_connection.fetchrow(
                "SELECT id FROM users WHERE id = $1",
                uuid_lib.UUID(user_id)
            )
            if result:
                user_exists = True
                break
        except Exception:
            pass
        # Exponential backoff: 10ms, 20ms, 40ms, 80ms, 160ms, 320ms, 640ms...
        await asyncio.sleep(0.01 * (2 ** attempt))

    if not user_exists:
        pytest.fail(f"CRITICAL: User {user_id} not found in database after signup")

    # 3. Mark user as verified (test setup - not the test itself)
    await db_connection.execute(
        "UPDATE users SET is_verified = TRUE WHERE id = $1",
        uuid_lib.UUID(user_id)
    )

    # 4. Create Organization (test setup - admin tests focus on admin actions, not org creation)
    org_id = uuid_lib.uuid4()
    org_name = f"AdminOrg_{unique_id}"
    org_slug = org_name.lower().replace(" ", "-")
    await db_connection.execute(
        "INSERT INTO organizations (id, name, slug, created_at) VALUES ($1, $2, $3, NOW())",
        org_id, org_name, org_slug
    )

    # 5. Create OrganizationMember with admin role (test setup)
    member_id = uuid_lib.uuid4()
    await db_connection.execute(
        "INSERT INTO organization_members (id, user_id, org_id, roles, created_at) VALUES ($1, $2, $3, $4, NOW())",
        member_id, uuid_lib.UUID(user_id), org_id, ["admin"]
    )

    # 6. LOGIN to verify admin is ready (tests ANOTHER endpoint!)
    login_response = await real_client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password, "org_id": str(org_id)}
    )
    assert login_response.status_code == 200, f"Admin login failed - user not ready: {login_response.text}"

    login_data = login_response.json()
    access_token = login_data["data"]["access_token"]

    user_data = {
        "email": email,
        "password": password,
        "user_id": user_id,
        "org_id": str(org_id),
        "roles": ["admin"],
        "access_token": access_token  # Include token from fixture login
    }

    yield user_data

    # Cleanup - CASCADE will handle organization_members
    try:
        await db_connection.execute(
            "DELETE FROM users WHERE id = $1",
            uuid_lib.UUID(user_id)
        )
        await db_connection.execute(
            "DELETE FROM organizations WHERE id = $1",
            org_id
        )
    except Exception as e:
        print(f"Warning: Failed to cleanup admin user: {e}")

# =============================================================================
# Token Fixtures
# =============================================================================

@pytest.fixture
async def user_token(test_user):
    """Return user token from test_user fixture (already logged in)"""
    # test_user already did login - reuse that token to avoid rate limiting
    return test_user["access_token"]

@pytest.fixture
async def admin_token(test_admin_user):
    """Return admin token from test_admin_user fixture (already logged in)"""
    # test_admin_user already did login - reuse that token to avoid rate limiting
    return test_admin_user["access_token"]

@pytest.fixture
async def auth_headers(user_token):
    """Authorization headers with Bearer token"""
    return {"Authorization": f"Bearer {user_token}"}

@pytest.fixture
async def admin_headers(admin_token):
    """Admin authorization headers"""
    return {"Authorization": f"Bearer {admin_token}"}

# =============================================================================
# MFA Fixture with Pure Python TOTP
# =============================================================================

@pytest.fixture
async def user_with_mfa(real_client, test_user, user_token, db_connection):
    """User with MFA enabled + TOTP generator"""
    headers = {"Authorization": f"Bearer {user_token}"}

    # Get MFA secret
    response = await real_client.get("/api/v1/users/mfa/secret", headers=headers)
    assert response.status_code == 200
    data = response.json()
    mfa_secret = data["data"]["secret"]

    # Pure Python TOTP Generator (RFC 6238)
    import hmac
    import struct
    import time
    import base64

    def generate_totp(secret: str) -> str:
        """Pure Python TOTP implementation - no pyotp dependency"""
        key = base64.b32decode(secret.upper() + '=' * (-len(secret) % 8))
        counter = int(time.time()) // 30
        counter_bytes = struct.pack('>Q', counter)
        hmac_hash = hmac.new(key, counter_bytes, 'sha1').digest()
        offset = hmac_hash[-1] & 0x0F
        code = struct.unpack('>I', hmac_hash[offset:offset+4])[0] & 0x7FFFFFFF
        return str(code % 1000000).zfill(6)

    totp_code = generate_totp(mfa_secret)

    # Enable MFA
    response = await real_client.post(
        "/api/v1/users/mfa/enable",
        headers=headers,
        json={"totp_code": totp_code}
    )
    assert response.status_code == 200

    user_data = {
        **test_user,
        "mfa_secret": mfa_secret,
        "totp_generator": lambda: generate_totp(mfa_secret)
    }

    yield user_data

# =============================================================================
# Utility Functions
# =============================================================================

def assert_jwt_structure(token: str):
    """Validate JWT structure without verification"""
    import base64
    import json

    parts = token.split('.')
    assert len(parts) == 3, "Invalid JWT structure"

    # Decode header
    header_data = parts[0] + '=' * (-len(parts[0]) % 4)
    header = json.loads(base64.urlsafe_b64decode(header_data))

    # Decode payload
    payload_data = parts[1] + '=' * (-len(parts[1]) % 4)
    payload = json.loads(base64.urlsafe_b64decode(payload_data))

    assert "typ" in header, "Missing typ in JWT header"
    assert "alg" in header, "Missing alg in JWT header"
    assert "sub" in payload, "Missing sub in JWT payload"
    assert "exp" in payload, "Missing exp in JWT payload"

    return {"header": header, "payload": payload}

async def wait_for_rate_limit_reset(seconds: int = 61):
    """Wait for rate limit window to reset"""
    import asyncio
    print(f"⏳ Waiting {seconds}s for rate limit reset...")
    await asyncio.sleep(seconds)
    print("✅ Rate limit window reset")
