import pytest
import httpx
import uuid
from typing import Dict

@pytest.mark.asyncio
async def test_jwks(real_client: httpx.AsyncClient):
    response = await real_client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    data = response.json()
    assert "keys" in data
    assert len(data["keys"]) > 0
    assert data["keys"][0]["kty"] == "RSA"
    assert data["keys"][0]["alg"] == "RS256"

@pytest.mark.asyncio
async def test_signup_login_flow(real_client: httpx.AsyncClient, db_connection):
    import asyncio

    # Signup
    unique_id = uuid.uuid4().hex[:8]
    email = f"flow_{unique_id}@example.com"
    signup_data = {
        "email": email,
        "password": "StrongPassword123!"
    }
    response = await real_client.post("/api/v1/auth/signup", json=signup_data)
    assert response.status_code == 201, f"Signup failed: {response.text}"
    resp_json = response.json()
    assert resp_json["success"] is True
    data = resp_json["data"]
    user_id = data["user_id"]
    
    # Soft Onboarding: Verify tokens are returned immediately
    assert "access_token" in data, "Signup should return access_token (Auto-login)"
    assert "refresh_token" in data, "Signup should return refresh_token"

    # Wait for user (500ms for async commit + email send)
    await asyncio.sleep(0.5)

    result = await db_connection.fetchrow(
        "SELECT id FROM users WHERE id = $1",
        uuid.UUID(user_id)
    )
    assert result is not None, f"User {user_id} not found after signup"

    # Manually verify user in DB (simulating email verification)
    await db_connection.execute(
        "UPDATE users SET is_verified = TRUE WHERE id = $1",
        uuid.UUID(user_id)
    )

    # Login
    login_data = {
        "email": email,
        "password": "StrongPassword123!"
    }
    response = await real_client.post("/api/v1/auth/login", json=login_data)
    assert response.status_code == 200
    data = response.json()["data"]
    assert "access_token" in data
    assert "refresh_token" in data

    access_token = data["access_token"]
    refresh_token = data["refresh_token"]

    # Refresh
    refresh_data = {"refresh_token": refresh_token}
    response = await real_client.post("/api/v1/auth/refresh", json=refresh_data)
    assert response.status_code == 200
    new_data = response.json()["data"]
    assert new_data["access_token"] != access_token
    assert new_data["refresh_token"] != refresh_token

    # Logout
    logout_data = {"refresh_token": new_data["refresh_token"], "revoke_all": False}
    response = await real_client.post("/api/v1/auth/logout", json=logout_data)
    assert response.status_code == 200

@pytest.mark.asyncio
async def test_login_invalid_password(real_client: httpx.AsyncClient, db_connection):
    import asyncio

    # Signup
    unique_id = uuid.uuid4().hex[:8]
    email = f"wrong_{unique_id}@example.com"
    signup_data = {
        "email": email,
        "password": "StrongPassword123!"
    }
    response = await real_client.post("/api/v1/auth/signup", json=signup_data)
    assert response.status_code == 201, f"Signup failed: {response.text}"
    user_id = response.json()["data"]["user_id"]

    # Wait for user (100ms)
    await asyncio.sleep(0.1)

    result = await db_connection.fetchrow(
        "SELECT id FROM users WHERE id = $1",
        uuid.UUID(user_id)
    )
    assert result is not None, f"User {user_id} not found after signup"

    # Login Wrong Pass
    login_data = {
        "email": email,
        "password": "WrongPassword123!"
    }
    response = await real_client.post("/api/v1/auth/login", json=login_data)
    assert response.status_code == 401
    # Check error code or message
    data = response.json()
    error = data.get("error", {})
    detail = data.get("detail", "")
    
    # API might return detail string or error object depending on exception handler
    if isinstance(detail, str) and detail:
        assert "invalid" in detail.lower()
    elif error:
        assert error.get("code") == "InvalidCredentialsError" or "invalid" in error.get("message", "").lower()

@pytest.mark.asyncio
async def test_rate_limit(real_client: httpx.AsyncClient, db_connection):
    """
    Test rate limiting on login endpoint
    Redis is CLEANED before this test by cleanup_redis fixture
    """
    import asyncio

    # Create user via signup
    unique_id = uuid.uuid4().hex[:8]
    email = f"rate_{unique_id}@example.com"
    password = "Password123!"
    signup_data = {
        "email": email,
        "password": password
    }

    response = await real_client.post("/api/v1/auth/signup", json=signup_data)
    assert response.status_code == 201, f"Signup failed: {response.text}"
    user_id = response.json()["data"]["user_id"]

    # Wait for user (100ms)
    await asyncio.sleep(0.1)

    result = await db_connection.fetchrow(
        "SELECT id FROM users WHERE id = $1",
        uuid.UUID(user_id)
    )
    assert result is not None, f"User {user_id} not found after signup"

    # Mark as verified
    await db_connection.execute(
        "UPDATE users SET is_verified = TRUE WHERE id = $1",
        uuid.UUID(user_id)
    )

    # Test: Login attempts should work within limit
    # Assuming rate limit is ~5/minute for login
    login_data = {"email": email, "password": password}

    # First few attempts should succeed (within rate limit)
    for i in range(3):
        response = await real_client.post("/api/v1/auth/login", json=login_data)
        assert response.status_code == 200, f"Login {i+1} failed: {response.text}"