import uuid
from datetime import UTC, datetime, timedelta, timezone

import httpx
import pytest

from app.core.config import settings


@pytest.mark.asyncio
class TestAccountLockout:

    async def test_account_locks_after_max_attempts(
        self, real_client: httpx.AsyncClient, db_connection
    ):
        # Create a user manually
        user_id = uuid.uuid4()
        email = f"lockout_{user_id.hex[:8]}@example.com"
        password = "Password123!"

        await real_client.post(
            "/api/v1/auth/signup", json={"email": email, "password": password}
        )
        # Verify user manually
        await db_connection.execute(
            "UPDATE users SET is_verified = TRUE WHERE email_encrypted IS NOT NULL"
        )  # Simple hack or fetch ID.
        # Let's fetch ID to be safe
        row = await db_connection.fetchrow(
            "SELECT id FROM users ORDER BY created_at DESC LIMIT 1"
        )
        uid = row["id"]
        await db_connection.execute(
            "UPDATE users SET is_verified = TRUE WHERE id = $1", uid
        )

        # Try failing N times
        max_attempts = settings.SECURITY_MAX_LOGIN_ATTEMPTS

        for i in range(max_attempts + 1):  # +1 to trigger lock and verify response
            response = await real_client.post(
                "/api/v1/auth/login", json={"email": email, "password": "wrongpassword"}
            )
            if i < max_attempts:
                assert response.status_code == 401
            else:
                # The Nth attempt (or N+1 depending on implementation) might show "locked"
                # Typically, if count >= max, it locks.
                pass

        # Verify user is locked in DB
        row = await db_connection.fetchrow(
            "SELECT failed_login_attempts, locked_until FROM users WHERE id = $1", uid
        )
        assert row["failed_login_attempts"] >= max_attempts
        assert row["locked_until"] is not None
        # Asyncpg returns datetime aware if column is timestamptz
        assert row["locked_until"] > datetime.now(UTC)

    async def test_user_cannot_login_while_locked(
        self, real_client: httpx.AsyncClient, db_connection
    ):
        # Create and lock user
        email = f"locked_{uuid.uuid4().hex[:8]}@example.com"
        password = "Password123!"
        resp = await real_client.post(
            "/api/v1/auth/signup", json={"email": email, "password": password}
        )
        uid = uuid.UUID(resp.json()["data"]["user_id"])

        await db_connection.execute(
            "UPDATE users SET is_verified = TRUE WHERE id = $1", uid
        )

        # Lock user
        lock_time = datetime.now(UTC) + timedelta(minutes=30)
        await db_connection.execute(
            "UPDATE users SET locked_until = $1, failed_login_attempts = $2 WHERE id = $3",
            lock_time,
            settings.SECURITY_MAX_LOGIN_ATTEMPTS,
            uid,
        )

        # Try with CORRECT password
        response = await real_client.post(
            "/api/v1/auth/login", json={"email": email, "password": password}
        )

        assert response.status_code == 401  # AuthenticationError usually 401
        data = response.json()
        error_msg = (
            data.get("error", {}).get("message", "")
            if "error" in data
            else data.get("detail", "")
        )
        assert "locked" in error_msg.lower()

    async def test_correct_password_resets_counter(
        self, real_client: httpx.AsyncClient, db_connection
    ):
        email = f"reset_{uuid.uuid4().hex[:8]}@example.com"
        password = "Password123!"
        resp = await real_client.post(
            "/api/v1/auth/signup", json={"email": email, "password": password}
        )
        uid = uuid.UUID(resp.json()["data"]["user_id"])
        await db_connection.execute(
            "UPDATE users SET is_verified = TRUE WHERE id = $1", uid
        )

        # Fail once
        await real_client.post(
            "/api/v1/auth/login", json={"email": email, "password": "wrong"}
        )

        # Verify counter
        row = await db_connection.fetchrow(
            "SELECT failed_login_attempts FROM users WHERE id = $1", uid
        )
        assert row["failed_login_attempts"] == 1

        # Succeed
        resp = await real_client.post(
            "/api/v1/auth/login", json={"email": email, "password": password}
        )
        assert resp.status_code == 200

        # Verify reset
        row = await db_connection.fetchrow(
            "SELECT failed_login_attempts, locked_until FROM users WHERE id = $1", uid
        )
        assert row["failed_login_attempts"] == 0
        assert row["locked_until"] is None

    async def test_auto_unlock_after_duration(
        self, real_client: httpx.AsyncClient, db_connection
    ):
        email = f"auto_{uuid.uuid4().hex[:8]}@example.com"
        password = "Password123!"
        resp = await real_client.post(
            "/api/v1/auth/signup", json={"email": email, "password": password}
        )
        uid = uuid.UUID(resp.json()["data"]["user_id"])
        await db_connection.execute(
            "UPDATE users SET is_verified = TRUE WHERE id = $1", uid
        )

        # Lock user in the past
        past_time = datetime.now(UTC) - timedelta(minutes=1)
        await db_connection.execute(
            "UPDATE users SET locked_until = $1, failed_login_attempts = $2 WHERE id = $3",
            past_time,
            settings.SECURITY_MAX_LOGIN_ATTEMPTS,
            uid,
        )

        # Try with correct password
        resp = await real_client.post(
            "/api/v1/auth/login", json={"email": email, "password": password}
        )
        assert resp.status_code == 200
        assert "access_token" in resp.json()["data"]

        # Verify reset
        row = await db_connection.fetchrow(
            "SELECT failed_login_attempts, locked_until FROM users WHERE id = $1", uid
        )
        assert row["failed_login_attempts"] == 0
        assert row["locked_until"] is None
