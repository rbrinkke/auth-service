import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Dict

import httpx
import pytest


@pytest.mark.asyncio
class TestAuthServiceCoverageIntegration:

    async def test_authenticate_user_account_locked(
        self, real_client: httpx.AsyncClient, test_user: dict[str, str], db_connection
    ):
        """Test login behavior when account is locked."""
        # Manually lock the account for 1 day to avoid timezone ambiguity
        lock_time = datetime.now(UTC) + timedelta(days=1)
        await db_connection.execute(
            "UPDATE users SET locked_until = $1, failed_login_attempts = 5 WHERE id = $2",
            lock_time.replace(tzinfo=None),  # Send naive UTC time if DB expects naive
            uuid.UUID(test_user["user_id"]),
        )

        response = await real_client.post(
            "/api/v1/auth/login",
            json={"email": test_user["email"], "password": test_user["password"]},
        )

        assert response.status_code == 401
        resp_json = response.json()
        assert (
            "locked" in resp_json.get("error", {}).get("message", "").lower()
            or "locked" in resp_json.get("detail", "").lower()
        )

    async def test_authenticate_user_not_verified(
        self, real_client: httpx.AsyncClient, test_user: dict[str, str], db_connection
    ):
        """Test login behavior when account is not verified and trial period expired."""
        from datetime import datetime, timedelta

        # Manually unverify AND set created_at to 25 hours ago (past the 24h grace period)
        past_datetime = datetime.now(UTC) - timedelta(hours=25)
        await db_connection.execute(
            "UPDATE users SET is_verified = FALSE, created_at = $1 WHERE id = $2",
            past_datetime,
            uuid.UUID(test_user["user_id"]),
        )

        response = await real_client.post(
            "/api/v1/auth/login",
            json={"email": test_user["email"], "password": test_user["password"]},
        )

        assert response.status_code == 401
        resp_json = response.json()
        error_msg = (
            resp_json.get("error", {}).get("message", "")
            if "error" in resp_json
            else resp_json.get("detail", "")
        )
        assert (
            "verified" in error_msg.lower()
            or "trial" in error_msg.lower()
            or "expired" in error_msg.lower()
        )

    async def test_refresh_token_revoked(
        self, real_client: httpx.AsyncClient, test_user: dict[str, str], db_connection
    ):
        """Test refresh token behavior when token is manually revoked."""
        # Login to get tokens
        login_resp = await real_client.post(
            "/api/v1/auth/login",
            json={"email": test_user["email"], "password": test_user["password"]},
        )
        tokens = login_resp.json()["data"]
        refresh_token = tokens["refresh_token"]

        # Manually revoke all tokens for user (simulate revocation)
        await db_connection.execute(
            "UPDATE refresh_tokens SET revoked = TRUE WHERE user_id = $1",
            uuid.UUID(test_user["user_id"]),
        )

        # Try refresh
        response = await real_client.post(
            "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
        )

        assert response.status_code == 401
        resp_json = response.json()
        error_msg = (
            resp_json.get("error", {}).get("message", "")
            if "error" in resp_json
            else resp_json.get("detail", "")
        )
        assert (
            "invalid" in error_msg.lower()
            or "expired" in error_msg.lower()
            or "reused" in error_msg.lower()
        )

    async def test_forgot_password_user_not_found(self, real_client: httpx.AsyncClient):
        """Test forgot password with non-existent email."""
        response = await real_client.post(
            "/api/v1/auth/password-reset/request", json={"email": "nobody@example.com"}
        )
        # Should return 200 OK to prevent enumeration
        assert response.status_code == 200
        assert response.json()["success"] is True

    async def test_create_user_email_exists(
        self, real_client: httpx.AsyncClient, test_user: dict[str, str]
    ):
        """Test signup with existing email."""
        response = await real_client.post(
            "/api/v1/auth/signup",
            json={
                "email": test_user["email"],
                "password": "NewPassword123!",
                "organization_name": "New Org",
            },
        )
        assert response.status_code == 409
        resp_json = response.json()
        error_msg = (
            resp_json.get("error", {}).get("message", "")
            if "error" in resp_json
            else resp_json.get("detail", "")
        )
        assert "already registered" in error_msg.lower()

    async def test_verify_email_invalid_code(
        self, real_client: httpx.AsyncClient, test_user: dict[str, str]
    ):
        """Test email verification with invalid code."""
        # Create a new unverified user for this test
        new_email = f"unverified_{uuid.uuid4().hex[:8]}@example.com"
        signup = await real_client.post(
            "/api/v1/auth/signup",
            json={
                "email": new_email,
                "password": "Password123!",
                "full_name": "Unverified",
            },
        )
        assert signup.status_code == 201

        # Try verify with wrong code
        verify = await real_client.post(
            "/api/v1/auth/verify-email", json={"email": new_email, "code": "000000"}
        )
        assert verify.status_code == 400
        resp_json = verify.json()
        error_msg = (
            resp_json.get("error", {}).get("message", "")
            if "error" in resp_json
            else resp_json.get("detail", "")
        )
        assert "invalid" in error_msg.lower()

    async def test_resend_verification_already_verified(
        self, real_client: httpx.AsyncClient, test_user: dict[str, str]
    ):
        """Test resend verification for already verified user."""
        # The endpoint might consume this silently (200 OK) but not send email.
        # Or it might return 400. Code says "if user.is_verified: return" -> returns None -> implicitly 200 OK with null body?
        # Let's check schemas/endpoint.

        response = await real_client.post(
            "/api/v1/auth/resend-verification", json={"email": test_user["email"]}
        )
        assert response.status_code == 200
        assert response.json()["success"] is True
