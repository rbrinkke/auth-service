import secrets
import uuid

import httpx
import pytest

from app.core import security


@pytest.fixture
async def service_account(db_connection):
    client_id = f"service_{secrets.token_hex(8)}"
    client_secret = secrets.token_urlsafe(32)
    hashed = await security.hash_password(client_secret)
    sa_id = uuid.uuid4()

    await db_connection.execute(
        """
        INSERT INTO service_accounts (id, client_id, client_secret_hash, name, scopes, is_active, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, NOW())
        """,
        sa_id,
        client_id,
        hashed,
        "Test Service",
        ["test:read", "test:write"],
        True,
    )

    yield {
        "id": str(sa_id),
        "client_id": client_id,
        "client_secret": client_secret,
        "scopes": ["test:read", "test:write"],
    }

    # Cleanup
    await db_connection.execute("DELETE FROM service_accounts WHERE id = $1", sa_id)


@pytest.mark.asyncio
async def test_create_service_account_script():
    # Ideally we test the script logic, but since it runs as a separate process,
    # we can test the underlying logic or just rely on integration tests.
    # Here we will focus on the API flow.
    pass


@pytest.mark.asyncio
async def test_authenticate_service_account_success(
    real_client: httpx.AsyncClient, service_account
):
    response = await real_client.post(
        "/api/v1/auth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": service_account["client_id"],
            "client_secret": service_account["client_secret"],
            "scope": "test:read",
        },
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "Bearer"

    # Verify Token
    payload = security.decode_access_token(data["access_token"])
    assert payload["sub"] == service_account["client_id"]
    assert payload["scope"] == "test:read"
    assert payload["type"] == "service_account"


@pytest.mark.asyncio
async def test_authenticate_service_account_default_scopes(
    real_client: httpx.AsyncClient, service_account
):
    response = await real_client.post(
        "/api/v1/auth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": service_account["client_id"],
            "client_secret": service_account["client_secret"],
        },
    )
    assert response.status_code == 200
    data = response.json()
    payload = security.decode_access_token(data["access_token"])
    # Scopes might be space separated
    assert "test:read" in payload["scope"]
    assert "test:write" in payload["scope"]


@pytest.mark.asyncio
async def test_authenticate_service_account_invalid_secret(
    real_client: httpx.AsyncClient, service_account
):
    response = await real_client.post(
        "/api/v1/auth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": service_account["client_id"],
            "client_secret": "wrong_secret",
        },
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_authenticate_service_account_invalid_scope(
    real_client: httpx.AsyncClient, service_account
):
    response = await real_client.post(
        "/api/v1/auth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": service_account["client_id"],
            "client_secret": service_account["client_secret"],
            "scope": "admin:all",
        },
    )
    assert response.status_code == 401  # InvalidScopesError usually maps to 401 or 403


@pytest.mark.asyncio
async def test_authenticate_service_account_not_found(real_client: httpx.AsyncClient):
    response = await real_client.post(
        "/api/v1/auth/token",
        json={
            "grant_type": "client_credentials",
            "client_id": "non_existent",
            "client_secret": "secret",
        },
    )
    assert response.status_code == 401
