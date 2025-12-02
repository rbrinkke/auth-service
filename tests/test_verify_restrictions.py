import pytest
import httpx
import uuid
import os

@pytest.mark.asyncio
async def test_signup_with_organization_name_is_ignored(real_client: httpx.AsyncClient, db_connection):
    """
    Verification Test 1:
    Confirm that sending 'organization_name' (the old way) does NOT create an organization.
    The user should instead be assigned to the Default org.
    """
    unique_id = uuid.uuid4().hex[:8]
    email = f"restrict_org_{unique_id}@example.com"
    org_name_attempt = f"ShouldNotCreate_{unique_id}"
    
    # Attempt to send extra field
    signup_data = {
        "email": email,
        "password": "StrongPassword123!",
        "organization_name": org_name_attempt  # This field is removed from schema
    }
    
    response = await real_client.post("/api/v1/auth/signup", json=signup_data)
    
    # It should succeed (201) because extra fields are ignored by default in Pydantic v2
    assert response.status_code == 201
    user_id = response.json()["data"]["user_id"]
    
    # VERIFY: No organization with that name exists
    org_exists = await db_connection.fetchrow(
        "SELECT id FROM organizations WHERE name = $1",
        org_name_attempt
    )
    assert org_exists is None, f"SECURITY FAIL: Organization '{org_name_attempt}' was created!"
    
    # VERIFY: User is linked to DEFAULT org
    user = await db_connection.fetchrow(
        "SELECT default_org_id FROM users WHERE id = $1",
        uuid.UUID(user_id)
    )
    
    # Get ID from Env
    DEFAULT_ORG_ID = os.getenv("SYSTEM_DEFAULT_ORG_ID")
    assert str(user["default_org_id"]) == DEFAULT_ORG_ID, "User was not assigned to System Default Org"


@pytest.mark.asyncio
async def test_signup_with_non_existent_organization_fails(real_client: httpx.AsyncClient):
    """
    Verification Test 2:
    Confirm that sending a random 'organization_id' fails.
    Users cannot link themselves to phantom orgs.
    """
    unique_id = uuid.uuid4().hex[:8]
    email = f"fake_org_{unique_id}@example.com"
    fake_org_id = str(uuid.uuid4())
    
    signup_data = {
        "email": email,
        "password": "StrongPassword123!",
        "organization_id": fake_org_id
    }
    
    response = await real_client.post("/api/v1/auth/signup", json=signup_data)
    
    # Should return 404 per exception handler
    assert response.status_code == 404
    error_data = response.json()
    assert error_data["error"]["code"] == "OrganizationNotFoundError"
    assert "not found" in error_data["error"]["message"].lower()


@pytest.mark.asyncio
async def test_signup_with_existing_specific_org(real_client: httpx.AsyncClient, db_connection):
    """
    Verification Test 3:
    Confirm that a user CAN be linked to a SPECIFIC EXISTING organization
    if they provide the valid ID.
    """
    # Cleanup: Remove any existing "other-corp" organization from previous test runs
    await db_connection.execute(
        "DELETE FROM organizations WHERE slug = $1",
        "other-corp"
    )

    # 1. Create a specific "Other Corp" organization via SQL (Simulating an existing customer org)
    other_org_id = uuid.uuid4()
    await db_connection.execute(
        "INSERT INTO organizations (id, name, slug, created_at) VALUES ($1, $2, $3, NOW())",
        other_org_id, "Other Corp", "other-corp"
    )

    unique_id = uuid.uuid4().hex[:8]
    email = f"specific_org_{unique_id}@example.com"

    # 2. Signup with that specific ID
    signup_data = {
        "email": email,
        "password": "StrongPassword123!",
        "organization_id": str(other_org_id)
    }

    response = await real_client.post("/api/v1/auth/signup", json=signup_data)
    assert response.status_code == 201
    user_id = response.json()["data"]["user_id"]

    # 3. VERIFY: User is linked to Other Corp, NOT Default
    user = await db_connection.fetchrow(
        "SELECT default_org_id FROM users WHERE id = $1",
        uuid.UUID(user_id)
    )

    assert str(user["default_org_id"]) == str(other_org_id)
    assert str(user["default_org_id"]) != os.getenv("SYSTEM_DEFAULT_ORG_ID")

    # Cleanup: Remove test organization after test
    await db_connection.execute(
        "DELETE FROM organizations WHERE id = $1",
        other_org_id
    )
