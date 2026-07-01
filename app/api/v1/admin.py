from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.security import decrypt_pii
from app.models import AuditLog, Organization, User
from app.schemas.auth import APIResponse, AuditLogRead, OrganizationCreate
from app.services.audit_service import log_audit_event

router = APIRouter()


@router.get("/users", response_model=APIResponse)
async def list_users(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.require_role("admin")),
):
    """
    List users with pagination.
    """
    stmt = select(User).limit(limit).offset(offset)
    result = await db.execute(stmt)
    users = result.scalars().all()

    # Manually map to UserRead to avoid validation issues with SQLAlchemy models
    user_data = []
    for u in users:
        # Decrypt email for admin view (with graceful error handling for key rotation)
        try:
            plain_email = decrypt_pii(u.email_encrypted)
        except Exception as e:
            # Encryption key mismatch (e.g., key rotation, old data)
            # Return placeholder to prevent endpoint failure
            plain_email = f"[encrypted-email-{str(u.id)[:8]}]"
            # Log for monitoring (production should alert on this)
            import logging

            logger = logging.getLogger(__name__)
            logger.warning(
                f"Failed to decrypt email for user {u.id}: {type(e).__name__}"
            )

        user_data.append(
            {
                "id": str(u.id),
                "email": plain_email,
                "is_verified": u.is_verified,
                "mfa_enabled": u.mfa_enabled,
                "created_at": u.created_at,
                "updated_at": u.updated_at,
            }
        )

    return APIResponse(success=True, data=user_data)


@router.post("/users/{user_id}/ban", response_model=APIResponse)
async def ban_user(
    user_id: UUID,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.require_role("admin")),
):
    """
    Ban a user (set is_banned = True).
    """
    if user_id == current_user.id:
        raise HTTPException(status_code=403, detail="Admin cannot ban themselves")

    stmt = select(User).where(User.id == user_id)
    result = await db.execute(stmt)
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.is_banned = True

    await log_audit_event(
        db,
        "user_banned",
        current_user.id,
        "admin_action",
        True,
        {"target_user_id": str(user_id)},
    )
    await db.commit()

    return APIResponse(
        success=True, data={"message": "User banned", "user_id": str(user_id)}
    )


@router.post("/users/{user_id}/unban", response_model=APIResponse)
async def unban_user(
    user_id: UUID,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.require_role("admin")),
):
    """
    Unban a user (set is_banned = False).
    """
    stmt = select(User).where(User.id == user_id)
    result = await db.execute(stmt)
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.is_banned = False
    await log_audit_event(
        db,
        "user_unbanned",
        current_user.id,
        "admin_action",
        True,
        {"target_user_id": str(user_id)},
    )
    await db.commit()

    return APIResponse(
        success=True, data={"message": "User unbanned", "user_id": str(user_id)}
    )


@router.get("/audit-logs", response_model=APIResponse)
async def get_audit_logs(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user_id: UUID | None = None,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.require_role("admin")),
):
    """
    Fetch audit logs.
    """
    stmt = (
        select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(limit).offset(offset)
    )

    if user_id:
        stmt = stmt.where(AuditLog.user_id == user_id)

    result = await db.execute(stmt)
    logs = result.scalars().all()

    log_data = [AuditLogRead.model_validate(log) for log in logs]

    return APIResponse(success=True, data=log_data)


@router.post(
    "/organizations", response_model=APIResponse, status_code=status.HTTP_201_CREATED
)
async def create_organization(
    org_in: OrganizationCreate,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.require_role("admin")),
):
    """
    Create new organization.
    """
    slug = org_in.name.lower().strip().replace(" ", "-")

    # Check duplicate
    stmt = select(Organization).where(Organization.slug == slug)
    result = await db.execute(stmt)
    if result.scalar_one_or_none():
        raise HTTPException(status_code=400, detail="Organization already exists")

    org = Organization(name=org_in.name.strip(), slug=slug)
    db.add(org)
    await db.commit()
    await db.refresh(org)

    await log_audit_event(
        db,
        "org_created",
        current_user.id,
        "admin_action",
        True,
        {"org_id": str(org.id), "name": org.name},
    )

    return APIResponse(
        success=True, data={"id": str(org.id), "name": org.name, "slug": org.slug}
    )
