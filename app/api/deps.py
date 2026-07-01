from collections.abc import AsyncGenerator
from datetime import UTC

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import InvalidTokenError
from app.core.security import decode_access_token
from app.db.session import AsyncSessionLocal
from app.models import User

# Security scheme for Bearer token extraction
security_scheme = HTTPBearer()


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    Dependency to provide an async database session.
    Yields an AsyncSession and ensures it is closed after use.
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """
    Dependency to get the current authenticated user.

    Steps:
    1. Extract JWT from Bearer header.
    2. Decode and validate the token signature (RS256).
    3. Verify user exists in the database.
    4. Verify user is email-verified.

    Raises:
        HTTPException(401): If token is invalid or user not found.
        HTTPException(403): If user is not verified.
    """
    token = credentials.credentials
    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")

        if not user_id:
            raise InvalidTokenError("Token missing subject claim")

        # Verify user exists in DB
        stmt = select(User).where(User.id == user_id)
        result = await db.execute(stmt)
        user = result.scalar_one_or_none()

        if not user:
            raise InvalidTokenError("User no longer exists")

        # Email verification check with soft onboarding support
        if not user.is_verified:
            if settings.SOFT_ONBOARDING_ENABLED:
                # Allow unverified users during grace period
                from datetime import datetime, timedelta

                now = datetime.now(UTC)
                created_at = user.created_at
                if created_at.tzinfo is None:
                    created_at = created_at.replace(tzinfo=UTC)

                account_age = now - created_at

                if account_age > timedelta(hours=settings.SOFT_ONBOARDING_HOURS):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Email verification required - grace period expired",
                    )
                # Within grace period - allow access
            else:
                # Soft onboarding disabled - strict verification required
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Email verification required",
                )

        # Store user in request state for potential logging usage
        request.state.user = user
        # Store claims in request state for RBAC
        request.state.claims = payload
        return user

    except HTTPException:
        # Re-raise HTTP exceptions (like our 403 above)
        raise
    except Exception as e:
        # Catch all security/validation errors and return generic 401
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from e


def require_role(role: str):
    """
    Dependency factory to enforce role requirements.
    Checks if the user has the required role in the current organization context.
    """

    async def role_checker(
        request: Request, current_user: User = Depends(get_current_user)
    ) -> User:
        claims = getattr(request.state, "claims", {})
        roles = claims.get("roles", [])

        if role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required role: {role}",
            )
        return current_user

    return role_checker
