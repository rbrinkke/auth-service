from fastapi import APIRouter, Depends, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.core.config import settings
from app.core.redis import redis_client
from app.core.security import decrypt_pii
from app.models import User
from app.schemas.auth import (
    APIResponse,
    EmailVerifyRequest,
    ForgotPasswordRequest,
    LogoutRequest,
    MFAVerify,
    PasswordResetConfirmRequest,
    PasswordResetVerifyRequest,
    RefreshRequest,
    ResendVerificationRequest,
    TokenRequest,
    TokenResponse,
    UserCreate,
    UserLogin,
)
from app.services.auth_service import AuthService
from app.services.user_service import UserService
from app.utils.rate_limiter import limiter

router = APIRouter()


# Helper dependency to get Redis client from pool
async def get_redis() -> Redis:
    return redis_client.get_client()


@router.post("/signup", response_model=APIResponse, status_code=status.HTTP_201_CREATED)
async def signup(
    request: Request,
    response: Response,
    user_in: UserCreate,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Register a new user account.
    """
    # Rate limit: 100 per minute per IP (dev-friendly)
    await limiter.limit(redis, request.client.host, "signup", 100, 60, response)

    service = UserService(db, redis)
    user = await service.create_user(user_in, request.client.host)

    # Auto-login after signup (Soft Onboarding)
    auth_service = AuthService(db, redis)
    token_data = await auth_service.finalize_login(user, request.client.host)

    return APIResponse(
        success=True,
        data={
            "message": "Account created.",
            "user_id": str(user.id),
            "email": decrypt_pii(user.email_encrypted),
            **token_data,
        },
    )


@router.post("/login", response_model=APIResponse)
async def login(
    request: Request,
    response: Response,
    user_in: UserLogin,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Authenticate user. Returns either tokens (200) or MFA requirement (200/202).
    """
    # Rate limit: 100 per minute per IP (dev-friendly)
    await limiter.limit(redis, request.client.host, "login", 100, 60, response)

    service = AuthService(db, redis)
    result = await service.authenticate_user(user_in, request.client.host)

    # If MFA required, result contains 'mfa_required': True
    if result.get("mfa_required"):
        # We can return 202 Accepted for MFA step
        return APIResponse(success=True, data=result)

    return APIResponse(success=True, data=result)


@router.post("/mfa/verify", response_model=APIResponse)
async def mfa_verify(
    request: Request,
    mfa_in: MFAVerify,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Verify MFA code and issue tokens.
    """
    service = AuthService(db, redis)
    # verify_mfa is still in AuthService as it issues tokens
    result = await service.verify_mfa(
        mfa_in.session_token, mfa_in.totp_code, request.client.host
    )
    return APIResponse(success=True, data=result)


@router.post("/refresh", response_model=APIResponse)
async def refresh_token(
    request: Request,
    response: Response,
    refresh_in: RefreshRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Rotate refresh token and issue new access token.
    """
    # Rate limit: 10 per 5 mins
    await limiter.limit(redis, request.client.host, "refresh", 10, 300, response)

    service = AuthService(db, redis)
    result = await service.refresh_token(refresh_in.refresh_token, request.client.host)
    return APIResponse(success=True, data=result)


@router.post("/logout", response_model=APIResponse)
async def logout(
    request: Request,
    logout_in: LogoutRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Revoke refresh token(s).
    """
    service = AuthService(db, redis)
    await service.logout(
        logout_in.refresh_token, logout_in.revoke_all, request.client.host
    )
    return APIResponse(success=True, data={"message": "Logged out successfully"})


@router.post("/forgot-password", response_model=APIResponse)
async def forgot_password(
    request: Request,
    response: Response,
    forgot_in: ForgotPasswordRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Initiate password recovery flow.
    """
    await limiter.limit(
        redis, request.client.host, "forgot_password", 3, 900, response
    )  # 3 requests per 15 mins
    service = AuthService(db, redis)
    await service.forgot_password(forgot_in.email, request.client.host)
    return APIResponse(
        success=True,
        data={
            "message": "If an account exists with this email, you will receive a password reset link."
        },
    )


# Email Verification Endpoints
@router.get("/verify/{token}", response_model=APIResponse)
async def verify_email_link(
    token: str,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Verify email address with UUID token (link method).
    Redirects to frontend with success/error query param.
    """
    from fastapi.responses import RedirectResponse

    try:
        service = UserService(db, redis)
        await service.verify_email_token(token)
        return RedirectResponse(url=f"{settings.FRONTEND_URL}/verified?success=true")
    except Exception:
        return RedirectResponse(url=f"{settings.FRONTEND_URL}/verified?error=expired")


@router.post("/verify-email", response_model=APIResponse)
async def verify_email(
    request: Request,
    response: Response,
    verify_in: EmailVerifyRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Verify email address with code (code method).
    """
    await limiter.limit(redis, request.client.host, "verify_email", 1000, 60, response)
    service = UserService(db, redis)
    await service.verify_email(verify_in.email, verify_in.code)
    return APIResponse(
        success=True,
        data={"message": "Email verified successfully. You can now login."},
    )


@router.post("/resend-verification", response_model=APIResponse)
async def resend_verification(
    request: Request,
    response: Response,
    resend_in: ResendVerificationRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Resend email verification code.
    """
    await limiter.limit(
        redis, request.client.host, "resend_verification", 3, 900, response
    )
    service = UserService(db, redis)
    await service.resend_verification(resend_in.email)
    return APIResponse(
        success=True,
        data={
            "message": "If an account exists with this email, a verification code has been sent."
        },
    )


# Password Reset Aliases (for test compatibility)
@router.post("/password-reset/request", response_model=APIResponse)
async def password_reset_request(
    request: Request,
    response: Response,
    forgot_in: ForgotPasswordRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Alias for /forgot-password - Initiate password recovery flow.
    """
    return await forgot_password(request, response, forgot_in, db, redis)


@router.post("/password-reset/verify", response_model=APIResponse)
async def password_reset_verify(
    request: Request,
    response: Response,
    verify_in: PasswordResetVerifyRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Verify password reset code validity.
    """
    await limiter.limit(
        redis, request.client.host, "password_reset_verify", 5, 900, response
    )
    service = AuthService(db, redis)
    await service.verify_reset_code(verify_in.email, verify_in.code)
    return APIResponse(
        success=True, data={"valid": True, "message": "Reset code is valid"}
    )


@router.post("/password-reset/confirm", response_model=APIResponse)
async def password_reset_confirm(
    request: Request,
    response: Response,
    confirm_in: PasswordResetConfirmRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Complete password reset with code (alternative to token-based reset).
    """
    await limiter.limit(
        redis, request.client.host, "password_reset_confirm", 5, 900, response
    )
    service = AuthService(db, redis)
    await service.reset_password_with_code(
        confirm_in.email, confirm_in.code, confirm_in.new_password, request.client.host
    )
    return APIResponse(
        success=True,
        data={"message": "Password reset successfully. You can now login."},
    )


# Logout All Sessions
@router.post("/logout/all", response_model=APIResponse)
async def logout_all(
    request: Request,
    current_user: User = Depends(deps.get_current_user),
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    Revoke all refresh tokens for current user.
    """
    service = AuthService(db, redis)
    await service.logout_all_sessions(current_user.id, request.client.host)
    return APIResponse(
        success=True, data={"message": "All sessions logged out successfully"}
    )


@router.post("/token", response_model=TokenResponse)
async def get_token(
    request: Request,
    response: Response,
    token_request: TokenRequest,
    db: AsyncSession = Depends(deps.get_db),
    redis: Redis = Depends(get_redis),
):
    """
    OAuth2 Client Credentials Flow for Service Accounts.
    """
    # Rate limit: 10 per minute (strict for M2M)
    await limiter.limit(redis, request.client.host, "token", 10, 60, response)

    service = AuthService(db, redis)
    return await service.authenticate_service_account(
        token_request.client_id, token_request.client_secret, token_request.scope
    )
