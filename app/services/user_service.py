import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import security
from app.core.config import settings
from app.core.exceptions import (
    EmailAlreadyExistsError,
    InvalidVerificationCodeError,
    OrganizationNotFoundError,
    UserNotFoundError,
)
from app.core.metrics import EmailVerificationMetrics, SignupMetrics
from app.db.activity_session import AsyncActivitySessionLocal
from app.models import EmailVerificationCode, Organization, OrganizationMember, User
from app.schemas.auth import UserCreate
from app.services.audit_service import log_audit_event
from app.services.email import get_email_provider

logger = logging.getLogger(__name__)


class UserService:
    def __init__(self, db: AsyncSession, redis: Redis):
        self.db = db
        self.redis = redis
        self.email_service = get_email_provider()

    async def _create_activity_profile(self, user_id: uuid.UUID, org_id: uuid.UUID):
        """
        Helper to create user profile in activitydb.
        """
        print(
            f"DEBUG: Starting _create_activity_profile for {user_id} org {org_id}",
            flush=True,
        )
        try:
            async with AsyncActivitySessionLocal() as activity_session:
                print("DEBUG: Session created", flush=True)
                insert_stmt = text(
                    "INSERT INTO activity.users (user_id, org_id) VALUES (:user_id, :org_id) ON CONFLICT (user_id) DO NOTHING;"
                )
                await activity_session.execute(
                    insert_stmt, {"user_id": user_id, "org_id": org_id}
                )
                await activity_session.commit()
                print(f"DEBUG: Committed activity profile for {user_id}", flush=True)
                logger.info(
                    f"Successfully created activity profile for user_id: {user_id}"
                )
        except Exception as e:
            print(f"DEBUG: Exception in _create_activity_profile: {e}", flush=True)
            logger.error(
                f"Failed to create activity profile for user_id: {user_id}. Error: {e}",
                exc_info=True,
            )

    async def create_user(self, user_in: UserCreate, ip_address: str) -> User:
        print(f"DEBUG: create_user called for {user_in.email}", flush=True)
        # Check email using blind index
        email_blind_index = security.generate_blind_index(user_in.email)

        stmt = select(User).where(User.email_blind_index == email_blind_index)
        result = await self.db.execute(stmt)
        if result.scalar_one_or_none():
            SignupMetrics.failure("email_exists")
            await log_audit_event(
                self.db,
                "signup_failed",
                None,
                ip_address,
                False,
                {"reason": "email_exists"},
            )
            await self.db.commit()
            raise EmailAlreadyExistsError("Email already registered")

        # Determine Organization
        target_org_id = None
        if user_in.organization_id:
            # Verify provided Org exists
            stmt = select(Organization).where(
                Organization.id == user_in.organization_id
            )
            result = await self.db.execute(stmt)
            if not result.scalar_one_or_none():
                SignupMetrics.failure("org_not_found")
                raise OrganizationNotFoundError("Organization not found")
            target_org_id = user_in.organization_id
        else:
            # Use System Default
            # Ensure SYSTEM_DEFAULT_ORG_ID is a UUID object if it's a string in settings
            try:
                target_org_id = uuid.UUID(str(settings.SYSTEM_DEFAULT_ORG_ID))
            except ValueError as e:
                # Fallback or error if setting is invalid.
                # Ideally this is caught at startup, but here we might raise 500
                logger.error("Invalid SYSTEM_DEFAULT_ORG_ID configuration")
                raise OrganizationNotFoundError(
                    "Default organization configuration error"
                ) from e

            # Verify Default Org Exists (Optional but safer)
            stmt = select(Organization).where(Organization.id == target_org_id)
            result = await self.db.execute(stmt)
            if not result.scalar_one_or_none():
                logger.error(
                    f"System default organization {target_org_id} not found in DB"
                )
                raise OrganizationNotFoundError("Default organization not found")

        # Hash password
        hashed_password = await security.hash_password(user_in.password)

        # Encrypt email
        email_encrypted = security.encrypt_pii(user_in.email)

        # Create User
        user = User(
            email_encrypted=email_encrypted,
            email_blind_index=email_blind_index,
            password_hash=hashed_password,
            is_verified=False,
            mfa_secret=security.encrypt_mfa_secret(security.generate_totp_secret()),
            default_org_id=target_org_id,
        )
        self.db.add(user)
        await self.db.flush()

        # Add to Organization
        member = OrganizationMember(
            user_id=user.id, org_id=target_org_id, roles=["member"]
        )
        self.db.add(member)

        # Create activity profile immediately for soft onboarding
        await self._create_activity_profile(user.id, target_org_id)

        SignupMetrics.success()
        await log_audit_event(self.db, "signup_success", user.id, ip_address, True)

        # Generate and send verification email
        if settings.VERIFICATION_METHOD == "code":
            # 6-digit code method
            verification_code = secrets.randbelow(1000000)
            code_str = f"{verification_code:06d}"
            expires_at = datetime.now(UTC) + timedelta(
                minutes=settings.VERIFICATION_CODE_EXPIRY_MINUTES
            )

            verification_entry = EmailVerificationCode(
                user_id=user.id, code=code_str, token=None, expires_at=expires_at
            )
            self.db.add(verification_entry)
            await self.email_service.send_verification_email(user_in.email, code_str)
            EmailVerificationMetrics.sent("code")
        else:
            # UUID token link method
            token = uuid.uuid4()
            expires_at = datetime.now(UTC) + timedelta(
                hours=settings.SOFT_ONBOARDING_HOURS
            )

            verification_entry = EmailVerificationCode(
                user_id=user.id, code=None, token=token, expires_at=expires_at
            )
            self.db.add(verification_entry)
            await self.email_service.send_verification_email(user_in.email, str(token))
            EmailVerificationMetrics.sent("link")

        await self.db.commit()
        await self.db.refresh(user)
        return user

    async def verify_email(self, email: str, code: str):
        """
        Verify email address with verification code.
        """
        # Find user first using blind index
        email_blind_index = security.generate_blind_index(email)
        stmt = select(User).where(User.email_blind_index == email_blind_index)
        result = await self.db.execute(stmt)
        user = result.scalar_one_or_none()

        if not user:
            raise UserNotFoundError("User not found")

        # Check DB for code
        stmt = select(EmailVerificationCode).where(
            EmailVerificationCode.user_id == user.id,
            EmailVerificationCode.code == code,
            EmailVerificationCode.expires_at > datetime.now(UTC),
        )
        result = await self.db.execute(stmt)
        verification_entry = result.scalar_one_or_none()

        if not verification_entry:
            EmailVerificationMetrics.verification_failed("code", "invalid")
            raise InvalidVerificationCodeError("Invalid or expired verification code")

        # Mark as verified
        EmailVerificationMetrics.verified("code")
        user.is_verified = True

        # Delete all verification codes for this user
        stmt = delete(EmailVerificationCode).where(
            EmailVerificationCode.user_id == user.id
        )
        await self.db.execute(stmt)

        await self.db.commit()

        await log_audit_event(self.db, "email_verified", user.id, "system", True)

        # Attempt to create user profile in activitydb
        try:
            async with AsyncActivitySessionLocal() as activity_session:
                insert_stmt = text(
                    "INSERT INTO activity.users (user_id, org_id) VALUES (:user_id, :org_id) ON CONFLICT (user_id) DO NOTHING;"
                )
                await activity_session.execute(
                    insert_stmt, {"user_id": user.id, "org_id": user.default_org_id}
                )
                await activity_session.commit()
                logger.info(
                    f"Successfully created activity profile for user_id: {user.id}"
                )
        except Exception as e:
            logger.error(
                f"Failed to create activity profile for user_id: {user.id}. Error: {e}",
                exc_info=True,
            )

    async def verify_email_token(self, token: str):
        """
        Verify email address with UUID token (link method).
        """
        # Find verification entry by token
        stmt = select(EmailVerificationCode).where(
            EmailVerificationCode.token == UUID(token),
            EmailVerificationCode.expires_at > datetime.now(UTC),
        )
        result = await self.db.execute(stmt)
        verification_entry = result.scalar_one_or_none()

        if not verification_entry:
            EmailVerificationMetrics.verification_failed("link", "invalid")
            raise InvalidVerificationCodeError("Invalid or expired verification token")

        # Get user
        stmt = select(User).where(User.id == verification_entry.user_id)
        result = await self.db.execute(stmt)
        user = result.scalar_one_or_none()

        if not user:
            raise UserNotFoundError("User not found")

        # Mark as verified
        EmailVerificationMetrics.verified("link")
        user.is_verified = True

        # Delete all verification codes for this user
        stmt = delete(EmailVerificationCode).where(
            EmailVerificationCode.user_id == user.id
        )
        await self.db.execute(stmt)

        await self.db.commit()

        await log_audit_event(self.db, "email_verified", user.id, "system", True)

        # Attempt to create user profile in activitydb
        try:
            async with AsyncActivitySessionLocal() as activity_session:
                insert_stmt = text(
                    "INSERT INTO activity.users (user_id, org_id) VALUES (:user_id, :org_id) ON CONFLICT (user_id) DO NOTHING;"
                )
                await activity_session.execute(
                    insert_stmt, {"user_id": user.id, "org_id": user.default_org_id}
                )
                await activity_session.commit()
                logger.info(
                    f"Successfully created activity profile for user_id: {user.id}"
                )
        except Exception as e:
            logger.error(
                f"Failed to create activity profile for user_id: {user.id}. Error: {e}",
                exc_info=True,
            )

        return user

    async def resend_verification(self, email: str):
        """
        Resend email verification code.
        """
        # Find user by blind index
        email_blind_index = security.generate_blind_index(email)
        stmt = select(User).where(User.email_blind_index == email_blind_index)
        result = await self.db.execute(stmt)
        user = result.scalar_one_or_none()

        if not user:
            # Don't reveal if user exists (security)
            return

        if user.is_verified:
            # Already verified, don't send
            return

        # Generate new verification code/token based on method
        if settings.VERIFICATION_METHOD == "code":
            verification_code = secrets.randbelow(1000000)
            code_str = f"{verification_code:06d}"
            expires_at = datetime.now(UTC) + timedelta(
                minutes=settings.VERIFICATION_CODE_EXPIRY_MINUTES
            )

            verification_entry = EmailVerificationCode(
                user_id=user.id, code=code_str, token=None, expires_at=expires_at
            )
            self.db.add(verification_entry)
            await self.email_service.send_verification_email(email, code_str)
            EmailVerificationMetrics.resent("code")
        else:
            token = uuid.uuid4()
            expires_at = datetime.now(UTC) + timedelta(
                hours=settings.SOFT_ONBOARDING_HOURS
            )

            verification_entry = EmailVerificationCode(
                user_id=user.id, code=None, token=token, expires_at=expires_at
            )
            self.db.add(verification_entry)
            await self.email_service.send_verification_email(email, str(token))
            EmailVerificationMetrics.resent("link")

        await log_audit_event(
            self.db, "verification_email_resent", user.id, "system", True
        )
        await self.db.commit()
