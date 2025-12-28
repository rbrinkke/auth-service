from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List, Optional

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=False,
        extra="ignore"
    )

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://user:password@127.0.0.1:5433/idp_db"
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 40

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # Security
    PRIVATE_KEY_PATH: str = "./keys/private_key.pem"
    PUBLIC_KEY_PATH: str = "./keys/public_key.pem"
    PRIVATE_KEY_PASSWORD: str  # Required for production security
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1500  # 25 hours
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # UPDATED: Strictly required for production security
    MFA_ENCRYPTION_KEY: str  # 32 byte url-safe base64 encoded key

    # PII Encryption
    PII_ENCRYPTION_KEY: str # 32 byte url-safe base64 encoded key
    BLIND_INDEX_KEY: str # Secret key for HMAC-SHA256 blind indexing

    # Email
    EMAIL_PROVIDER: str = "console"  # "console" or "smtp"
    FROM_EMAIL: str = "noreply@idp.example.com"
    SMTP_HOST: str = "localhost"
    SMTP_PORT: int = 1025

    # Application
    APP_NAME: str = "Enterprise IdP"
    ISSUER_URL: str = "https://idp.example.com"
    JWT_AUDIENCE: str = "goamet-api"  # JWT 'aud' claim - identifies intended recipients
    CORS_ORIGINS: List[str] = ["*"]  # Dev: allow all origins
    LOG_LEVEL: str = "INFO"
    
    # Default Organization
    SYSTEM_DEFAULT_ORG_ID: str # UUID of the default organization for new users

    # Activity Service Integration
    ACTIVITY_DATABASE_URL: str = "postgresql+asyncpg://user:password@127.0.0.1:5433/activitydb"

    # Rate Limiting
    LOGIN_RATE_LIMIT: int = 5
    LOGIN_RATE_WINDOW: int = 900  # 15 minutes

    # Account Lockout
    SECURITY_MAX_LOGIN_ATTEMPTS: int = 5
    SECURITY_LOCKOUT_DURATION_MINUTES: int = 30

    # Soft Onboarding
    SOFT_ONBOARDING_ENABLED: bool = True
    SOFT_ONBOARDING_HOURS: int = 24

    # Email Verification
    VERIFICATION_METHOD: str = "link"  # "code" or "link"
    VERIFICATION_CODE_EXPIRY_MINUTES: int = 15
    FRONTEND_URL: str = "http://localhost:3000"

settings = Settings()
