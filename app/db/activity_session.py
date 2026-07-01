from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings

# Create a separate engine for the activity database
activity_engine = create_async_engine(
    settings.ACTIVITY_DATABASE_URL,
    echo=False,  # Set to True for SQL logging
    pool_size=settings.DATABASE_POOL_SIZE,  # Use existing pool size from main settings
    max_overflow=settings.DATABASE_MAX_OVERFLOW,  # Use existing max overflow
    pool_pre_ping=True,
)

# Create a separate sessionmaker for the activity database
AsyncActivitySessionLocal = async_sessionmaker(
    activity_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)


async def get_activity_db() -> AsyncSession:
    """Dependency to provide an async database session for activitydb."""
    async with AsyncActivitySessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()
