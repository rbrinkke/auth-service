"""Seed the system default organization.

`UserService.create_user` assigns every new signup to the organization named by
`SYSTEM_DEFAULT_ORG_ID`, and refuses to create the user if that organization is
missing. This script inserts it idempotently so a fresh database (local dev or a
demo deployment) has a working signup flow out of the box.

Usage:
    python -m scripts.seed_default_org
"""

import asyncio

from sqlalchemy import text

from app.core.config import settings
from app.db.session import engine


async def seed() -> None:
    org_id = str(settings.SYSTEM_DEFAULT_ORG_ID)
    async with engine.begin() as conn:
        await conn.execute(
            text(
                """
                INSERT INTO organizations (id, name, slug, created_at)
                VALUES (:id, 'Default', 'default', NOW())
                ON CONFLICT (id) DO NOTHING
                """
            ),
            {"id": org_id},
        )
    await engine.dispose()
    print(f"Seeded default organization {org_id}")


if __name__ == "__main__":
    asyncio.run(seed())
