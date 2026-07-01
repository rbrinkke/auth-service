"""add_default_org_id

Revision ID: d39a22e571b2
Revises: c28bfac163dc
Create Date: 2024-11-24 12:00:00.000000

"""

import uuid

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision = "d39a22e571b2"
down_revision = "c28bfac163dc"
branch_labels = None
depends_on = None

# Hardcoded UUID for the Default Organization so it can be used in .env
DEFAULT_ORG_ID = "53910605-035b-4047-bf42-79a212242342"


def upgrade() -> None:
    # Ensure we have a way to generate UUIDs in SQL
    op.execute("CREATE EXTENSION IF NOT EXISTS pgcrypto;")

    # Add default_org_id column
    op.add_column(
        "users",
        sa.Column("default_org_id", postgresql.UUID(as_uuid=True), nullable=True),
    )

    # Add Foreign Key
    op.create_foreign_key(
        "fk_users_default_org_id_organizations",
        "users",
        "organizations",
        ["default_org_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # Data Migration:
    # 1. Create a new "Default" Organization with FIXED ID
    op.execute(
        f"""
        INSERT INTO organizations (id, name, slug, created_at)
        VALUES ('{DEFAULT_ORG_ID}', 'Default', 'default', NOW())
        ON CONFLICT (slug) DO NOTHING
    """
    )

    # 2. Link users
    # We must look up the ID in case 'default' slug existed with a DIFFERENT ID (legacy data)
    # But if we just inserted it, we want that one.
    # Safe approach: Use the ID of the org with slug 'default'
    op.execute(
        f"""
        DO $$
        DECLARE
            target_org_id uuid;
        BEGIN
            -- Get the ID of the default org (either the one we inserted or existing)
            SELECT id INTO target_org_id FROM organizations WHERE slug = 'default' LIMIT 1;
            
            -- Update all users to have this default_org_id
            UPDATE users SET default_org_id = target_org_id;

            -- Ensure all users are members of this org
            INSERT INTO organization_members (id, user_id, org_id, roles, created_at)
            SELECT 
                gen_random_uuid(), 
                u.id, 
                target_org_id, 
                ARRAY['member'], 
                NOW()
            FROM users u
            WHERE NOT EXISTS (
                SELECT 1 FROM organization_members om 
                WHERE om.user_id = u.id AND om.org_id = target_org_id
            );
        END $$;
    """
    )


def downgrade() -> None:
    # Drop Foreign Key
    op.drop_constraint(
        "fk_users_default_org_id_organizations", "users", type_="foreignkey"
    )

    # Drop Column
    op.drop_column("users", "default_org_id")
