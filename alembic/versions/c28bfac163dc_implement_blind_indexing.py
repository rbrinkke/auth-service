"""implement_blind_indexing

Revision ID: c28bfac163dc
Revises:
Create Date: 2024-05-23 10:00:00.000000

"""

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision = "c28bfac163dc"
down_revision = "add_service_accounts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Drop the email column
    op.drop_index("ix_users_email", table_name="users")
    op.drop_column("users", "email")

    # Add email_encrypted and email_blind_index columns
    op.add_column(
        "users", sa.Column("email_encrypted", sa.String(length=255), nullable=False)
    )
    op.add_column(
        "users", sa.Column("email_blind_index", sa.String(length=255), nullable=False)
    )

    # Add index for email_blind_index
    op.create_index(
        op.f("ix_users_email_blind_index"), "users", ["email_blind_index"], unique=True
    )


def downgrade() -> None:
    # Drop index
    op.drop_index(op.f("ix_users_email_blind_index"), table_name="users")

    # Drop columns
    op.drop_column("users", "email_blind_index")
    op.drop_column("users", "email_encrypted")

    # Re-add email column
    op.add_column(
        "users",
        sa.Column("email", sa.VARCHAR(length=255), autoincrement=False, nullable=False),
    )
    op.create_index("ix_users_email", "users", ["email"], unique=True)
