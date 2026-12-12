"""Add verified email OTP signup and approval state."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "20261211_0012"
down_revision = "20261109_0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in inspect(bind).get_columns("users")}
    if "email_verified_at" not in columns:
        op.add_column("users", sa.Column("email_verified_at", sa.DateTime(timezone=True)))
    if "approved_at" not in columns:
        op.add_column("users", sa.Column("approved_at", sa.DateTime(timezone=True)))
    op.execute("UPDATE users SET approved_at = created_at WHERE approved_at IS NULL")

    if not inspect(bind).has_table("auth_challenges"):
        op.create_table(
            "auth_challenges",
            sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
            sa.Column("purpose", sa.String(length=16), nullable=False),
            sa.Column("email", sa.String(length=254), nullable=False),
            sa.Column(
                "workspace_id",
                sa.Uuid(as_uuid=True),
                sa.ForeignKey("tenants.id", ondelete="CASCADE"),
            ),
            sa.Column(
                "user_id", sa.Uuid(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE")
            ),
            sa.Column("password_hash", sa.String(length=512)),
            sa.Column("code_hash", sa.String(length=64), nullable=False),
            sa.Column("attempts", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.CheckConstraint("purpose IN ('signup','login')", name="ck_auth_challenge_purpose"),
            sa.CheckConstraint("attempts >= 0", name="ck_auth_challenge_attempts"),
        )
    indexes = {item["name"] for item in inspect(bind).get_indexes("auth_challenges")}
    if "ix_auth_challenges_email" not in indexes:
        op.create_index("ix_auth_challenges_email", "auth_challenges", ["email"])
    if "ix_auth_challenges_expires_at" not in indexes:
        op.create_index("ix_auth_challenges_expires_at", "auth_challenges", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_auth_challenges_expires_at", table_name="auth_challenges")
    op.drop_index("ix_auth_challenges_email", table_name="auth_challenges")
    op.drop_table("auth_challenges")
    op.drop_column("users", "approved_at")
    op.drop_column("users", "email_verified_at")
