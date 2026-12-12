"""Add tenant-scoped Entra SCIM groups and user lifecycle state."""

from alembic import op
from sqlalchemy import Boolean, Column, DateTime, func, inspect

from ares_api import models  # noqa: F401
from ares_api.database import Base

revision = "20261109_0007"
down_revision = "20261109_0006"
branch_labels = None
depends_on = None

TENANT_TABLES = ("entra_groups", "entra_group_memberships")


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in inspect(bind).get_columns("users")}
    if "provisioned_by_scim" not in columns:
        op.add_column(
            "users",
            Column("provisioned_by_scim", Boolean(), nullable=False, server_default="false"),
        )
        op.alter_column("users", "provisioned_by_scim", server_default=None)
    if "updated_at" not in columns:
        op.add_column(
            "users",
            Column(
                "updated_at",
                DateTime(timezone=True),
                nullable=False,
                server_default=func.now(),
            ),
        )
        op.alter_column("users", "updated_at", server_default=None)
    for table in Base.metadata.sorted_tables:
        if table.name in TENANT_TABLES:
            table.create(bind=bind, checkfirst=True)
    for table in TENANT_TABLES:
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        op.execute(f'DROP POLICY IF EXISTS tenant_isolation ON "{table}"')
        op.execute(
            f'''CREATE POLICY tenant_isolation ON "{table}"
                USING (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid
                )'''
        )


def downgrade() -> None:
    bind = op.get_bind()
    for table in reversed(TENANT_TABLES):
        op.execute(f'DROP POLICY IF EXISTS tenant_isolation ON "{table}"')
        op.execute(f'ALTER TABLE "{table}" NO FORCE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" DISABLE ROW LEVEL SECURITY')
        Base.metadata.tables[table].drop(bind=bind, checkfirst=True)
    op.drop_column("users", "provisioned_by_scim")
    op.drop_column("users", "updated_at")
