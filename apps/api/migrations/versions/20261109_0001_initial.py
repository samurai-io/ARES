"""Initial PostgreSQL schema and tenant isolation policies."""

from alembic import op

from ares_api import models  # noqa: F401
from ares_api.database import Base

revision = "20261109_0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    tenant_tables = [
        table.name
        for table in Base.metadata.sorted_tables
        if "tenant_id" in table.columns and table.name != "users"
    ]
    for table in tenant_tables:
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'''CREATE POLICY tenant_isolation ON "{table}"
                USING (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)
                WITH CHECK (
                    tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid
                )'''
        )


def downgrade() -> None:
    bind = op.get_bind()
    for table in reversed(Base.metadata.sorted_tables):
        if "tenant_id" in table.columns and table.name != "users":
            op.execute(f'DROP POLICY IF EXISTS tenant_isolation ON "{table.name}"')
            op.execute(f'ALTER TABLE "{table.name}" NO FORCE ROW LEVEL SECURITY')
            op.execute(f'ALTER TABLE "{table.name}" DISABLE ROW LEVEL SECURITY')
    Base.metadata.drop_all(bind=bind)
