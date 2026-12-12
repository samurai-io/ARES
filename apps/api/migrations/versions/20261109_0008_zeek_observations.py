"""Add tenant-isolated normalized Zeek network metadata."""

from alembic import op

from ares_api import models  # noqa: F401
from ares_api.database import Base

revision = "20261109_0008"
down_revision = "20261109_0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = Base.metadata.tables["zeek_observations"]
    table.create(bind=op.get_bind(), checkfirst=True)
    op.execute('ALTER TABLE "zeek_observations" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "zeek_observations" FORCE ROW LEVEL SECURITY')
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "zeek_observations"')
    op.execute(
        '''CREATE POLICY tenant_isolation ON "zeek_observations"
            USING (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)
            WITH CHECK (
                tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid
            )'''
    )


def downgrade() -> None:
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "zeek_observations"')
    op.execute('ALTER TABLE "zeek_observations" NO FORCE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "zeek_observations" DISABLE ROW LEVEL SECURITY')
    Base.metadata.tables["zeek_observations"].drop(bind=op.get_bind(), checkfirst=True)
