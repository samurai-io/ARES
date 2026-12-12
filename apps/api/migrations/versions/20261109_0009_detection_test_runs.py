"""Add tenant-scoped detection test coverage records."""

from alembic import op

from ares_api import models  # noqa: F401
from ares_api.database import Base

revision = "20261109_0009"
down_revision = "20261109_0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = Base.metadata.tables["detection_test_runs"]
    table.create(bind=op.get_bind(), checkfirst=True)
    op.execute('ALTER TABLE "detection_test_runs" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "detection_test_runs" FORCE ROW LEVEL SECURITY')
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "detection_test_runs"')
    op.execute(
        '''CREATE POLICY tenant_isolation ON "detection_test_runs"
            USING (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)
            WITH CHECK (
                tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid
            )'''
    )


def downgrade() -> None:
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "detection_test_runs"')
    op.execute('ALTER TABLE "detection_test_runs" NO FORCE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "detection_test_runs" DISABLE ROW LEVEL SECURITY')
    Base.metadata.tables["detection_test_runs"].drop(bind=op.get_bind(), checkfirst=True)
