"""Add tenant-isolated Suricata alert metadata."""

from alembic import op
from sqlalchemy import inspect

from ares_api.models import NetworkEvent

revision = "20261109_0003"
down_revision = "20261109_0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if "network_events" not in inspect(bind).get_table_names():
        NetworkEvent.__table__.create(bind=bind)
    op.execute('ALTER TABLE "network_events" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "network_events" FORCE ROW LEVEL SECURITY')
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "network_events"')
    op.execute(
        """CREATE POLICY tenant_isolation ON "network_events"
            USING (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)
            WITH CHECK (
                tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid
            )"""
    )


def downgrade() -> None:
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "network_events"')
    op.execute('ALTER TABLE "network_events" NO FORCE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "network_events" DISABLE ROW LEVEL SECURITY')
    NetworkEvent.__table__.drop(bind=op.get_bind())
