"""Persist Defender sync watermarks and detection rule versions."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

from ares_api import models  # noqa: F401
from ares_api.database import Base

revision = "20261109_0011"
down_revision = "20261109_0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    table = Base.metadata.tables["defender_sync_state"]
    table.create(bind=bind, checkfirst=True)
    columns = {column["name"] for column in inspect(bind).get_columns("detection_test_runs")}
    if "rule_version" not in columns:
        op.add_column(
            "detection_test_runs",
            sa.Column("rule_version", sa.String(length=64), nullable=True),
        )
        op.execute(
            "UPDATE detection_test_runs SET rule_version = 'legacy' WHERE rule_version IS NULL"
        )
        op.alter_column("detection_test_runs", "rule_version", nullable=False)

    op.execute('ALTER TABLE "defender_sync_state" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "defender_sync_state" FORCE ROW LEVEL SECURITY')
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "defender_sync_state"')
    op.execute(
        """CREATE POLICY tenant_isolation ON "defender_sync_state"
            USING (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)
            WITH CHECK (
                tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid
            )"""
    )


def downgrade() -> None:
    bind = op.get_bind()
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "defender_sync_state"')
    op.execute('ALTER TABLE "defender_sync_state" NO FORCE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "defender_sync_state" DISABLE ROW LEVEL SECURITY')
    Base.metadata.tables["defender_sync_state"].drop(bind=bind, checkfirst=True)
    columns = {column["name"] for column in inspect(bind).get_columns("detection_test_runs")}
    if "rule_version" in columns:
        op.drop_column("detection_test_runs", "rule_version")
