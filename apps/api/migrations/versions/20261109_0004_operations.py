"""Add operational cases, suppression, capture controls, Sysmon and KEV data."""

from alembic import op
from sqlalchemy import Boolean, Column, DateTime, String, inspect

from ares_api import models  # noqa: F401
from ares_api.database import Base

revision = "20261109_0004"
down_revision = "20261109_0003"
branch_labels = None
depends_on = None


TENANT_TABLES = (
    "security_cases",
    "case_comments",
    "alert_suppressions",
    "packet_capture_requests",
    "capture_artifacts",
    "telemetry_events",
)
NEW_TABLES = (*TENANT_TABLES, "kev_catalog", "kev_sync_state")


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in inspect(bind).get_columns("findings")}
    if "cve_id" not in columns:
        op.add_column("findings", Column("cve_id", String(20), nullable=True))
    if "known_exploited" not in columns:
        op.add_column(
            "findings", Column("known_exploited", Boolean(), nullable=False, server_default="false")
        )
    if "kev_date_added" not in columns:
        op.add_column("findings", Column("kev_date_added", DateTime(timezone=True), nullable=True))
    if "kev_due_date" not in columns:
        op.add_column("findings", Column("kev_due_date", DateTime(timezone=True), nullable=True))
    indexes = {index["name"] for index in inspect(bind).get_indexes("findings")}
    if "ix_findings_cve_id" not in indexes:
        op.create_index("ix_findings_cve_id", "findings", ["cve_id"])

    for table in Base.metadata.sorted_tables:
        if table.name in NEW_TABLES:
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
    for table in ("kev_sync_state", "kev_catalog", *reversed(TENANT_TABLES)):
        Base.metadata.tables[table].drop(bind=bind, checkfirst=True)
    op.drop_index("ix_findings_cve_id", table_name="findings")
    op.drop_column("findings", "kev_due_date")
    op.drop_column("findings", "kev_date_added")
    op.drop_column("findings", "known_exploited")
    op.drop_column("findings", "cve_id")
