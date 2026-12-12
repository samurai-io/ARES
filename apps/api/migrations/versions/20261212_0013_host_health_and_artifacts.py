"""Add host health inventory and forensic artifact metadata."""

import sqlalchemy as sa
from alembic import op

from ares_api import models  # noqa: F401
from ares_api.database import Base

revision = "20261212_0013"
down_revision = "20261211_0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {item["name"] for item in sa.inspect(bind).get_columns("evidence")}
    for name, column in (
        ("original_filename", sa.Column("original_filename", sa.String(255))),
        ("media_type", sa.Column("media_type", sa.String(120))),
        ("byte_size", sa.Column("byte_size", sa.Integer())),
    ):
        if name not in columns:
            op.add_column("evidence", column)
    Base.metadata.tables["host_heartbeats"].create(bind=bind, checkfirst=True)
    if bind.dialect.name == "postgresql":
        op.execute('ALTER TABLE "host_heartbeats" ENABLE ROW LEVEL SECURITY')
        op.execute('ALTER TABLE "host_heartbeats" FORCE ROW LEVEL SECURITY')
        op.execute('DROP POLICY IF EXISTS tenant_isolation ON "host_heartbeats"')
        op.execute("""CREATE POLICY tenant_isolation ON "host_heartbeats"
            USING (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('ares.tenant_id', true), '')::uuid)""")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute('DROP POLICY IF EXISTS tenant_isolation ON "host_heartbeats"')
        op.execute('ALTER TABLE "host_heartbeats" NO FORCE ROW LEVEL SECURITY')
        op.execute('ALTER TABLE "host_heartbeats" DISABLE ROW LEVEL SECURITY')
    Base.metadata.tables["host_heartbeats"].drop(bind=bind, checkfirst=True)
    for name in ("byte_size", "media_type", "original_filename"):
        op.drop_column("evidence", name)
