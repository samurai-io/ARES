"""Link analyst cases to read-only external incident feeds."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "20261109_0010"
down_revision = "20261109_0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in inspect(bind).get_columns("security_cases")}
    for name, column_type in (
        ("external_provider", sa.String(length=32)),
        ("external_id", sa.String(length=128)),
        ("external_url", sa.String(length=500)),
    ):
        if name not in columns:
            op.add_column("security_cases", sa.Column(name, column_type, nullable=True))
    columns = {column["name"] for column in inspect(bind).get_columns("security_cases")}
    if "external_updated_at" not in columns:
        op.add_column(
            "security_cases", sa.Column("external_updated_at", sa.DateTime(timezone=True))
        )
    unique_constraints = {
        constraint["name"] for constraint in inspect(bind).get_unique_constraints("security_cases")
    }
    if "uq_security_cases_external" not in unique_constraints:
        op.create_unique_constraint(
            "uq_security_cases_external",
            "security_cases",
            ["tenant_id", "external_provider", "external_id"],
        )


def downgrade() -> None:
    bind = op.get_bind()
    unique_constraints = {
        constraint["name"] for constraint in inspect(bind).get_unique_constraints("security_cases")
    }
    if "uq_security_cases_external" in unique_constraints:
        op.drop_constraint("uq_security_cases_external", "security_cases", type_="unique")
    columns = {column["name"] for column in inspect(bind).get_columns("security_cases")}
    for name in ("external_updated_at", "external_url", "external_id", "external_provider"):
        if name in columns:
            op.drop_column("security_cases", name)
