"""Bind Entra sign-ins to stable directory object IDs."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "20261109_0006"
down_revision = "20261109_0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in inspect(bind).get_columns("users")}
    if "entra_object_id" not in columns:
        op.add_column("users", sa.Column("entra_object_id", sa.String(length=36), nullable=True))
    constraints = {
        constraint["name"] for constraint in inspect(bind).get_unique_constraints("users")
    }
    if "uq_users_entra_object_id" not in constraints:
        op.create_unique_constraint("uq_users_entra_object_id", "users", ["entra_object_id"])


def downgrade() -> None:
    op.drop_constraint("uq_users_entra_object_id", "users", type_="unique")
    op.drop_column("users", "entra_object_id")
