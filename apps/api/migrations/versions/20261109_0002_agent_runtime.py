"""Add durable queued agent task fields and status."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy import inspect

revision = "20261109_0002"
down_revision = "20261109_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in inspect(bind).get_columns("agent_tasks")}
    if "created_at" not in columns:
        op.add_column(
            "agent_tasks",
            sa.Column(
                "created_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("now()"),
            ),
        )
        op.alter_column("agent_tasks", "created_at", server_default=None)
    op.alter_column("agent_tasks", "started_at", nullable=True)

    constraints = {
        constraint["name"] for constraint in inspect(bind).get_check_constraints("agent_tasks")
    }
    if "ck_agent_task_status" in constraints:
        op.drop_constraint("ck_agent_task_status", "agent_tasks", type_="check")
    op.create_check_constraint(
        "ck_agent_task_status",
        "agent_tasks",
        "status IN ('queued','running','completed','failed')",
    )


def downgrade() -> None:
    bind = op.get_bind()
    invalid = bind.execute(
        sa.text("SELECT count(*) FROM agent_tasks WHERE status = 'queued' OR started_at IS NULL")
    ).scalar_one()
    if invalid:
        raise RuntimeError("Cannot downgrade while queued or not-yet-started agent tasks exist")
    op.drop_constraint("ck_agent_task_status", "agent_tasks", type_="check")
    op.create_check_constraint(
        "ck_agent_task_status",
        "agent_tasks",
        "status IN ('running','completed','failed')",
    )
    op.alter_column("agent_tasks", "started_at", nullable=False)
    op.drop_column("agent_tasks", "created_at")
