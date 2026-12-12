"""Create a non-superuser application database role for production runtime."""

from alembic import op
from sqlalchemy.engine import Connection

from ares_api.settings import get_settings

revision = "20261109_0005"
down_revision = "20261109_0004"
branch_labels = None
depends_on = None


def _literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def upgrade() -> None:
    settings = get_settings()
    password = settings.app_db_password.get_secret_value()
    if not password:
        if settings.environment == "production":
            raise RuntimeError(
                "ARES_APP_DB_PASSWORD must be set before applying production migrations"
            )
        return

    connection: Connection = op.get_bind()
    roles = {row[0] for row in connection.exec_driver_sql("SELECT rolname FROM pg_roles")}
    if "ares_app" in roles:
        op.execute(
            "ALTER ROLE ares_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            f"INHERIT PASSWORD {_literal(password)}"
        )
    else:
        op.execute(
            "CREATE ROLE ares_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            f"INHERIT PASSWORD {_literal(password)}"
        )

    preparer = connection.dialect.identifier_preparer
    database = preparer.quote(settings.db_name)
    migration_role = preparer.quote(settings.db_user)
    op.execute(f"GRANT CONNECT ON DATABASE {database} TO ares_app")
    op.execute("GRANT USAGE ON SCHEMA public TO ares_app")
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ares_app")
    op.execute("GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO ares_app")
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
        "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO ares_app"
    )
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
        "GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO ares_app"
    )


def downgrade() -> None:
    settings = get_settings()
    connection = op.get_bind()
    roles = {row[0] for row in connection.exec_driver_sql("SELECT rolname FROM pg_roles")}
    if "ares_app" not in roles:
        return
    migration_role = connection.dialect.identifier_preparer.quote(settings.db_user)
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
        "REVOKE ALL ON TABLES FROM ares_app"
    )
    op.execute(
        f"ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA public "
        "REVOKE ALL ON SEQUENCES FROM ares_app"
    )
    op.execute("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM ares_app")
    op.execute("REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM ares_app")
    op.execute("REVOKE USAGE ON SCHEMA public FROM ares_app")
    database = connection.dialect.identifier_preparer.quote(settings.db_name)
    op.execute(f"REVOKE CONNECT ON DATABASE {database} FROM ares_app")
    op.execute("DROP ROLE IF EXISTS ares_app")
