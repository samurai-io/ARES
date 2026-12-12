# Database and migrations

The server stack uses PostgreSQL 18.6 and SQLAlchemy 2. The initial Alembic revision creates the schema and enables FORCE ROW LEVEL SECURITY for tables with `tenant_id`, excluding the identity `users` table. The API sets `ares.tenant_id` transaction-locally after it resolves an authenticated session. The application database role is a normal, non-superuser role.

## Current tables

Tenant, user, session token, engagement, scope entry, approval, asset, evidence metadata, finding, agent task placeholder, audit log, and persisted security event. UUIDs identify records; event sequence is used for stream replay. Evidence content is stored as generated-name UTF-8 files on the persistent evidence volume, with a SHA-256 digest in PostgreSQL. No binary uploads or object-store adapter exists yet.

## Apply or inspect migrations

Compose runs `alembic upgrade head` as a one-shot service before API/worker startup:

```sh
docker compose run --rm migrate
docker compose exec api alembic current
docker compose exec api alembic history
```

For direct development from `apps/api`, install the project and run `alembic upgrade head`. Create future revisions with `alembic revision --autogenerate -m "describe change"`, inspect the generated file, and commit it with the model change.

The first revision is a schema baseline. Its downgrade drops the schema; do not run it against a production database as an application rollback. Production releases should be forward migrations with tested backup recovery.
