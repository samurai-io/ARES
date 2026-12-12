# Linux setup

For the complete local Compose installation, install Docker Engine and the Compose plugin using the official instructions for your Linux distribution, then from the repository root run:

```sh
docker compose up --build -d
docker compose ps
```

Open `http://127.0.0.1:8080`. Use the production overlay and generated secrets for a public server; see [SERVER_DEPLOYMENT.md](SERVER_DEPLOYMENT.md).

For direct Python development, use Python 3.12, install `apps/api` with its development extra, configure PostgreSQL/Redis connection variables, run Alembic, and start Uvicorn. For direct Vite development, Node.js 24 is required. Compose development profile configures the API proxy and mounts source files.

The previous direct Node/SQLite prototype can still be run with `npm start` on port 4173.
