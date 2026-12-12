# Windows setup

## Full application

Install Docker Desktop with its supported WSL 2 backend, then start Docker Desktop. From PowerShell in the repository directory:

```powershell
docker compose up --build -d
docker compose ps
```

Open `http://127.0.0.1:8080`. Create the initial administrator, then create a second security administrator under **Users & access** so authorization requests can receive two-person review.

For the Vite development server:

```powershell
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

Open `http://127.0.0.1:5173`. To build just the browser workspace, install Node.js 24 or newer and run `npm install` then `npm run web:build`.

## Legacy prototype

Run `npm start` to use the retained Node/SQLite prototype at `http://127.0.0.1:4173`. It is separate from the PostgreSQL-backed Compose app.

Production TLS, secrets, backup, and server instructions are Linux-oriented and documented in [SERVER_DEPLOYMENT.md](SERVER_DEPLOYMENT.md). Do not run the Linux server scripts in PowerShell.
