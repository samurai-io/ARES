# Local setup

## Full container stack

Install Docker Engine/Desktop with Compose. From the repository root:

```sh
docker compose up --build -d
docker compose ps
```

Open `http://127.0.0.1:8080`, create the first administrator, then add a second administrator under **Users & access**. PostgreSQL, Redis, evidence, and model files use named volumes. DB and Redis ports are not published. Local credentials in the base Compose file are development-only.

Self-service account creation and email-code MFA are enabled after an SMTP relay is configured. Add `ARES_SMTP_HOST`, `ARES_SMTP_PORT`, `ARES_SMTP_FROM`, `ARES_SMTP_USERNAME`, and `ARES_SMTP_PASSWORD` to the ignored local `.env` file. Use STARTTLS on port 587 by default; for implicit TLS, set `ARES_SMTP_STARTTLS=false` and `ARES_SMTP_IMPLICIT_TLS=true`. Restart the API after changing SMTP settings. New signups verify their email and start as read-only viewers; an administrator can approve operator access in **Users & access**.

The local Compose stack starts its private Ollama service automatically. It imports the local Qwen3 0.6B GGUF file into the container model volume when `ARES_MODEL=qwen3:0.6b`. On a fresh checkout, download the public Hugging Face model and verify its checksum before starting Compose:

This workstation's production-style Compose configuration keeps the AI service opt-in. The `.env.local-ai` override selects the installed 0.6B model without changing `.env.production`. From an administrator terminal, recreate the Ollama, API, and worker containers with:

The default local model is `qwen3:0.6b` to fit smaller CPU-only development machines. This machine has a user-local Ollama 0.40.22 service (`ares-ollama.service`) and a checksum-verified Qwen3 0.6B Q4 GGUF model from Hugging Face. The local Compose service also imports `data/models/Qwen3-0.6B-Q4_K_M.gguf` into its own persistent model volume. The project model file and Compose model are separate from the host Ollama service. This model provides lightweight local advisory output; use a larger evaluated model on a properly sized inference host for serious analyst workflows. The Hugging Face token is not required for this public model and is not sent to ARES.

ARES defines ten role prompts, but they share one worker and model. Installing this inference runtime alone does not start the ARES API/worker or enable every role. The full Agent control view requires PostgreSQL, Redis, the API, and Celery worker services to be running; this workstation's Docker daemon is not accessible to the current account, and its PostgreSQL/Redis services are stopped.

```sh
./scripts/install-local-hf-model.sh
sudo docker compose --env-file .env.production --env-file .env.local-ai \
  -f docker-compose.yml -f docker-compose.prod.yml --profile ai \
  up -d --force-recreate ollama api worker
docker compose logs -f ollama worker
```

For Vite live reload:

```sh
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build
```

Open `http://127.0.0.1:5173`.

## Browser-only build

With Node.js 24 or newer, install the web workspace and run `npm run web:build`. The React browser app requires the FastAPI API for sign-in and workspace data; use Compose to provide PostgreSQL and Redis.

## Legacy prototype

The earlier Node/SQLite version is still available through `npm start` at `http://127.0.0.1:4173`. It uses separate prototype data and is not the production Compose service.

## Current authoring machine

The system defaults are Node.js 22 and Python 3.14. Node.js 24 and Python 3.12 were provisioned in temporary environments for checks. Docker is installed, but this account cannot access its daemon, so the Compose stack, PostgreSQL migration, Redis service, Caddy TLS flow, and full API service cannot be started locally here. See implementation status for checks that have actually run.
