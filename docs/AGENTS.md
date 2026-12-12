# Agent runtime

The production API exposes ten role-specific advisory prompts through `GET /api/v1/agents`. All ten share one Celery worker and the configured Ollama model; they are role lenses on bounded evidence review, not ten independent tool-using services. A role reports available only while a worker heartbeat is current and that worker can see the configured model installed in Ollama.

| Agent | Intended responsibility |
|---|---|
| ARES Master Orchestrator | Summarize evidence, uncertainties, and safe next review steps |
| Red Commander | Interpret a saved observation without probing or scope expansion |
| Vulnerability Intelligence | Review evidence consistency, confidence, and remediation considerations |
| Blue Commander | Identify defensive controls and safe validation steps |
| SOC Intelligence | Extract event timelines present in supplied evidence |
| Network Intelligence | Interpret only network facts already in supplied evidence |
| AI Security | Review AI security implications when present in evidence |
| Forensics | Assess artifact provenance and evidentiary limitations |
| Zero-Day Research | Provide cautious defensive interpretation without exploit instructions |
| CISO Intelligence | Summarize potential business impact and decisions without overstating evidence |

`POST /api/v1/agents/analyze` queues one role's advisory review of a saved finding and its hash-checked text evidence. The worker rechecks the evidence hash before sending a bounded text snapshot to the configured Ollama model. `GET /api/v1/agents/tasks` returns tenant-scoped persisted task history. Inputs and outputs do not grant the model tools, change scope, change evidence integrity, or verify findings. An independent human review remains required.

To bring the shared roles online in Docker Compose, start the optional `ai` profile and pull the exact model configured in `.env.production`. The worker heartbeat reports roles ready only after it observes that model in Ollama. This authoring PC has neither Ollama nor Docker, so the live runtime has not been exercised here.

The model endpoint check confirms that the configured model is installed and the Ollama API responds. It does not prove the model can fit in memory or produce a useful answer on a particular host. Treat analysis as unverified assistance and review output against its source evidence.
