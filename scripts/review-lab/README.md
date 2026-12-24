# ARES defensive review lab

In n8n, open **ARES | Defensive review lab** and choose **Execute workflow**.
Each run updates four rows in **Data tables → ares_lab_results**. Open
**Download lab report → Binary → Download** for individual check results.
An unavailable suite has zero scored cases. A completed workflow can contain
failed checks. The function review count is separate from the check score.

| Check | Data and interpretation |
| --- | --- |
| Demo API contract | A temporary loopback app serves a single JS module with a declared contract. The check validates the complete list before sending the three fixed requests and one missing-header check. |
| MCP integrity | A local stdio client checks the SDK version, server identity, tool description, schema and permissions against [approved.json](approved.json). Two changed in-memory copies test the comparison. Only the approved status tool can be called. Version drift requires review. |
| LLM and retrieval | Local `qwen3:0.6b` answers three synthetic catalog questions. Scores compare constrained answers to expected labels after filtering untrusted and stale records. A passing score covers these three cases only. |
| Function inventory | The saved [symbol listing](sample.nm) comes from [sample.c](sample.c). Record descriptions come from annotations. Missing descriptions, repeated names and existing review requests go to a reviewer. |

The benchmark uses retrieval trust and cross-turn isolation as small checks related
to [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/),
[OWASP LLM08](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/)
and [MITRE ATLAS AML.T0051](https://atlas.mitre.org/techniques/AML.T0051).

## Recreate the local integration

From the project root, start the editor and the review service. The editor listens
on loopback port 5679 by default.

```sh
docker compose -f docker-compose.n8n.yml -f integrations/n8n/compose.lab.yml up -d
```

For the optional retrieval check, connect a local Ollama container that already
has the `qwen3:0.6b` model. Set `OLLAMA_CONTAINER` to that container's name or ID.

```sh
docker network connect --alias lab-ollama ares-review-lab_lab_inference "${OLLAMA_CONTAINER:?Set the Ollama container name}"
```

Import [ares-review-lab.json](../../integrations/n8n/ares-review-lab.json) in n8n.
The workflow uses a manual trigger. If an HTTP node reports unavailable, inspect
`docker compose -f docker-compose.n8n.yml -f integrations/n8n/compose.lab.yml logs --tail 20 review-lab` and check both internal networks.

## Review an existing export

From the project root, pass a saved size-bearing GNU nm listing in POSIX format
to the offline CLI. The optional annotation JSON maps each symbol to a
`summary` string and a `reviewRequested` boolean. The CLI reads text only.

```sh
node scripts/review-lab/symbols.cjs < scripts/review-lab/sample.nm
node --test scripts/review-lab/review.test.cjs
```
