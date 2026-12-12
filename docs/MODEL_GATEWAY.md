# Model gateway

The API settings include an Ollama URL and a default Qwen3 model name so deployment configuration is ready for a later provider adapter. No HTTP client, model registry, prompt versioning, structured output parser, or model task route is implemented in the FastAPI application yet.

The optional `ai` Compose profile runs Ollama on the private backend network and persists model files. It does not publish port 11434. Pulling a model only downloads it; it does not connect it to ARES.

Ollama lists Qwen3 8B at about 5.2 GB for the current quantized artifact ([model tags](https://ollama.com/library/qwen3/tags)). Allow additional runtime memory and measure target latency/concurrency on the actual server. No GPU runtime is configured in Compose. The authoring PC has 5.9 GiB RAM total and is not suitable for a reliable 8B local inference test.

Future gateway work must enforce provider host allowlists, redact secrets, bound inputs and output tokens, validate typed responses, store provider/model/version metadata, handle failures explicitly, and keep AI output advisory. It must never turn model agreement into evidence verification.
