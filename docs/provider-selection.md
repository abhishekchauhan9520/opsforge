# OpsForge provider selection

OpsForge uses one execution-provider selection path for the web console, CLI, and
background workers. All entry points call
`ProviderRegistry.select_for_execution()`.

## Selection order

1. `OPSFORGE_PROVIDER`, when explicitly set.
2. Ollama, when `OLLAMA_ENABLED=1`.
3. Sarvam, when its optional adapter is configured with `SARVAM_API_KEY`.
4. The explicit mock provider, when `OPSFORGE_MOCK_PROVIDER=1`.
5. The no-op provider for deterministic/offline operation.

An explicit but unavailable provider is a configuration error. Once selected,
a provider outage is surfaced through the mission lifecycle; OpsForge does not
silently switch to a different provider.

## Local Ollama configuration

Set these variables in both the API and worker environments:

```dotenv
OLLAMA_ENABLED=1
OLLAMA_BASE_URL=http://127.0.0.1:11434/v1
OLLAMA_MODEL=<installed-model-name>
OLLAMA_EMBEDDING_MODEL=nomic-embed-text
OPSFORGE_PROVIDER=ollama
```

Install the chosen generation and embedding models in the Ollama instance first.
`OLLAMA_MODEL` is intentionally required: OpsForge does not assume a default model
or silently choose one on the customer's behalf.

For Docker deployments, `OLLAMA_BASE_URL` must be reachable from inside both
the API and worker containers. Do not use `localhost` for a host-installed
Ollama server from inside a container; use the host gateway address or a
dedicated Ollama service on the Compose network.

## Hosted provider

Sarvam remains optional. To use it, configure `SARVAM_API_KEY` and select
`OPSFORGE_PROVIDER=sarvam`, or leave `OPSFORGE_PROVIDER` unset and omit
`OLLAMA_ENABLED` to use the automatic provider order.

Never store provider credentials in source control or include them in issue
reports, logs, mission artifacts, or screenshots.
