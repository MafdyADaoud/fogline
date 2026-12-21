# Docker and Helm

Container image and air-gapped Compose files for self-hosted Fogline. For the full clean-cluster Kubernetes installation guide (under 30 minutes), see [`docs/SELF_HOSTED.md`](../../docs/SELF_HOSTED.md).

## Files

- `Dockerfile`: multi-stage build (`rust:1.95-bookworm` builder → non-root `debian:bookworm-slim` runtime running as UID/GID `65532`).
- `docker-compose.airgapped.yml`: Fogline MCP server + local Ollama sidecar on an `internal: true` Docker network with zero outbound internet egress.
- `../helm/fogline/`: Kubernetes Helm chart (`values.yaml` and `values-airgapped.yaml`).

## Build the image

From the repository root:

```bash
docker build -f deploy/docker/Dockerfile -t fogline:0.1.0 .
```

For air-gapped builds with a pre-vendored Cargo cache (`cargo vendor` + `.cargo/config.toml`):

```bash
docker build -f deploy/docker/Dockerfile --build-arg CARGO_OFFLINE=--offline -t fogline:0.1.0 .
```

## Run the air-gapped Compose stack

```bash
export FOGLINE_MCP_OAUTH_SECRET="$(openssl rand -hex 32)"
export FOGLINE_KNOWLEDGE_SECRET="$(openssl rand -hex 32)"

# Use a policy with llm.provider: ollama (or your local OpenAI-compatible server).
export FOGLINE_POLICY_FILE=./path/to/airgapped.fogline.yml

docker compose -f deploy/docker/docker-compose.airgapped.yml up -d
```

Both `fogline` and `ollama` attach only to the `fogline-airgapped` network (`internal: true`), and `FOGLINE_AIRGAPPED=1` blocks any non-local LLM endpoint inside the binary before a connection is opened.

## Privacy defaults

Always keep `visibility.individual: private` and `data.store_snippets: false` in your mounted `.fogline.yml`.
