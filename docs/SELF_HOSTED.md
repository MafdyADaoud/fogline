# Self-Hosted & Air-Gapped Installation Guide

Deploy Fogline on your own Kubernetes cluster in under 30 minutes — including completely air-gapped environments with zero outbound internet access and local LLM models (Ollama or vLLM).

> **Privacy defaults are non-negotiable.** Every template in this repository ships with `visibility.individual: private`, `visibility.require_consent: true`, and `data.store_snippets: false`. Do not weaken those settings without explicit security and team approval.

## Architecture

The Helm chart (`deploy/helm/fogline/`) deploys:

- **`fogline` (`Deployment`)**: runs `fogline mcp --http` as non-root UID/GID `65532` with `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and all Linux capabilities dropped.
- **Policy `ConfigMap`**: mounts `.fogline.yml` read-only at `/etc/fogline/.fogline.yml`.
- **SQLite `PersistentVolumeClaim`**: stores local scan data, audit logs, and AES-256-GCM encrypted knowledge entries at `/data/fogline.db` (`Recreate` strategy avoids multi-attach contention on `ReadWriteOnce` volumes).
- **`NetworkPolicy`**: enabled by default; in air-gapped mode (`networkPolicy.airGapped: true`), removes all public internet egress (`0.0.0.0/0`) and permits only cluster DNS plus explicitly listed internal LLM targets.
- **Optional `ollama` sidecar**: co-located on `127.0.0.1:11434` inside the same pod, or disable it and point `llm.baseUrl` at a shared cluster Ollama or vLLM `Service`.

## Prerequisites

- A Kubernetes cluster (v1.26+) with a default `StorageClass` and a CNI that enforces `NetworkPolicy` (e.g. Cilium, Calico, or Antrea).
- `kubectl` configured for the target cluster.
- `helm` v3.12+.
- For air-gapped installs: an internal OCI registry reachable by the cluster nodes, plus pre-pulled Ollama model weights (or an already running internal vLLM/Ollama service).

## Time Budget (< 30 minutes)

| Step | Time |
| --- | --- |
| 1. Build or mirror container images | ~8 min |
| 2. Create namespace & encryption/OAuth secrets | ~2 min |
| 3. Configure values & install Helm chart | ~3 min |
| 4. Load local LLM model (air-gapped) | ~10 min |
| 5. Smoke test & egress verification | ~5 min |
| **Total** | **~28 min** |

## 1. Build or Mirror Container Images

### Connected cluster

Fogline does not publish a container image yet, so build it from source and push it to your registry:

```bash
docker build -f deploy/docker/Dockerfile -t fogline:0.2.0 .
docker tag fogline:0.2.0 <your-registry>/fogline:0.2.0
docker push <your-registry>/fogline:0.2.0
```

### Air-gapped cluster (offline transfer)

On a connected workstation:

```bash
# Build the Fogline image, pull Ollama, and save both as tarballs.
docker build -f deploy/docker/Dockerfile -t fogline:0.2.0 .
docker pull ollama/ollama:0.5.7

docker save fogline:0.2.0 -o fogline-0.2.0.tar
docker save ollama/ollama:0.5.7 -o ollama-0.5.7.tar

# Package the Helm chart for offline transfer.
helm package deploy/helm/fogline -d ./dist
```

Move the tarballs and chart archive across your air-gap boundary, then load and push to your internal registry:

```bash
docker load -i fogline-0.2.0.tar
docker tag fogline:0.2.0 registry.internal/fogline:0.2.0
docker push registry.internal/fogline:0.2.0

docker load -i ollama-0.5.7.tar
docker tag ollama/ollama:0.5.7 registry.internal/ollama/ollama:0.5.7
docker push registry.internal/ollama/ollama:0.5.7
```

## 2. Create Namespace and Secrets

`fogline mcp --http` refuses to start without `FOGLINE_MCP_OAUTH_SECRET`. `FOGLINE_KNOWLEDGE_SECRET` derives the AES-256-GCM key used to encrypt stored knowledge entries at rest. Store both in a Kubernetes `Secret` (or inject them via External Secrets Operator, Vault, or Sealed Secrets and pass `secrets.existingSecret`).

```bash
kubectl create namespace fogline

kubectl -n fogline create secret generic fogline-secrets \
  --from-literal=FOGLINE_MCP_OAUTH_SECRET="$(openssl rand -hex 32)" \
  --from-literal=FOGLINE_KNOWLEDGE_SECRET="$(openssl rand -hex 32)"
```

If you are connecting to a cloud LLM provider (non-air-gapped mode only), also include:

```bash
  --from-literal=FOGLINE_LLM_KEY="<your-provider-api-key>"
```

Back up `FOGLINE_KNOWLEDGE_SECRET` safely in your secrets manager. Losing it makes existing encrypted `knowledge` rows unreadable.

## 3. Install the Helm Chart

### Option A: Standard self-hosted install

```bash
helm install fogline ./deploy/helm/fogline \
  --namespace fogline \
  -f ./deploy/helm/fogline/values.yaml \
  --set image.repository=<your-registry>/fogline \
  --set secrets.existingSecret=fogline-secrets \
  --set oauth.issuer=https://auth.your-org.internal \
  --set oauth.audience=fogline-mcp
```

### Option B: Air-gapped install with local Ollama sidecar

```bash
helm install fogline ./dist/fogline-0.2.0.tgz \
  --namespace fogline \
  -f ./deploy/helm/fogline/values.yaml \
  -f ./deploy/helm/fogline/values-airgapped.yaml \
  --set image.repository=registry.internal/fogline \
  --set ollama.image.repository=registry.internal/ollama/ollama \
  --set secrets.existingSecret=fogline-secrets \
  --set oauth.issuer=https://auth.internal \
  --set oauth.audience=fogline-mcp
```

### Option C: Air-gapped install using a shared Ollama or vLLM Service

If your cluster already runs Ollama or vLLM in another namespace (for example `llm`), disable the sidecar and allow egress only to that service:

```yaml
# custom-airgapped.yaml
ollama:
  enabled: false

llm:
  provider: ollama # or openai (for vLLM OpenAI-compatible endpoints)
  baseUrl: "http://vllm.llm.svc.cluster.local:8000/v1"
  models:
    triage: "Qwen/Qwen2.5-Coder-7B-Instruct"
    questions: "Qwen/Qwen2.5-Coder-14B-Instruct"
    judge: "Qwen/Qwen2.5-Coder-14B-Instruct"

networkPolicy:
  enabled: true
  airGapped: true
  allowDns: true
  llmEgress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: llm
      ports:
        - protocol: TCP
          port: 8000
```

```bash
helm install fogline ./dist/fogline-0.2.0.tgz \
  --namespace fogline \
  -f ./deploy/helm/fogline/values.yaml \
  -f ./deploy/helm/fogline/values-airgapped.yaml \
  -f ./custom-airgapped.yaml \
  --set secrets.existingSecret=fogline-secrets
```

Wait for the rollout:

```bash
kubectl -n fogline rollout status deploy/fogline
```

## 4. Load Local Models (Air-Gapped)

For the Ollama sidecar, copy pre-downloaded model blobs (from an offline tarball of `OLLAMA_MODELS`) into the pod's `/ollama/models` volume:

```bash
kubectl -n fogline cp ./ollama-models/ deploy/fogline:/ollama/models -c ollama
```

No API key is required for local Ollama or OpenAI-compatible vLLM servers when `FOGLINE_AIRGAPPED=1`.

## 5. Smoke Verification

1. **Check the MCP RFC 9728 metadata endpoint (no bearer token needed):**

   ```bash
   kubectl -n fogline port-forward svc/fogline 8787:8787 &
   curl -sf http://127.0.0.1:8787/.well-known/oauth-protected-resource | jq .
   ```

2. **Validate the mounted `.fogline.yml` policy and privacy defaults:**

   ```bash
   kubectl -n fogline exec deploy/fogline -c fogline -- \
     fogline policy validate --file /etc/fogline/.fogline.yml
   ```

   Confirm the output reports `visibility=Private` and that `data.store_snippets` is `false`.

3. **Run an offline scan check (when mounting a repository at `/workspace`):**

   ```bash
   kubectl -n fogline exec deploy/fogline -c fogline -- \
     fogline scan /workspace --db /data/fogline.db
   ```

4. **Test the MCP stdio mode locally (optional):**

   ```bash
   kubectl -n fogline exec -i deploy/fogline -c fogline -- \
     fogline mcp /workspace --db /data/fogline.db --policy /etc/fogline/.fogline.yml
   ```

## 6. Air-Gapped Egress Verification

Fogline enforces air-gapped isolation at **two layers**:

1. **Application layer (`FOGLINE_AIRGAPPED=1`)**:
   `fogline` validates LLM, PagerDuty/Opsgenie, Jira/Linear and OpenTelemetry endpoints before making any network connection, and refuses to send chat digests at all. Only loopback (`localhost`, `127.0.0.0/8`, `::1`), RFC 1918 private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`), `.local`/`.internal`/`.cluster.local`/`.svc` domains, and single-label cluster service names (such as `ollama` or `vllm`) are allowed. Public hosts (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`), link-local metadata (`169.254.169.254`), and URL userinfo/encoding tricks are refused immediately.

   The one host this layer doesn't check is the code host you point `fogline brief` and `fogline gate` at, because a self-managed GitHub usually has a regular company domain. The `NetworkPolicy` below still blocks it unless you allow it.

   Verify inside the pod:

   ```bash
   kubectl -n fogline exec deploy/fogline -c fogline -- \
     env FOGLINE_AIRGAPPED=1 FOGLINE_LLM_BASE_URL=https://api.openai.com/v1 \
     fogline check --link-only --policy /etc/fogline/.fogline.yml /workspace
   ```

   This exits non-zero with an `air-gapped mode` refusal message and zero outbound HTTP calls.

2. **Cluster layer (`NetworkPolicy`)**:
   Inspect the rendered `NetworkPolicy` to confirm there is no `0.0.0.0/0` egress rule:

   ```bash
   kubectl -n fogline get networkpolicy fogline -o yaml
   ```

## 7. Backups, Upgrades, and Key Rotation

- **Database backups**: snapshot the `fogline-data` PVC or run `sqlite3 /data/fogline.db ".backup /tmp/backup.db"` during maintenance. Keep backups encrypted at rest because they contain hashed/encrypted knowledge entries and team signals.
- **Upgrades**: update the mirrored image tag and run `helm upgrade fogline ...`. The `checksum/policy` pod annotation automatically restarts the pod when `.fogline.yml` changes.
- **Rotating `FOGLINE_MCP_OAUTH_SECRET`**: update the Secret and restart the deployment; active bearer JWTs signed with the old key expire immediately.
- **Rotating `FOGLINE_KNOWLEDGE_SECRET`**: keep the previous key offline if historical encrypted `knowledge` rows must remain readable, or re-encrypt rows during a planned migration window.
- **Docker Compose alternative**: for single-host air-gapped evaluation without Kubernetes, see [`deploy/docker/README.md`](../deploy/docker/README.md) and `deploy/docker/docker-compose.airgapped.yml`.
