# Deployment

## What you need

| | Required | Notes |
|---|---|---|
| Qdrant | yes | holds the 706 technique vectors (`curru init`) |
| An embedding server | yes | the fine-tuned model; see EMBEDDINGS.md |
| ATT&CK STIX bundle | yes | `data/enterprise-attack.json`, v20.1 |
| Wazuh 5.x | no | without it, findings arrive by webhook or `curru import` |
| An LLM | no | without it, answers are a template over the evidence |
| Neo4j | no | the graph is built from the STIX bundle |

## Docker (not tested in the environment where it was written: it has no Docker daemon access)

`Dockerfile` builds the binary and bundles the console, the vectors and the STIX bundle. `compose.yml` runs Qdrant, Curru and (profile `local-embeddings`) a llama.cpp server, on internal networks with only the console published on `127.0.0.1`.

```bash
mkdir -p models && cp /path/to/q4b-Q8_0.gguf models/
cp config.docker.toml data/config.toml        # edit; put secrets in data/secrets/ with mode 600
docker compose --profile local-embeddings up -d
docker compose run --rm curru init --assets /opt/curru/assets --admin-key-file /data/secrets/qdrant_admin_key
docker compose run --rm curru check
```

`docker compose config -q` validates the file without a daemon; a real `up` is the first thing to try and report.

## Manual

Build with `cargo build --release -p curru`, configure with `curru setup`, run `curru serve` under a service manager behind an authenticating proxy. Back up the SQLite file (`[server].store`).
