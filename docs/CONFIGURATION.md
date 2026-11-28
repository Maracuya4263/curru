# Configuration

`~/.config/curru/config.toml` (or the file named by `$CURRU_CONFIG`). `curru setup` writes it and tests each connection. **Secrets never live in this file**: each is a separate file with mode 0600 under `~/.config/curru/secrets/`, and the config holds only its path.

```toml
[embedding]                      # any server speaking the OpenAI embeddings API
url = "http://127.0.0.1:8097"
model = "curru-embed"
api_key_file = ""                # optional
# instruction = "..."            # the prefix the model was fine-tuned with (default is correct for the bundled vectors)

[qdrant]
url = "http://127.0.0.1:6333"
collection = "aegis_tecnicas"    # `curru init` creates and fills it
api_key_file = "..."             # use a READ-ONLY key here; the admin key is only for `curru init`

[wazuh]                          # optional
url = "https://wazuh.indexer:9200"
user = "curru"                   # a read-only user
password_file = "..."
ca_file = "/path/ca.pem"
resolve = "wazuh.indexer=127.0.0.1:9200"   # reach the certificate name at a local address WITHOUT disabling verification
index = "wazuh-findings-v5-*"
min_level = 0                    # 0 keeps informational findings (a successful login is "informational")

[neo4j]                          # optional: otherwise the graph is built from the STIX bundle
url = "http://127.0.0.1:7474"    # the HTTP port, not bolt
user = "neo4j"
password_file = "..."

[llm]                            # optional: any OpenAI-compatible chat endpoint
name = "ollama"
url = "http://127.0.0.1:11434/v1"
model = "qwen3:8b"
api_key_file = ""

[server]
bind = "127.0.0.1:8000"
store = "~/.local/share/curru/curru.db"
stix = "~/.local/share/curru/enterprise-attack.json"
web = "web"
shared_ips = []                  # office NAT, scanners: never used to join findings into one incident
poll_secs = 60                   # 0 = do not poll Wazuh
max_cases = 100000               # closed cases the memory compares against
webhook_secret_file = ""         # without it the webhook is disabled
```

An older configuration keeps loading: missing `[server]` fields take their defaults.

## LLM choices

Local (Ollama) sends nothing out. Hosted free tiers differ: some may use prompts for training and they have daily limits, so check the provider's terms. Whatever you pick, redaction runs first. Reasoning models may spend a small token budget thinking and return no text; `curru check` reports that.
