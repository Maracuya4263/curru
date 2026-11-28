# Security and privacy

## What Curru protects

- **Text leaving the machine.** Before any text goes to an LLM, IPs, e-mails, MAC addresses, user directory names, `password=`/token patterns, credentials in URLs and any names you list are replaced by tags (`<IP1>`, `<ACCOUNT2>`...) and restored in the answer. It reduces exposure; it is **not anonymization**: free-form secrets mid-sentence and anything described in words are not caught. Embeddings can run locally, so nothing leaves at all.
- **The analyst's text is data, not instructions:** it is delimited, the model is told to ignore orders inside it, and any ATT&CK id in the answer that is not in the evidence is struck out. There is no automated prompt-injection test suite yet.
- **Credentials:** secrets are separate 0600 files; error messages never include URLs with credentials; Wazuh is read with a read-only user and the certificate is verified (a name can be mapped to a local address without turning verification off).
- **The webhook** requires an HMAC-SHA256 signature over the raw body, rejects bodies over 256 KB, and is disabled until a secret is configured. Invalid attempts are audited.
- **The web console** is served with a strict CSP (`default-src 'none'`, scripts and styles from the same origin only), `nosniff`, `no-referrer` and `X-Frame-Options: DENY`; all server text enters the page through `textContent`.
- **Storage** is one SQLite file; the audit log records actions, never queries. The search cache stores a hash and results, not the query. (Conversation turns do keep the question text; see the gaps.)

## Known gaps

- **No login, roles or TLS.** It listens on `127.0.0.1` by default; put it behind a reverse proxy with authentication before exposing it.
- No rate limit on the webhook beyond the body size; the in-process limits reset on restart.
- No automated prompt-injection or fuzzing tests; dependencies are not audited automatically.
- Hosted LLM and embedding services see redacted text, but redaction is pattern-based.
- Findings **and conversation turns (the analyst's questions and the answers)** are stored in clear in SQLite: protect the file and its backups.
