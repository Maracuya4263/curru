# Curru

Curru is a SOC triage assistant written in Rust. It turns a flood of security findings into a short list of incidents an analyst can act on, and answers "what technique is this?" in plain language.

- **Correlates findings into incidents** with an explainable risk score, using every CPU core available (1 million findings in under a second on 8 cores).
- **Finds the matching MITRE ATT&CK technique** from a description, with a fine-tuned embedding model that can run on your own CPU (quantized) or on a GPU service.
- **Reads Wazuh 5.x** with a read-only user and verified TLS.
- **Optional LLM** to write the explanation, with IPs, e-mails, user paths and secrets redacted before anything leaves your machine and restored in the answer.
- Reproduces, finding for finding, the output of its reference implementation (see `crates/curru-core/tests`).

Status: early development; full documentation will come with the first stable release.

Made by students of the Universidad Nacional de Colombia. By **Maracuya** and contributors.

License: [PolyForm Shield 1.0.0](LICENSE) (source-available: free to use, including inside a company, but not to build a product or service that competes with it).
