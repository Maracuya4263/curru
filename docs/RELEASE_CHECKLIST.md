# Release checklist

What must be true before this repository is made public, and what is known to be missing afterwards. Updated by hand; each line says who can close it.

## Gate A: before making the repository public

| | Item | Owner |
|---|---|---|
| done | License chosen (PolyForm Shield 1.0.0) and `LICENSE` in place | |
| done | CI green on every push: build, 25 tests, dependency audit | |
| done | No secrets or personal data in the tree (scanned before every commit) | |
| done | Docker build, init, login and search verified end to end | |
| done | README, architecture, configuration, API, embeddings, evaluation, security, deployment, model card, datasheet | |
| done | Hardening: login (Argon2id, lockout), refuses to listen off-loopback without a login, request limits, prompt-injection defenses with tests, sandboxed systemd unit (exposure 1.1/10) | |
| done | Git history rewritten so that no commit carries the maintainer's personal e-mail (contents identical; a local backup bundle of the old history exists outside the repo) | |
| done | License of the weights decided: Apache-2.0 (as the base model). Package ready in `hf-package/` (outside the repo): GGUF Q8_0 and Q4_K_M, LoRA adapter, checksums, LICENSE, NOTICE | |
| **open** | **Upload the weights** to Hugging Face with `hf-package/upload.sh` (needs the maintainer's account and token) and, before that, confirm on the Qwen3-Embedding-4B page that its license is `apache-2.0` (the check could not be made from the official card in this environment) | maintainer |
| **open** | University policy on student work and use of the institution's name: ask the professor or the relevant office | maintainer |
| **open** | Turn on GitHub private vulnerability reporting (Settings > Code security) **the moment the repository becomes public**: GitHub documents it for public repositories, and the API call returned 404 while this one is private. `SECURITY.md` already points to it | maintainer |

## Gate B: known gaps that do not block a release but should be stated

- Evaluation data is synthetic or small; there is no human-written gold set and no paired comparison with confidence intervals against a previous version.
- The GraphRAG answer was checked only by objective rules (see EVALUATION.md); nobody has judged its usefulness with analysts.
- TLS is delegated to a reverse proxy; the login lockout is per client address, which is coarse behind a proxy.
- `chrono` is flagged as unmaintained by RustSec (no vulnerability, no fix available).
- Wazuh reading was verified with the `system-auth` integration only.
- The closed-case memory uses a fixed warning threshold (0.85), not a calibrated one.
- Conversation turns (questions and answers) are stored in clear in SQLite for 30 days by default.
