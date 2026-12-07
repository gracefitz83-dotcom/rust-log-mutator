# Rust Log Mutator

A high-speed security log sanitization, threat-enrichment, and tamper-evident audit service built in **Rust** (`Axum`, `Tokio`, `Regex`, `SHA-256`, `HMAC-SHA256`). Designed to sit in front of a SIEM so secrets and raw PII never leak into log storage while giving analysts deterministic correlation hashes and cryptographic integrity verification.

## Security & Compliance Controls

* **Automated Secret Redaction:** Compiles regex rules once at startup to strip AWS Access Keys (`AKIA...`), `Bearer` JWTs/tokens, key-value secrets (`password=`, `api_key=`, `token=`), SSNs, and 16-digit credit card numbers before storage.
* **Deterministic PII Pseudonymization (`HMAC-SHA256`):** Replaces email addresses (`[EMAIL_HASH:<12hex>]`) and hashes `source_ip` values using a keyed HMAC-SHA256 digest—enabling SOC correlation across events without storing raw customer PII.
* **Threat Enrichment & Risk Scoring:** Detects SQL injection, path traversal (`../../`, `/etc/passwd`), brute-force authentication patterns, and secret exposure, attaching `threat_tags` and a `0–100` `risk_score`.
* **Tamper-Evident SHA-256 Hash Chain:** Links every log entry (`seq`, `timestamp_ms`, `service`, `level`, scrubbed `message`, `prev_hash`) into a sequential cryptographic audit chain so any post-hoc edit or deletion breaks verification immediately.

## API Endpoints

* `GET /health` — Health check and current chained entry count
* `POST /mutate` — Scrubs, tags, and appends a single raw log event to the hash chain
* `POST /mutate/batch` — Processes and chains a batch of raw log events atomically
* `GET /logs` — Returns sanitized, hash-chained log entries
* `GET /chain/verify` — Recomputes the entire SHA-256 chain and reports any broken link
* `POST /chain/simulate-tamper/{seq}` — Modifies a stored entry to demonstrate tamper detection

## Project Files

* `src/main.rs` — Axum HTTP server, `MutatorEngine` scrubber/tagger, `AuditLedger` SHA-256 hash chain, and built-in Rust unit tests
* `Cargo.toml` & `Cargo.lock` — Pinned Rust dependencies
* `verify_live.py` — Zero-dependency live HTTP verification script
* `Dockerfile` — Multi-stage non-root release container (`rust:1-slim` -> `debian:bookworm-slim`)

## Local Verification

1. Run built-in Rust unit tests:

    cargo test

2. Start the server (Tab 1) and run live API & tamper-detection tests (Tab 2):

    cargo run
    python3 verify_live.py

Verified output:

    [TEST 1] Health check -> {'status': 'ok', 'entries_chained': 0}
    [TEST 2] Scrubbed log #1 -> Checkout failed for [EMAIL_HASH:44712a142217] password=[REDACTED:SECRET] key=[REDACTED:AWS_KEY] ssn=[REDACTED:SSN] (tags=['SECRET_EXPOSURE'], risk=30)
    [TEST 3] Batch processed 2 logs -> attack tags=['SQL_INJECTION', 'PATH_TRAVERSAL'], risk=75
    [TEST 4] Hash chain verified -> valid=True, entries=3
    [TEST 5] Tamper detected -> valid=False, broken_at_seq=2 (entry_hash mismatch (log payload tampered))

    [PASS] All live Rust Log Mutator & hash-chain checks passed!
