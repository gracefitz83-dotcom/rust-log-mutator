use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use hmac::{Hmac, Mac};
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Deserialize)]
struct RawLogEvent {
    service: String,
    level: String,
    message: String,
    source_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct MutatedLogEntry {
    seq: u64,
    timestamp_ms: u128,
    service: String,
    level: String,
    message: String,
    source_ip_hash: Option<String>,
    redactions_applied: Vec<String>,
    threat_tags: Vec<String>,
    risk_score: u8,
    prev_hash: String,
    entry_hash: String,
}

#[derive(Debug, Serialize)]
struct BatchMutateResponse {
    processed: usize,
    entries: Vec<MutatedLogEntry>,
}

#[derive(Debug, Serialize)]
struct ChainVerification {
    valid: bool,
    total_entries: usize,
    broken_at_seq: Option<u64>,
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    entries_chained: usize,
}

struct MutatorEngine {
    hmac_key: Vec<u8>,
    re_aws_key: Regex,
    re_bearer: Regex,
    re_secret_kv: Regex,
    re_ssn: Regex,
    re_card: Regex,
    re_email: Regex,
    re_sqli: Regex,
    re_traversal: Regex,
    re_bruteforce: Regex,
}

impl MutatorEngine {
    fn new(hmac_key: Vec<u8>) -> Self {
        Self {
            hmac_key,
            re_aws_key: Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("valid aws regex"),
            re_bearer: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9\-_.~+/]+=*\b")
                .expect("valid bearer regex"),
            re_secret_kv: Regex::new(
                r"(?i)\b(password|passwd|secret|api_key|token)\s*[:=]\s*([^\s,;]+)",
            )
            .expect("valid kv regex"),
            re_ssn: Regex::new(r"\b\d{3}-\d{2}-\d{4}\b").expect("valid ssn regex"),
            re_card: Regex::new(r"\b(?:\d{4}[- ]?){3}\d{4}\b").expect("valid card regex"),
            re_email: Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
                .expect("valid email regex"),
            re_sqli: Regex::new(r"(?i)(union\s+select|'\s*or\s+1\s*=\s*1|;\s*drop\s+table)")
                .expect("valid sqli regex"),
            re_traversal: Regex::new(r"(\.\./\.\./|/etc/passwd|/etc/shadow)")
                .expect("valid traversal regex"),
            re_bruteforce: Regex::new(
                r"(?i)(failed password|invalid user|401 unauthorized|authentication failure)",
            )
            .expect("valid bruteforce regex"),
        }
    }

    fn hmac_short(&self, value: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC accepts any key size");
        mac.update(value.trim().to_lowercase().as_bytes());
        let full = hex::encode(mac.finalize().into_bytes());
        full[..12].to_string()
    }

    fn scrub_and_tag(&self, raw_message: &str) -> (String, Vec<String>, Vec<String>, u8) {
        let mut text = raw_message.to_string();
        let mut redactions = Vec::new();
        let mut threat_tags = Vec::new();
        let mut risk: u16 = 0;

        if self.re_aws_key.is_match(&text) {
            text = self
                .re_aws_key
                .replace_all(&text, "[REDACTED:AWS_KEY]")
                .into_owned();
            redactions.push("AWS_KEY".to_string());
        }

        if self.re_bearer.is_match(&text) {
            text = self
                .re_bearer
                .replace_all(&text, "Bearer [REDACTED:TOKEN]")
                .into_owned();
            redactions.push("BEARER_TOKEN".to_string());
        }

        if self.re_secret_kv.is_match(&text) {
            text = self
                .re_secret_kv
                .replace_all(&text, "${1}=[REDACTED:SECRET]")
                .into_owned();
            redactions.push("SECRET_KV".to_string());
        }

        if self.re_ssn.is_match(&text) {
            text = self
                .re_ssn
                .replace_all(&text, "[REDACTED:SSN]")
                .into_owned();
            redactions.push("SSN".to_string());
        }

        if self.re_card.is_match(&text) {
            text = self
                .re_card
                .replace_all(&text, "[REDACTED:CARD]")
                .into_owned();
            redactions.push("CREDIT_CARD".to_string());
        }

        if self.re_email.is_match(&text) {
            text = self
                .re_email
                .replace_all(&text, |caps: &Captures| {
                    format!("[EMAIL_HASH:{}]", self.hmac_short(&caps[0]))
                })
                .into_owned();
            redactions.push("EMAIL_PSEUDONYMIZED".to_string());
        }

        if !redactions.is_empty() {
            let has_hard_secret = redactions.iter().any(|r| r != "EMAIL_PSEUDONYMIZED");
            if has_hard_secret {
                threat_tags.push("SECRET_EXPOSURE".to_string());
                risk += 30;
            }
        }

        if self.re_sqli.is_match(raw_message) {
            threat_tags.push("SQL_INJECTION".to_string());
            risk += 40;
        }
        if self.re_traversal.is_match(raw_message) {
            threat_tags.push("PATH_TRAVERSAL".to_string());
            risk += 35;
        }
        if self.re_bruteforce.is_match(raw_message) {
            threat_tags.push("BRUTE_FORCE".to_string());
            risk += 25;
        }

        (text, redactions, threat_tags, risk.min(100) as u8)
    }
}

struct AuditLedger {
    entries: Vec<MutatedLogEntry>,
    last_hash: String,
}

impl AuditLedger {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
            last_hash: GENESIS_HASH.to_string(),
        }
    }

    fn compute_entry_hash(
        seq: u64,
        timestamp_ms: u128,
        service: &str,
        level: &str,
        message: &str,
        prev_hash: &str,
    ) -> String {
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}",
            seq, timestamp_ms, service, level, message, prev_hash
        );
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        hex::encode(hasher.finalize())
    }

    fn append(&mut self, engine: &MutatorEngine, raw: RawLogEvent) -> MutatedLogEntry {
        let seq = (self.entries.len() as u64) + 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after unix epoch")
            .as_millis();

        let (scrubbed_msg, redactions, threat_tags, risk_score) =
            engine.scrub_and_tag(&raw.message);

        let level_upper = raw.level.to_uppercase();
        let source_ip_hash = raw.source_ip.as_deref().map(|ip| engine.hmac_short(ip));
        let prev_hash = self.last_hash.clone();
        let entry_hash = Self::compute_entry_hash(
            seq,
            timestamp_ms,
            &raw.service,
            &level_upper,
            &scrubbed_msg,
            &prev_hash,
        );

        let entry = MutatedLogEntry {
            seq,
            timestamp_ms,
            service: raw.service,
            level: level_upper,
            message: scrubbed_msg,
            source_ip_hash,
            redactions_applied: redactions,
            threat_tags,
            risk_score,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };

        self.last_hash = entry_hash;
        self.entries.push(entry.clone());
        entry
    }

    fn verify_chain(&self) -> ChainVerification {
        let mut expected_prev = GENESIS_HASH.to_string();

        for entry in &self.entries {
            if entry.prev_hash != expected_prev {
                return ChainVerification {
                    valid: false,
                    total_entries: self.entries.len(),
                    broken_at_seq: Some(entry.seq),
                    reason: Some("prev_hash mismatch (broken link)".to_string()),
                };
            }

            let recomputed = Self::compute_entry_hash(
                entry.seq,
                entry.timestamp_ms,
                &entry.service,
                &entry.level,
                &entry.message,
                &entry.prev_hash,
            );
            if entry.entry_hash != recomputed {
                return ChainVerification {
                    valid: false,
                    total_entries: self.entries.len(),
                    broken_at_seq: Some(entry.seq),
                    reason: Some("entry_hash mismatch (log payload tampered)".to_string()),
                };
            }

            expected_prev = entry.entry_hash.clone();
        }

        ChainVerification {
            valid: true,
            total_entries: self.entries.len(),
            broken_at_seq: None,
            reason: None,
        }
    }
}

struct AppState {
    engine: MutatorEngine,
    ledger: Mutex<AuditLedger>,
}

async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let ledger = state.ledger.lock().expect("ledger lock");
    Json(HealthResponse {
        status: "ok",
        entries_chained: ledger.entries.len(),
    })
}

async fn mutate_log(
    State(state): State<Arc<AppState>>,
    Json(raw): Json<RawLogEvent>,
) -> Json<MutatedLogEntry> {
    let mut ledger = state.ledger.lock().expect("ledger lock");
    Json(ledger.append(&state.engine, raw))
}

async fn mutate_batch(
    State(state): State<Arc<AppState>>,
    Json(events): Json<Vec<RawLogEvent>>,
) -> Json<BatchMutateResponse> {
    let mut ledger = state.ledger.lock().expect("ledger lock");
    let entries: Vec<MutatedLogEntry> = events
        .into_iter()
        .map(|ev| ledger.append(&state.engine, ev))
        .collect();
    Json(BatchMutateResponse {
        processed: entries.len(),
        entries,
    })
}

async fn get_logs(State(state): State<Arc<AppState>>) -> Json<Vec<MutatedLogEntry>> {
    let ledger = state.ledger.lock().expect("ledger lock");
    Json(ledger.entries.clone())
}

async fn verify_chain(State(state): State<Arc<AppState>>) -> Json<ChainVerification> {
    let ledger = state.ledger.lock().expect("ledger lock");
    Json(ledger.verify_chain())
}

async fn simulate_tamper(
    State(state): State<Arc<AppState>>,
    Path(seq): Path<u64>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let mut ledger = state.ledger.lock().expect("ledger lock");
    let Some(target) = ledger.entries.iter_mut().find(|e| e.seq == seq) else {
        return Err(StatusCode::NOT_FOUND);
    };
    target.message.push_str(" [TAMPERED]");
    Ok(Json(serde_json::json!({
        "tampered_seq": seq,
        "note": "Modified stored log message without updating hash chain."
    })))
}

#[tokio::main]
async fn main() {
    let hmac_key = std::env::var("LOG_HMAC_KEY")
        .unwrap_or_else(|_| "portfolio-zero-trust-log-key".to_string())
        .into_bytes();

    let state = Arc::new(AppState {
        engine: MutatorEngine::new(hmac_key),
        ledger: Mutex::new(AuditLedger::new()),
    });

    let app = Router::new()
        .route("/health", get(health))
        .route("/mutate", post(mutate_log))
        .route("/mutate/batch", post(mutate_batch))
        .route("/logs", get(get_logs))
        .route("/chain/verify", get(verify_chain))
        .route("/chain/simulate-tamper/{seq}", post(simulate_tamper))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8000")
        .await
        .expect("bind port 8000");
    println!("Rust Log Mutator listening on http://127.0.0.1:8000");
    axum::serve(listener, app).await.expect("serve axum");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_redaction_and_email_pseudonymization() {
        let engine = MutatorEngine::new(b"test-hmac-secret".to_vec());
        let raw = "User alice@acme.com logged in with password=SuperSecret99 key=AKIAIOSFODNN7EXAMPLE Bearer eyJhbGciOiJIUzI1NiJ9.abc.xyz ssn=123-45-6789 card=4532-1111-2222-3333";
        let (scrubbed, redactions, tags, risk) = engine.scrub_and_tag(raw);

        assert!(!scrubbed.contains("alice@acme.com"));
        assert!(!scrubbed.contains("SuperSecret99"));
        assert!(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!scrubbed.contains("123-45-6789"));
        assert!(!scrubbed.contains("4532-1111-2222-3333"));
        assert!(scrubbed.contains("[EMAIL_HASH:"));
        assert!(scrubbed.contains("[REDACTED:AWS_KEY]"));
        assert!(scrubbed.contains("[REDACTED:TOKEN]"));
        assert!(scrubbed.contains("[REDACTED:SSN]"));
        assert!(scrubbed.contains("[REDACTED:CARD]"));
        assert!(tags.contains(&"SECRET_EXPOSURE".to_string()));
        assert!(risk >= 30);
        assert!(redactions.len() >= 5);

        let (scrubbed_again, _, _, _) = engine.scrub_and_tag("Retry for ALICE@acme.com");
        let h1 = scrubbed.split("[EMAIL_HASH:").nth(1).unwrap().split(']').next().unwrap();
        let h2 = scrubbed_again.split("[EMAIL_HASH:").nth(1).unwrap().split(']').next().unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_threat_tagging_and_risk_score() {
        let engine = MutatorEngine::new(b"test-hmac-secret".to_vec());
        let raw = "Failed password for invalid user; payload=' OR 1=1 ../../etc/passwd";
        let (_, _, tags, risk) = engine.scrub_and_tag(raw);

        assert!(tags.contains(&"SQL_INJECTION".to_string()));
        assert!(tags.contains(&"PATH_TRAVERSAL".to_string()));
        assert!(tags.contains(&"BRUTE_FORCE".to_string()));
        assert_eq!(risk, 100);
    }

    #[test]
    fn test_hash_chain_and_tamper_detection() {
        let engine = MutatorEngine::new(b"test-hmac-secret".to_vec());
        let mut ledger = AuditLedger::new();

        for i in 1..=3 {
            ledger.append(
                &engine,
                RawLogEvent {
                    service: "auth-api".to_string(),
                    level: "info".to_string(),
                    message: format!("Event #{} ok", i),
                    source_ip: Some("10.0.0.5".to_string()),
                },
            );
        }

        let check_ok = ledger.verify_chain();
        assert!(check_ok.valid);
        assert_eq!(check_ok.total_entries, 3);

        ledger.entries[1].message = "Event #2 rewritten by attacker".to_string();
        let check_bad = ledger.verify_chain();
        assert!(!check_bad.valid);
        assert_eq!(check_bad.broken_at_seq, Some(2));
    }
}
