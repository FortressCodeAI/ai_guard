use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing_subscriber::EnvFilter;

#[derive(Serialize)]
struct ShieldEvent<'a> {
    ts_secs: u64,
    event: &'a str,
    subject: &'a str,
    detail: &'a str,
}

pub fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .try_init();
}

pub fn emit_event(event: &str, subject: &str, detail: &str) {
    let ts_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let payload = ShieldEvent {
        ts_secs,
        event,
        subject,
        detail,
    };

    if let Ok(line) = serde_json::to_string(&payload) {
        tracing::warn!(target: "ai_guard", "{}", line);
    }
}