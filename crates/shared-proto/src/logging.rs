//! Lightweight `tracing` stderr subscriber honoring `RUST_LOG` without external dependencies.

use chrono::Utc;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

struct StderrSubscriber {
    max_level: Level,
    sqlx_level: Level,
    next_id: AtomicU64,
}

impl StderrSubscriber {
    fn from_env() -> Self {
        let raw = std::env::var("RUST_LOG").unwrap_or_else(|_| "info,sqlx=warn".to_string());
        let mut max_level = Level::INFO;
        let mut sqlx_level = Level::WARN;

        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Some((target, lvl)) = part.split_once('=') {
                if target.eq_ignore_ascii_case("sqlx")
                    && let Some(parsed) = parse_level(lvl)
                {
                    sqlx_level = parsed;
                }
            } else if let Some(parsed) = parse_level(part) {
                max_level = parsed;
            }
        }

        Self {
            max_level,
            sqlx_level,
            next_id: AtomicU64::new(1),
        }
    }
}

fn parse_level(raw: &str) -> Option<Level> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "trace" => Some(Level::TRACE),
        "debug" => Some(Level::DEBUG),
        "info" => Some(Level::INFO),
        "warn" | "warning" => Some(Level::WARN),
        "error" => Some(Level::ERROR),
        _ => None,
    }
}

#[derive(Default)]
struct FieldVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

impl Subscriber for StderrSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let limit = if metadata.target().starts_with("sqlx") {
            self.sqlx_level
        } else {
            self.max_level
        };
        *metadata.level() <= limit
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).max(1);
        Id::from_u64(id)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}
    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut visitor = FieldVisitor::default();
        event.record(&mut visitor);

        let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
        let lvl = event.metadata().level();
        let target = event.metadata().target();
        let msg = visitor.message.unwrap_or_default();

        if visitor.fields.is_empty() {
            eprintln!("{ts} {lvl:<5} {target}: {msg}");
        } else {
            eprintln!("{ts} {lvl:<5} {target}: {msg} {}", visitor.fields.join(" "));
        }
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

/// Installs the global stderr `tracing` subscriber once (safe to call multiple times).
pub fn init_stderr_logging() {
    let _ = tracing::subscriber::set_global_default(StderrSubscriber::from_env());
}
