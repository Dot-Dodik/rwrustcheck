//! Notification rule evaluator, bulk grouping, escalation timer, and persistent SQLite retry spooler.

use crate::NotifierError;
use crate::providers::NotificationTransport;
use crate::rules::{NotificationContext, RuleMatchSpec, rule_matches};
use crate::templates::{
    format_bulk_notification, format_smtp_email, format_subject, format_telegram_html,
    format_whatsapp_text,
};
use crate::timeperiod::{DEFAULT_TZ_OFFSET_SECS, is_in_timeperiod};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use storage::crypto::CredentialCipher;
use storage::repo_m3::{
    NewSpoolerItem, NotificationChannelRecord, UserRecord, check_escalation_target_status,
    enqueue_spooler_item, fetch_due_spooler_items, get_notification_channel, get_timeperiod,
    list_enabled_notification_rules, list_users_in_contact_group, mark_spooler_retry_or_failed,
    mark_spooler_sent,
};
use tokio::sync::{Mutex, mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

/// Exponential backoff delays in seconds for failed spooler deliveries.
const RETRY_BACKOFF_SECS: [i64; 4] = [10, 30, 120, 300];
/// Maximum retry attempts before marking a spooler entry `FAILED`.
pub const MAX_SPOOLER_RETRIES: i64 = 5;

#[derive(Debug, Clone)]
struct PendingEscalation {
    rule_id: String,
    channel_id: String,
    bulk_window_sec: i64,
    contact_group_id: String,
    ctx: NotificationContext,
    trigger_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct BulkBucket {
    rule_id: String,
    channel_id: String,
    provider: String,
    recipient: String,
    flush_at: DateTime<Utc>,
    items: Vec<NotificationContext>,
}

/// Orchestrates rule evaluation, bulk grouping, escalations, and persistent SQLite spooling.
pub struct NotifierEngine<T: NotificationTransport> {
    pool: SqlitePool,
    cipher: CredentialCipher,
    transport: Arc<T>,
    tz_offset_secs: i32,
    ui_base_url: Option<String>,
    escalations: Mutex<Vec<PendingEscalation>>,
    bulk_buckets: Mutex<HashMap<(String, String, String), BulkBucket>>,
}

impl<T: NotificationTransport + 'static> NotifierEngine<T> {
    pub fn new(
        pool: SqlitePool,
        cipher: CredentialCipher,
        transport: Arc<T>,
        tz_offset_secs: Option<i32>,
        ui_base_url: Option<String>,
    ) -> Self {
        Self {
            pool,
            cipher,
            transport,
            tz_offset_secs: tz_offset_secs.unwrap_or(DEFAULT_TZ_OFFSET_SECS),
            ui_base_url,
            escalations: Mutex::new(Vec::new()),
            bulk_buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Evaluates matching rules and either dispatches immediately, buffers for bulk, or schedules escalation.
    pub async fn dispatch_event(
        &self,
        ctx: NotificationContext,
        now: DateTime<Utc>,
    ) -> Result<usize, NotifierError> {
        if !ctx.event.should_notify {
            return Ok(0);
        }

        let rules = list_enabled_notification_rules(&self.pool).await?;
        let mut scheduled_or_enqueued = 0usize;

        for rule in rules {
            let match_spec: RuleMatchSpec = serde_json::from_str(&rule.match_json)?;
            if !rule_matches(&match_spec, &ctx)? {
                continue;
            }

            if !self.is_timeperiod_active(&rule.timeperiod_id, now).await? {
                continue;
            }

            if rule.escalate_after_min > 0 {
                let trigger_at = now + ChronoDuration::minutes(rule.escalate_after_min);
                self.escalations.lock().await.push(PendingEscalation {
                    rule_id: rule.id,
                    channel_id: rule.channel_id,
                    bulk_window_sec: rule.bulk_window_sec,
                    contact_group_id: rule.contact_group_id,
                    ctx: ctx.clone(),
                    trigger_at,
                });
                scheduled_or_enqueued += 1;
            } else {
                scheduled_or_enqueued += self
                    .enqueue_for_group(
                        &rule.id,
                        &rule.channel_id,
                        &rule.contact_group_id,
                        rule.bulk_window_sec,
                        &ctx,
                        now,
                    )
                    .await?;
            }
        }

        Ok(scheduled_or_enqueued)
    }

    /// Evaluates due escalations and dispatches only if the target is still in problem state and unacknowledged.
    pub async fn process_escalations_at(&self, now: DateTime<Utc>) -> Result<usize, NotifierError> {
        let due: Vec<PendingEscalation> = {
            let mut guard = self.escalations.lock().await;
            let mut due_items = Vec::new();
            let mut remaining = Vec::with_capacity(guard.len());
            for item in guard.drain(..) {
                if item.trigger_at <= now {
                    due_items.push(item);
                } else {
                    remaining.push(item);
                }
            }
            *guard = remaining;
            due_items
        };

        let mut fired = 0usize;
        for item in due {
            let (still_problem, is_acked) = check_escalation_target_status(
                &self.pool,
                &item.ctx.event.host_id,
                item.ctx.event.service_name.as_deref(),
            )
            .await?;

            if still_problem && !is_acked {
                fired += self
                    .enqueue_for_group(
                        &item.rule_id,
                        &item.channel_id,
                        &item.contact_group_id,
                        item.bulk_window_sec,
                        &item.ctx,
                        now,
                    )
                    .await?;
            }
        }
        Ok(fired)
    }

    /// Flushes any bulk grouping buckets whose window has elapsed into `notification_spooler`.
    pub async fn flush_bulk_at(&self, now: DateTime<Utc>) -> Result<usize, NotifierError> {
        let ready: Vec<BulkBucket> = {
            let mut guard = self.bulk_buckets.lock().await;
            let ready_keys: Vec<(String, String, String)> = guard
                .iter()
                .filter(|(_, b)| b.flush_at <= now)
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::with_capacity(ready_keys.len());
            for k in ready_keys {
                if let Some(bucket) = guard.remove(&k) {
                    out.push(bucket);
                }
            }
            out
        };

        let mut flushed = 0usize;
        for bucket in ready {
            if bucket.items.is_empty() {
                continue;
            }
            let item = if bucket.items.len() == 1 {
                build_spooler_item(
                    &bucket.rule_id,
                    &bucket.channel_id,
                    &bucket.provider,
                    &bucket.recipient,
                    &bucket.items[0],
                    self.ui_base_url.as_deref(),
                    now,
                )
            } else {
                let (subject, body_text, body_html) =
                    format_bulk_notification(&bucket.provider, &bucket.items);
                NewSpoolerItem {
                    rule_id: bucket.rule_id,
                    channel_id: bucket.channel_id,
                    recipient: bucket.recipient,
                    subject,
                    body_text,
                    body_html,
                    next_retry_utc: now.to_rfc3339(),
                }
            };
            enqueue_spooler_item(&self.pool, &item).await?;
            flushed += 1;
        }
        Ok(flushed)
    }

    /// Attempts delivery for all due `PENDING` spooler rows, applying exponential backoff on failure.
    pub async fn process_due_spooler_at(&self, now: DateTime<Utc>) -> Result<usize, NotifierError> {
        let due = fetch_due_spooler_items(&self.pool, &now.to_rfc3339(), 50).await?;
        let mut delivered = 0usize;

        for row in due {
            let Some(channel) = get_notification_channel(&self.pool, &row.channel_id).await? else {
                mark_spooler_retry_or_failed(
                    &self.pool,
                    row.id,
                    MAX_SPOOLER_RETRIES,
                    &now.to_rfc3339(),
                    "notification channel not found",
                    MAX_SPOOLER_RETRIES,
                )
                .await?;
                continue;
            };
            if channel.is_enabled == 0 {
                continue;
            }

            let secret = self.cipher.decrypt_str(&channel.secret_b64)?;
            match self
                .transport
                .deliver(
                    &channel.id,
                    &channel.provider,
                    &channel.config_json,
                    &secret,
                    &row.recipient,
                    &row.subject,
                    &row.body_text,
                    row.body_html.as_deref(),
                )
                .await
            {
                Ok(()) => {
                    mark_spooler_sent(&self.pool, row.id, &now.to_rfc3339()).await?;
                    delivered += 1;
                }
                Err(err) => {
                    let next_retry_count = row.retry_count + 1;
                    let delay_idx = usize::try_from(row.retry_count)
                        .unwrap_or(RETRY_BACKOFF_SECS.len() - 1)
                        .min(RETRY_BACKOFF_SECS.len() - 1);
                    let delay_secs = RETRY_BACKOFF_SECS[delay_idx];
                    let next_retry = (now + ChronoDuration::seconds(delay_secs)).to_rfc3339();
                    warn!(
                        spooler_id = row.id,
                        channel_id = %channel.id,
                        retry = next_retry_count,
                        error = %err,
                        "notification delivery failed; scheduled retry"
                    );
                    mark_spooler_retry_or_failed(
                        &self.pool,
                        row.id,
                        next_retry_count,
                        &next_retry,
                        &err.to_string(),
                        MAX_SPOOLER_RETRIES,
                    )
                    .await?;
                }
            }
        }

        Ok(delivered)
    }

    /// Spawns the background notifier loop processing incoming events, bulk flushes, escalations, and spooler retries.
    pub fn spawn(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<NotificationContext>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    maybe_ctx = rx.recv() => {
                        match maybe_ctx {
                            Some(ctx) => {
                                let now = Utc::now();
                                if let Err(err) = self.dispatch_event(ctx, now).await {
                                    error!(error = %err, "failed to dispatch notification event");
                                }
                                if let Err(err) = self.process_due_spooler_at(now).await {
                                    error!(error = %err, "failed to process notification spooler");
                                }
                            }
                            None => break,
                        }
                    }
                    _ = ticker.tick() => {
                        let now = Utc::now();
                        if let Err(err) = self.flush_bulk_at(now).await {
                            error!(error = %err, "bulk flush error");
                        }
                        if let Err(err) = self.process_escalations_at(now).await {
                            error!(error = %err, "escalation tick error");
                        }
                        if let Err(err) = self.process_due_spooler_at(now).await {
                            error!(error = %err, "spooler retry tick error");
                        }
                    }
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }

            // Graceful drain on shutdown: flush buffered alerts into persistent SQLite spooler.
            rx.close();
            while let Some(ctx) = rx.recv().await {
                let _ = self.dispatch_event(ctx, Utc::now()).await;
            }
            let _ = self
                .flush_bulk_at(Utc::now() + ChronoDuration::hours(24))
                .await;
            let _ = self.process_due_spooler_at(Utc::now()).await;
            info!("notifier worker stopped cleanly");
        })
    }

    async fn is_timeperiod_active(
        &self,
        timeperiod_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, NotifierError> {
        let Some(tp) = get_timeperiod(&self.pool, timeperiod_id).await? else {
            return Ok(false);
        };
        is_in_timeperiod(&tp.rules_json, now, self.tz_offset_secs)
    }

    async fn enqueue_for_group(
        &self,
        rule_id: &str,
        channel_id: &str,
        contact_group_id: &str,
        bulk_window_sec: i64,
        ctx: &NotificationContext,
        now: DateTime<Utc>,
    ) -> Result<usize, NotifierError> {
        let Some(channel) = get_notification_channel(&self.pool, channel_id).await? else {
            return Ok(0);
        };
        if channel.is_enabled == 0 {
            return Ok(0);
        }

        let users = list_users_in_contact_group(&self.pool, contact_group_id).await?;
        let mut count = 0usize;

        for user in users {
            if !self
                .is_timeperiod_active(&user.personal_timeperiod, now)
                .await?
            {
                continue;
            }
            let Some(recipient) = recipient_for_channel(&user, &channel) else {
                continue;
            };

            if bulk_window_sec > 0 {
                let key = (
                    rule_id.to_string(),
                    channel.id.clone(),
                    recipient.clone(),
                );
                let mut guard = self.bulk_buckets.lock().await;
                let entry = guard.entry(key).or_insert_with(|| BulkBucket {
                    rule_id: rule_id.to_string(),
                    channel_id: channel.id.clone(),
                    provider: channel.provider.clone(),
                    recipient,
                    flush_at: now + ChronoDuration::seconds(bulk_window_sec),
                    items: Vec::new(),
                });
                entry.items.push(ctx.clone());
                count += 1;
            } else {
                let item = build_spooler_item(
                    rule_id,
                    &channel.id,
                    &channel.provider,
                    &recipient,
                    ctx,
                    self.ui_base_url.as_deref(),
                    now,
                );
                enqueue_spooler_item(&self.pool, &item).await?;
                count += 1;
            }
        }

        Ok(count)
    }
}

fn recipient_for_channel(user: &UserRecord, channel: &NotificationChannelRecord) -> Option<String> {
    match channel.provider.as_str() {
        "telegram" if user.notify_telegram != 0 => user
            .telegram_chat_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        "whatsapp" if user.notify_whatsapp != 0 => user
            .whatsapp_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        "smtp" if user.notify_email != 0 => user
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        _ => None,
    }
}

fn build_spooler_item(
    rule_id: &str,
    channel_id: &str,
    provider: &str,
    recipient: &str,
    ctx: &NotificationContext,
    ui_base_url: Option<&str>,
    now: DateTime<Utc>,
) -> NewSpoolerItem {
    let (subject, body_text, body_html) = match provider {
        "telegram" => (
            format_subject(ctx),
            format_telegram_html(ctx, ui_base_url),
            None,
        ),
        "smtp" => {
            let (subj, plain, html) = format_smtp_email(ctx, ui_base_url);
            (subj, plain, Some(html))
        }
        _ => (format_subject(ctx), format_whatsapp_text(ctx), None),
    };

    NewSpoolerItem {
        rule_id: rule_id.to_string(),
        channel_id: channel_id.to_string(),
        recipient: recipient.to_string(),
        subject,
        body_text,
        body_html,
        next_retry_utc: now.to_rfc3339(),
    }
}
