//! Message formatters for Telegram HTML, WhatsApp Webhook JSON, and Checkmk-styled SMTP HTML emails.

use crate::NotifierError;
use crate::providers::WhatsAppChannelConfig;
use crate::rules::{NotificationContext, NotificationEventKind, classify_event};

fn status_badge(kind: NotificationEventKind) -> (&'static str, &'static str) {
    match kind {
        NotificationEventKind::HostDown | NotificationEventKind::ServiceCrit => ("🔴", "#ff3232"),
        NotificationEventKind::ServiceWarn => ("🟡", "#ffd703"),
        NotificationEventKind::ServiceRecovery
        | NotificationEventKind::HostUp
        | NotificationEventKind::ProxyRecovery => ("🟢", "#13d389"),
        NotificationEventKind::ProxyFailover => ("🟠", "#ff8800"),
        NotificationEventKind::ServiceUnknown | NotificationEventKind::Flapping => ("⚪", "#94a3b8"),
    }
}

pub fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Formats a notification subject line shared by email and spooler logs.
pub fn format_subject(ctx: &NotificationContext) -> String {
    let kind = classify_event(&ctx.event);
    let svc = ctx.event.service_name.as_deref().unwrap_or("HOST");
    format!("[RustMon {}] {} / {}", kind.label(), ctx.event.host_id, svc)
}

/// Formats a Telegram HTML message with status badge, branch, host, service, and detail link.
pub fn format_telegram_html(ctx: &NotificationContext, ui_base_url: Option<&str>) -> String {
    let kind = classify_event(&ctx.event);
    let (icon, _) = status_badge(kind);
    let branch = ctx
        .branch_name
        .as_deref()
        .or(ctx.event.branch_id.as_deref())
        .unwrap_or("Central");
    let svc = ctx.event.service_name.as_deref().unwrap_or("Host Availability");
    let ts = ctx.event.occurred_utc.format("%Y-%m-%d %H:%M:%S UTC");

    let mut out = format!(
        "{icon} <b>RustMon {label}</b>\n\
         <b>Cabang:</b> {branch}\n\
         <b>Host:</b> <code>{host}</code>\n\
         <b>Service:</b> <code>{svc}</code>\n\
         <b>Source:</b> {source} ({state_type})\n\
         <b>Detail:</b> {summary}\n\
         <b>Waktu:</b> {ts}",
        label = escape_html(kind.label()),
        branch = escape_html(branch),
        host = escape_html(&ctx.event.host_id),
        svc = escape_html(svc),
        source = escape_html(ctx.event.source.as_str()),
        state_type = escape_html(ctx.event.state_type.as_str()),
        summary = escape_html(&ctx.event.summary),
    );

    if let Some(base) = ui_base_url {
        let base = base.trim_end_matches('/');
        out.push_str(&format!(
            "\n<a href=\"{}/hosts/{}\">Buka di RustMon</a>",
            escape_html(base),
            escape_html(&ctx.event.host_id)
        ));
    }
    out
}

/// Formats a concise WhatsApp alert message.
pub fn format_whatsapp_text(ctx: &NotificationContext) -> String {
    let kind = classify_event(&ctx.event);
    let (icon, _) = status_badge(kind);
    let branch = ctx
        .branch_name
        .as_deref()
        .or(ctx.event.branch_id.as_deref())
        .unwrap_or("Central");
    let svc = ctx.event.service_name.as_deref().unwrap_or("Host Availability");
    let ts = ctx.event.occurred_utc.format("%Y-%m-%d %H:%M:%S UTC");

    format!(
        "{icon} *RustMon {label}*\n\
         Cabang: {branch}\n\
         Host: {host}\n\
         Service: {svc}\n\
         Detail: {summary}\n\
         Waktu: {ts}",
        label = kind.label(),
        host = ctx.event.host_id,
        summary = ctx.event.summary,
    )
}

/// Formats a Checkmk-styled HTML email + plain-text fallback.
pub fn format_smtp_email(
    ctx: &NotificationContext,
    ui_base_url: Option<&str>,
) -> (String, String, String) {
    let subject = format_subject(ctx);
    let plain = format_whatsapp_text(ctx);
    let kind = classify_event(&ctx.event);
    let (_, color) = status_badge(kind);
    let branch = ctx
        .branch_name
        .as_deref()
        .or(ctx.event.branch_id.as_deref())
        .unwrap_or("Central");
    let svc = ctx.event.service_name.as_deref().unwrap_or("Host Availability");
    let ts = ctx.event.occurred_utc.format("%Y-%m-%d %H:%M:%S UTC");
    let link_row = ui_base_url
        .map(|b| {
            let url = format!("{}/hosts/{}", b.trim_end_matches('/'), ctx.event.host_id);
            format!(
                "<p style=\"margin-top:16px;\"><a href=\"{0}\" style=\"background:#13d389;color:#0f172a;padding:8px 14px;text-decoration:none;border-radius:4px;font-weight:bold;\">Open Host in RustMon</a></p>",
                escape_html(&url)
            )
        })
        .unwrap_or_default();

    let html = format!(
        "<!DOCTYPE html><html><body style=\"font-family:Segoe UI,Arial,sans-serif;background:#111827;color:#e5e7eb;padding:16px;\">\
         <div style=\"max-width:640px;margin:0 auto;background:#1f2937;border-radius:6px;overflow:hidden;border:1px solid #374151;\">\
         <div style=\"background:{color};color:#0f172a;padding:12px 18px;font-weight:700;font-size:15px;\">RustMon Alert: {label}</div>\
         <div style=\"padding:18px;\">\
         <table style=\"width:100%;border-collapse:collapse;font-size:13px;\">\
         <tr><td style=\"padding:6px 0;color:#9ca3af;width:130px;\">Cabang</td><td style=\"padding:6px 0;font-weight:600;\">{branch}</td></tr>\
         <tr><td style=\"padding:6px 0;color:#9ca3af;\">Host</td><td style=\"padding:6px 0;font-weight:600;\">{host}</td></tr>\
         <tr><td style=\"padding:6px 0;color:#9ca3af;\">Service</td><td style=\"padding:6px 0;\">{svc}</td></tr>\
         <tr><td style=\"padding:6px 0;color:#9ca3af;\">Source</td><td style=\"padding:6px 0;\">{source} ({state_type})</td></tr>\
         <tr><td style=\"padding:6px 0;color:#9ca3af;\">Output</td><td style=\"padding:6px 0;\">{summary}</td></tr>\
         <tr><td style=\"padding:6px 0;color:#9ca3af;\">Timestamp</td><td style=\"padding:6px 0;\">{ts}</td></tr>\
         </table>{link_row}</div></div></body></html>",
        label = escape_html(kind.label()),
        branch = escape_html(branch),
        host = escape_html(&ctx.event.host_id),
        svc = escape_html(svc),
        source = escape_html(ctx.event.source.as_str()),
        state_type = escape_html(ctx.event.state_type.as_str()),
        summary = escape_html(&ctx.event.summary),
    );

    (subject, plain, html)
}

/// Formats multiple alerts collected inside a bulk grouping window into a single summary message.
pub fn format_bulk_notification(
    provider: &str,
    items: &[NotificationContext],
) -> (String, String, Option<String>) {
    let count = items.len();
    let subject = format!("[RustMon BULK] {count} alerts grouped");
    let mut lines = Vec::with_capacity(count);
    for ctx in items {
        let kind = classify_event(&ctx.event);
        let svc = ctx.event.service_name.as_deref().unwrap_or("HOST");
        lines.push(format!(
            "- [{}] {} / {} ({})",
            kind.label(),
            ctx.event.host_id,
            svc,
            ctx.event.summary
        ));
    }

    if provider == "telegram" {
        let mut html = format!("📦 <b>RustMon Bulk Alerts ({count})</b>\n");
        for l in &lines {
            html.push_str(&escape_html(l));
            html.push('\n');
        }
        (subject, html, None)
    } else if provider == "smtp" {
        let plain = format!("RustMon Bulk Alerts ({count}):\n{}", lines.join("\n"));
        let mut list_html = String::new();
        for l in &lines {
            list_html.push_str(&format!("<li>{}</li>", escape_html(l)));
        }
        let html = format!(
            "<!DOCTYPE html><html><body style=\"font-family:Segoe UI,Arial,sans-serif;background:#111827;color:#e5e7eb;padding:16px;\">\
             <div style=\"max-width:640px;margin:0 auto;background:#1f2937;border-radius:6px;padding:18px;border:1px solid #374151;\">\
             <h3 style=\"margin-top:0;color:#ffd703;\">RustMon Bulk Alerts ({count})</h3>\
             <ul>{list_html}</ul></div></body></html>"
        );
        (subject, plain, Some(html))
    } else {
        let text = format!("📦 *RustMon Bulk Alerts ({count})*\n{}", lines.join("\n"));
        (subject, text, None)
    }
}

/// Renders the JSON webhook payload for WAHA, Evolution API, Fonnte, or a custom `{{target}}`/`{{message}}` template.
pub fn render_whatsapp_payload(
    cfg: &WhatsAppChannelConfig,
    target: &str,
    message: &str,
) -> Result<String, NotifierError> {
    if let Some(ref tpl) = cfg.payload_template
        && !tpl.trim().is_empty()
    {
        let target_escaped = escape_json_inner(target)?;
        let msg_escaped = escape_json_inner(message)?;
        let rendered = tpl
            .replace("{{target}}", &target_escaped)
            .replace("{{message}}", &msg_escaped);
        return Ok(rendered);
    }

    let val = match cfg.preset.to_ascii_lowercase().as_str() {
        "waha" => {
            let chat_id = if target.contains('@') {
                target.to_string()
            } else {
                format!("{target}@c.us")
            };
            serde_json::json!({
                "chatId": chat_id,
                "text": message,
                "session": cfg.session.as_deref().unwrap_or("default")
            })
        }
        "evolution" => serde_json::json!({
            "number": target,
            "text": message
        }),
        _ => serde_json::json!({
            "target": target,
            "message": message
        }),
    };

    Ok(serde_json::to_string(&val)?)
}

fn escape_json_inner(s: &str) -> Result<String, NotifierError> {
    let quoted = serde_json::to_string(s)?;
    Ok(quoted[1..quoted.len() - 1].to_string())
}
