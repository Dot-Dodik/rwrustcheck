//! Checkmk 2.x compatible HTTPS Agent Receiver (default port 8000) for `cmkagent register`
//! and automatic mTLS certificate renewal (`renew_certificate`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use poller_net::mtls_pki::{
    build_receiver_tls_server_config, decode_pem, extract_cert_single_cn,
    generate_ca_and_site_identity, sign_agent_csr_pem,
};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use storage::crypto::CredentialCipher;
use storage::repo::{list_hosts, verify_api_token};
use storage::repo_m3::{get_user_by_username, resolve_accessible_folder_ids};
use storage::repo_tls::{
    bind_host_tls_registration, load_agent_ca_state, save_agent_ca_state,
    update_renewed_agent_cert,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use web_api::auth::{Role, verify_password};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const RECEIVER_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Loaded in-memory Root CA + site certificate material shared between the receiver and pull poller.
#[derive(Clone)]
pub struct SitePkiRuntime {
    pub ca_cert_pem: String,
    pub ca_cert_der: Vec<u8>,
    pub ca_key_pkcs8_der: Vec<u8>,
    pub site_cert_pem: String,
    pub site_cert_der: Vec<u8>,
    pub site_key_pkcs8_der: Vec<u8>,
}

impl SitePkiRuntime {
    /// Loads existing CA/Site PKI from SQLite or generates & persists a new pair on first boot.
    pub async fn load_or_init(pool: &SqlitePool, cipher: &CredentialCipher) -> Result<Self, String> {
        if let Some(rec) = load_agent_ca_state(pool, cipher)
            .await
            .map_err(|e| format!("failed loading agent CA state: {e}"))?
        {
            let ca_cert_der = decode_pem(&rec.ca_cert_pem, "CERTIFICATE")?;
            let site_cert_der = decode_pem(&rec.site_cert_pem, "CERTIFICATE")?;
            return Ok(Self {
                ca_cert_pem: rec.ca_cert_pem,
                ca_cert_der,
                ca_key_pkcs8_der: rec.ca_key_pkcs8_der,
                site_cert_pem: rec.site_cert_pem,
                site_cert_der,
                site_key_pkcs8_der: rec.site_key_pkcs8_der,
            });
        }

        let generated = generate_ca_and_site_identity()?;
        save_agent_ca_state(
            pool,
            cipher,
            &generated.ca_cert_pem,
            &generated.ca_key_pkcs8_der,
            &generated.site_cert_pem,
            &generated.site_key_pkcs8_der,
        )
        .await
        .map_err(|e| format!("failed persisting agent CA state: {e}"))?;

        let ca_cert_der = decode_pem(&generated.ca_cert_pem, "CERTIFICATE")?;
        let site_cert_der = decode_pem(&generated.site_cert_pem, "CERTIFICATE")?;
        info!("initialized internal Checkmk mTLS Root CA and site receiver identity");
        Ok(Self {
            ca_cert_pem: generated.ca_cert_pem,
            ca_cert_der,
            ca_key_pkcs8_der: generated.ca_key_pkcs8_der,
            site_cert_pem: generated.site_cert_pem,
            site_cert_der,
            site_key_pkcs8_der: generated.site_key_pkcs8_der,
        })
    }
}

#[derive(Deserialize)]
struct RegisterExistingRequest {
    uuid: String,
    csr: String,
    host_name: String,
}

#[derive(Serialize)]
struct RegisterExistingResponse {
    root_cert: String,
    agent_cert: String,
    connection_mode: &'static str,
}

#[derive(Deserialize)]
struct RenewCertificateRequest {
    csr: String,
}

#[derive(Serialize)]
struct RenewCertificateResponse {
    agent_cert: String,
}

#[derive(Serialize)]
struct ReceiverErrorDetail {
    detail: String,
}

/// Runs the HTTPS Checkmk Agent Receiver loop until `shutdown` signals `true`.
pub async fn run_agent_receiver_loop(
    listener: TcpListener,
    pool: SqlitePool,
    pki: SitePkiRuntime,
    reload_tx: watch::Sender<u64>,
    force_check_tx: mpsc::Sender<String>,
    mut shutdown: watch::Receiver<bool>,
) {
    let tls_cfg = match build_receiver_tls_server_config(
        &pki.ca_cert_der,
        &pki.site_cert_der,
        &pki.site_key_pkcs8_der,
    ) {
        Ok(c) => c,
        Err(err) => {
            warn!(error = %err, "failed to initialize agent receiver TLS config");
            return;
        }
    };
    let acceptor = TlsAcceptor::from(tls_cfg);
    let pki = Arc::new(pki);
    let mut in_flight = JoinSet::new();

    if let Ok(local) = listener.local_addr() {
        info!(bind_addr = %local, "Checkmk mTLS Agent Receiver HTTPS listening");
    }

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                while in_flight.try_join_next().is_some() {}
                match accept_res {
                    Ok((stream, _peer)) => {
                        if in_flight.len() >= 128 {
                            continue;
                        }
                        let acc = acceptor.clone();
                        let p = pool.clone();
                        let pki_ref = Arc::clone(&pki);
                        let rel = reload_tx.clone();
                        let fc = force_check_tx.clone();
                        in_flight.spawn(async move {
                            if let Err(err) = handle_tls_connection(acc, stream, p, pki_ref, rel, fc).await {
                                debug!(error = %err, "agent receiver connection closed");
                            }
                        });
                    }
                    Err(err) => {
                        warn!(error = %err, "agent receiver accept failed");
                    }
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }

    while in_flight.join_next().await.is_some() {}
    info!("Checkmk mTLS Agent Receiver stopped cleanly");
}

async fn handle_tls_connection(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    pool: SqlitePool,
    pki: Arc<SitePkiRuntime>,
    reload_tx: watch::Sender<u64>,
    force_check_tx: mpsc::Sender<String>,
) -> Result<(), String> {
    let mut tls_stream = tokio::time::timeout(RECEIVER_IO_TIMEOUT, acceptor.accept(stream))
        .await
        .map_err(|_| "TLS accept timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let peer_cert_cn = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|c| extract_cert_single_cn(c.as_ref()).ok());

    let Some(req) = tokio::time::timeout(RECEIVER_IO_TIMEOUT, read_http_request(&mut tls_stream))
        .await
        .map_err(|_| "HTTP request read timed out".to_string())??
    else {
        // Client closed immediately after TLS handshake (normal for `fetch_server_cert_pem` TOFU check).
        return Ok(());
    };

    let resp = dispatch_http_request(req, peer_cert_cn, &pool, &pki, &reload_tx, &force_check_tx).await;
    write_http_response(&mut tls_stream, resp.0, &resp.1).await?;
    let _ = tls_stream.shutdown().await;
    Ok(())
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request<S: AsyncReadExt + Unpin>(
    stream: &mut S,
) -> Result<Option<ParsedHttpRequest>, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("HTTP headers exceed 16 KB limit".to_string());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("socket read failed: {e}"))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("truncated HTTP request headers".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_text = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| "HTTP headers are not valid UTF-8".to_string())?;
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next().ok_or_else(|| "missing HTTP request line".to_string())?;
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_string())?
        .to_ascii_uppercase();
    let raw_target = req_parts
        .next()
        .ok_or_else(|| "missing HTTP path".to_string())?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err("HTTP body exceeds 64 KB limit".to_string());
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let to_read = (content_len - body.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|e| format!("HTTP body read failed: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading HTTP body".to_string());
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn find_double_crlf(haystack: &[u8]) -> Option<usize> {
    haystack.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_http_response<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    status: u16,
    json_body: &str,
) -> Result<(), String> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json_body.len()
    );
    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| format!("write response head: {e}"))?;
    stream
        .write_all(json_body.as_bytes())
        .await
        .map_err(|e| format!("write response body: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush response: {e}"))?;
    Ok(())
}

fn err_resp(status: u16, detail: impl Into<String>) -> (u16, String) {
    let body = serde_json::to_string(&ReceiverErrorDetail {
        detail: detail.into(),
    })
    .unwrap_or_else(|_| r#"{"detail":"error"}"#.to_string());
    (status, body)
}

async fn dispatch_http_request(
    req: ParsedHttpRequest,
    peer_cert_cn: Option<String>,
    pool: &SqlitePool,
    pki: &SitePkiRuntime,
    reload_tx: &watch::Sender<u64>,
    force_check_tx: &mpsc::Sender<String>,
) -> (u16, String) {
    if req.method != "POST" {
        return err_resp(405, "Only POST is supported on agent-receiver");
    }

    let segs: Vec<&str> = req
        .path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    match segs.as_slice() {
        [_site, "agent-receiver", "register_existing"] => {
            handle_register_existing(&req, false, pool, pki, reload_tx, force_check_tx).await
        }
        [_site, "agent-receiver", "register_existing_token"] => {
            handle_register_existing(&req, true, pool, pki, reload_tx, force_check_tx).await
        }
        [_site, "agent-receiver", "renew_certificate", uuid_param] => {
            handle_renew_certificate(&req, uuid_param, peer_cert_cn.as_deref(), pool, pki).await
        }
        _ => err_resp(404, format!("Unknown agent-receiver path '{}'", req.path)),
    }
}

enum AuthScopeResult {
    GlobalAdmin,
    ScopedFolders(std::collections::HashSet<String>),
    TokenBoundHost(Option<String>),
}

async fn authorize_registration(
    headers: &HashMap<String, String>,
    use_token: bool,
    pool: &SqlitePool,
) -> Result<AuthScopeResult, (u16, String)> {
    let raw_auth = headers
        .get("authorization")
        .map(String::as_str)
        .unwrap_or("");

    if use_token {
        let token = raw_auth
            .strip_prefix("CMK-TOKEN ")
            .or_else(|| raw_auth.strip_prefix("cmk-token "))
            .or_else(|| raw_auth.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| err_resp(401, "Missing CMK-TOKEN authorization header"))?;

        let tok_rec = verify_api_token(pool, token)
            .await
            .map_err(|e| err_resp(500, format!("Token verification error: {e}")))?
            .ok_or_else(|| err_resp(401, "Invalid or inactive registration token"))?;

        if tok_rec.scope != "agent_push" {
            return Err(err_resp(403, "Token scope must be 'agent_push'"));
        }
        return Ok(AuthScopeResult::TokenBoundHost(tok_rec.bound_host_id));
    }

    let b64_creds = raw_auth
        .strip_prefix("Basic ")
        .or_else(|| raw_auth.strip_prefix("basic "))
        .map(str::trim)
        .ok_or_else(|| err_resp(401, "Missing Basic authentication header"))?;
    let decoded = B64
        .decode(b64_creds)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| err_resp(401, "Invalid Basic auth encoding"))?;
    let (username, password) = decoded
        .split_once(':')
        .ok_or_else(|| err_resp(401, "Malformed Basic auth credentials"))?;

    let user = get_user_by_username(pool, username.trim())
        .await
        .map_err(|e| err_resp(500, format!("User lookup failed: {e}")))?
        .ok_or_else(|| err_resp(401, "Invalid username or password"))?;

    if user.is_active == 0 {
        return Err(err_resp(401, "User account disabled"));
    }

    let pw_ok = verify_password(password.to_string(), user.password_hash)
        .await
        .map_err(|e| err_resp(500, format!("Password verify error: {e}")))?;
    if !pw_ok {
        return Err(err_resp(401, "Invalid username or password"));
    }

    let role = Role::from_db(&user.role).ok_or_else(|| err_resp(403, "Unknown user role"))?;
    if !role.can_edit_scoped_hosts() {
        return Err(err_resp(
            403,
            "User role cannot register hosts (requires SuperAdmin, SysAdmin, or BranchAdmin)",
        ));
    }

    if role == Role::BranchAdmin {
        let folders = resolve_accessible_folder_ids(pool, &user.id)
            .await
            .map_err(|e| err_resp(500, format!("Scope lookup failed: {e}")))?;
        return Ok(AuthScopeResult::ScopedFolders(folders));
    }
    Ok(AuthScopeResult::GlobalAdmin)
}

async fn handle_register_existing(
    req: &ParsedHttpRequest,
    use_token: bool,
    pool: &SqlitePool,
    pki: &SitePkiRuntime,
    reload_tx: &watch::Sender<u64>,
    force_check_tx: &mpsc::Sender<String>,
) -> (u16, String) {
    let auth_scope = match authorize_registration(&req.headers, use_token, pool).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let payload: RegisterExistingRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(e) => return err_resp(400, format!("Invalid register_existing JSON: {e}")),
    };

    let clean_uuid = payload.uuid.trim().to_ascii_lowercase();
    let clean_host_name = payload.host_name.trim();
    if clean_uuid.is_empty() || clean_host_name.is_empty() {
        return err_resp(400, "uuid and host_name are required");
    }

    // Resolve target host first so we verify RBAC/token binding before mutating registrations.
    let hosts = match list_hosts(pool).await {
        Ok(h) => h,
        Err(e) => return err_resp(500, format!("Failed listing hosts: {e}")),
    };
    let target_host = hosts
        .iter()
        .find(|h| h.id == clean_host_name)
        .or_else(|| hosts.iter().find(|h| h.id.eq_ignore_ascii_case(clean_host_name)))
        .or_else(|| {
            hosts
                .iter()
                .find(|h| h.display_name.eq_ignore_ascii_case(clean_host_name))
        });

    let Some(host) = target_host else {
        return err_resp(
            404,
            format!(
                "Host '{clean_host_name}' tidak ditemukan di RustMon. Tambahkan dulu di Setup -> Hosts (isi --hostname sesuai Host ID / Display Name)."
            ),
        );
    };

    match auth_scope {
        AuthScopeResult::GlobalAdmin => {}
        AuthScopeResult::ScopedFolders(ref allowed) => {
            if !allowed.contains(&host.folder_id) {
                return err_resp(403, "Host outside BranchAdmin folder scope");
            }
        }
        AuthScopeResult::TokenBoundHost(Some(ref bound_id)) => {
            if bound_id != &host.id {
                return err_resp(
                    403,
                    format!("Token is bound to host '{bound_id}', cannot register '{}'", host.id),
                );
            }
        }
        AuthScopeResult::TokenBoundHost(None) => {}
    }

    let agent_cert_pem = match sign_agent_csr_pem(&pki.ca_key_pkcs8_der, &payload.csr, &clean_uuid) {
        Ok(pem) => pem,
        Err(e) => return err_resp(400, format!("CSR verification/signing failed: {e}")),
    };

    let bound_id = match bind_host_tls_registration(pool, &host.id, &clean_uuid, &agent_cert_pem).await
    {
        Ok(Some(id)) => id,
        Ok(None) => return err_resp(404, format!("Host '{}' disappeared during registration", host.id)),
        Err(e) => return err_resp(500, format!("Failed storing TLS registration: {e}")),
    };

    reload_tx.send_modify(|v| *v += 1);
    let _ = force_check_tx.try_send(bound_id.clone());
    info!(host_id = %bound_id, uuid = %clean_uuid, "registered Checkmk agent mTLS certificate");

    let resp_body = RegisterExistingResponse {
        root_cert: pki.ca_cert_pem.clone(),
        agent_cert: agent_cert_pem,
        connection_mode: "pull-agent",
    };
    match serde_json::to_string(&resp_body) {
        Ok(json) => (200, json),
        Err(e) => err_resp(500, format!("Response serialization failed: {e}")),
    }
}

async fn handle_renew_certificate(
    req: &ParsedHttpRequest,
    uuid_param: &str,
    peer_cert_cn: Option<&str>,
    pool: &SqlitePool,
    pki: &SitePkiRuntime,
) -> (u16, String) {
    let clean_uuid = uuid_param.trim().to_ascii_lowercase();
    let Some(client_cn) = peer_cert_cn else {
        return err_resp(401, "Client mTLS certificate required for renew_certificate");
    };
    if !client_cn.eq_ignore_ascii_case(&clean_uuid) {
        return err_resp(
            403,
            format!("Client certificate CN '{client_cn}' does not match UUID '{clean_uuid}'"),
        );
    }

    let payload: RenewCertificateRequest = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(e) => return err_resp(400, format!("Invalid renew_certificate JSON: {e}")),
    };

    let new_cert_pem = match sign_agent_csr_pem(&pki.ca_key_pkcs8_der, &payload.csr, &clean_uuid) {
        Ok(pem) => pem,
        Err(e) => return err_resp(400, format!("CSR verification/signing failed: {e}")),
    };

    match update_renewed_agent_cert(pool, &clean_uuid, &new_cert_pem).await {
        Ok(true) => {
            info!(uuid = %clean_uuid, "renewed Checkmk agent mTLS certificate");
            let body = RenewCertificateResponse {
                agent_cert: new_cert_pem,
            };
            match serde_json::to_string(&body) {
                Ok(json) => (200, json),
                Err(e) => err_resp(500, format!("Response serialization failed: {e}")),
            }
        }
        Ok(false) => err_resp(404, format!("Agent UUID '{clean_uuid}' is not registered")),
        Err(e) => err_resp(500, format!("Database error updating renewed cert: {e}")),
    }
}
