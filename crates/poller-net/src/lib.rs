//! Async network pollers: ICMPv4 ping, TCP/HTTP availability checks, Checkmk agent pull, and UniFi Controller REST client.

pub mod cmk_agent;
pub mod icmp;
pub mod mtls_pki;
pub mod tcp_http;
pub mod unifi;

use thiserror::Error;

/// Errors returned by `poller-net`.
#[derive(Debug, Error)]
pub enum NetPollerError {
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("UniFi authentication failed: {0}")]
    UniFiAuth(String),

    #[error("UniFi API error: {0}")]
    UniFiApi(String),
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::icmp::{
        compute_ping_stats, encode_echo_request, internet_checksum, parse_echo_reply,
        ping_stats_to_check_result,
    };
    use super::tcp_http::{probe_http, probe_tcp};
    use super::unifi::{UniFiClient, UniFiConfig, unifi_device_to_check_results};
    use axum::Json;
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use chrono::Utc;
    use serde_json::json;
    use shared_proto::ServiceState;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[test]
    fn icmp_packet_checksum_reply_and_jitter_stats() {
        let req = encode_echo_request(0x1234, 7, b"RustMon");
        assert_eq!(req[0], 8);
        assert_eq!(internet_checksum(&req), 0);

        // Simulated Echo Reply (type=0)
        let mut reply = req.clone();
        reply[0] = 0;
        reply[2] = 0;
        reply[3] = 0;
        let cksum = internet_checksum(&reply);
        reply[2..4].copy_from_slice(&cksum.to_be_bytes());
        assert_eq!(parse_echo_reply(&reply, 0x1234), Some(7));
        assert_eq!(parse_echo_reply(&reply, 0x9999), None);

        // Simulated IPv4 header + ICMP Echo Reply
        let mut ipv4_pkt = vec![0u8; 20];
        ipv4_pkt[0] = 0x45; // v4, IHL=5 (20 bytes)
        ipv4_pkt[9] = 1; // ICMP
        ipv4_pkt.extend_from_slice(&reply);
        assert_eq!(parse_echo_reply(&ipv4_pkt, 0x1234), Some(7));

        let stats = compute_ping_stats(4, &[10.0, 14.0, 12.0]);
        assert_eq!(stats.packet_loss_pct, 25.0);
        assert_eq!(stats.rtt_min_ms, Some(10.0));
        assert_eq!(stats.rtt_avg_ms, Some(12.0));
        assert_eq!(stats.rtt_max_ms, Some(14.0));
        // |14-10|=4, |12-14|=2 -> avg=3.0
        assert_eq!(stats.jitter_ms, Some(3.0));

        let chk = ping_stats_to_check_result(
            "wan-sby",
            Some("PING"),
            &stats,
            20.0,
            50.0,
            100.0,
            250.0,
            Utc::now(),
        );
        assert_eq!(chk.state, ServiceState::Warn.as_code());
    }

    #[tokio::test]
    async fn tcp_and_http_probes_against_local_listeners() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let ok_res = probe_tcp("h1", "TCP_80", addr, Duration::from_secs(2), Utc::now()).await;
        assert_eq!(ok_res.state, ServiceState::Ok.as_code());
        assert_eq!(ok_res.metrics[0].key, "tcp_rtt_ms");

        drop(listener);
        let closed_res = probe_tcp("h1", "TCP_80", addr, Duration::from_millis(500), Utc::now()).await;
        assert_eq!(closed_res.state, ServiceState::Crit.as_code());

        // Local Axum HTTP listener
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let app = Router::new().route("/health", get(|| async { (StatusCode::OK, "ok") }));
        tokio::spawn(async move {
            let _ = axum::serve(http_listener, app).await;
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let http_ok = probe_http(
            &client,
            "h1",
            "HTTP_Health",
            &format!("http://{http_addr}/health"),
            200,
            Duration::from_secs(2),
            Utc::now(),
        )
        .await;
        assert_eq!(http_ok.state, ServiceState::Ok.as_code());

        let http_fail = probe_http(
            &client,
            "h1",
            "HTTP_Missing",
            &format!("http://{http_addr}/missing"),
            200,
            Duration::from_secs(2),
            Utc::now(),
        )
        .await;
        assert_eq!(http_fail.state, ServiceState::Crit.as_code());
    }

    #[tokio::test]
    async fn unifi_client_authenticates_and_maps_u7_outdoor_metrics() {
        async fn login_handler() -> impl IntoResponse {
            (
                StatusCode::OK,
                [(header::SET_COOKIE, "unifises=test_cookie_123; Path=/; HttpOnly")],
                Json(json!({ "meta": { "rc": "ok" }, "data": [] })),
            )
        }

        async fn device_handler(headers: HeaderMap) -> impl IntoResponse {
            let cookie = headers
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !cookie.contains("unifises=test_cookie_123") {
                return (StatusCode::UNAUTHORIZED, Json(json!({ "meta": { "rc": "error" } })))
                    .into_response();
            }
            (
                StatusCode::OK,
                Json(json!({
                    "meta": { "rc": "ok" },
                    "data": [{
                        "mac": "74:ac:b9:00:11:22",
                        "name": "AP-U7-OUTDOOR-SBY",
                        "model": "U7Outdoor",
                        "ip": "10.10.1.50",
                        "state": 1,
                        "adopted": true,
                        "uptime": 86400,
                        "num_sta": 18,
                        "tx_bytes": 1234567,
                        "rx_bytes": 7654321,
                        "general_temperature": 49.5,
                        "system-stats": { "cpu": "14.2", "mem": "41.8", "uptime": "86400" },
                        "radio_table_stats": [
                            { "name": "wifi0", "radio": "ng", "channel": 6, "cu_total": 35.0, "num_sta": 5, "tx_bytes": 100, "rx_bytes": 200 },
                            { "name": "wifi1", "radio": "na", "channel": 36, "cu_total": 48.0, "num_sta": 10, "tx_bytes": 300, "rx_bytes": 400 },
                            { "name": "wifi2", "radio": "6e", "channel": 37, "cu_total": 75.0, "num_sta": 3, "tx_bytes": 500, "rx_bytes": 600 }
                        ]
                    }]
                })),
            )
                .into_response()
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new()
            .route("/api/login", post(login_handler))
            .route("/api/s/default/stat/device", get(device_handler));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = UniFiClient::new(UniFiConfig {
            base_url: format!("http://{addr}"),
            site: "default".to_string(),
            username: "noc".to_string(),
            password: "super-secret-password".to_string(),
            is_unifi_os: false,
            accept_invalid_certs: false,
            timeout: Duration::from_secs(2),
        })
        .unwrap();

        let debug_str = format!("{:?}", UniFiConfig {
            base_url: format!("http://{addr}"),
            site: "default".to_string(),
            username: "noc".to_string(),
            password: "super-secret-password".to_string(),
            is_unifi_os: false,
            accept_invalid_certs: false,
            timeout: Duration::from_secs(2),
        });
        assert!(!debug_str.contains("super-secret-password"));

        let devices = client.fetch_devices().await.unwrap();
        assert_eq!(devices.len(), 1);
        let checks = unifi_device_to_check_results("ap-u7-sby", &devices[0], Utc::now());

        let status = checks
            .iter()
            .find(|c| c.service_name.as_deref() == Some("UniFi_AP_Status"))
            .unwrap();
        assert_eq!(status.state, ServiceState::Ok.as_code());

        let clients = checks
            .iter()
            .find(|c| c.service_name.as_deref() == Some("UniFi_Clients"))
            .unwrap();
        assert_eq!(clients.metrics[0].value, 18.0);
        assert_eq!(clients.metrics[1].value, 5.0);
        assert_eq!(clients.metrics[2].value, 10.0);
        assert_eq!(clients.metrics[3].value, 3.0);

        let radio6 = checks
            .iter()
            .find(|c| c.service_name.as_deref() == Some("UniFi_Radio_6G"))
            .unwrap();
        assert_eq!(radio6.state, ServiceState::Warn.as_code()); // 75% > 70%

        let sys = checks
            .iter()
            .find(|c| c.service_name.as_deref() == Some("UniFi_System"))
            .unwrap();
        assert_eq!(sys.metrics.len(), 3);
    }

    #[test]
    fn cmk_agent_addr_parser_handles_default_and_explicit_ports() {
        use crate::cmk_agent::{DEFAULT_CMK_AGENT_PORT, parse_agent_socket_addr};

        assert_eq!(
            parse_agent_socket_addr("10.10.1.2", DEFAULT_CMK_AGENT_PORT),
            Some("10.10.1.2:6556".parse().unwrap())
        );
        assert_eq!(
            parse_agent_socket_addr("10.10.1.2:16556", DEFAULT_CMK_AGENT_PORT),
            Some("10.10.1.2:16556".parse().unwrap())
        );
        assert_eq!(
            parse_agent_socket_addr("[::1]", DEFAULT_CMK_AGENT_PORT),
            Some("[::1]:6556".parse().unwrap())
        );
        assert_eq!(
            parse_agent_socket_addr("   ", DEFAULT_CMK_AGENT_PORT),
            None
        );
    }

    #[tokio::test]
    async fn cmk_agent_pull_parses_plain_stream_and_detects_tls_banner_and_closed_port() {
        use crate::cmk_agent::pull_cmk_agent;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        // 1. Plain Checkmk agent payload
        let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain_listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = plain_listener.accept().await.unwrap();
            let payload = "\
<<<check_mk>>>
Version: 2.3.0
AgentOS: linux
Hostname: srv-pull-01
<<<uptime>>>
3600 120
<<<cpu>>>
0.15 0.10 0.05 1/100 1234 4
<<<local:sep(0)>>>
0 \"Disk_C\" used_pct=42;80;90;0;100 Disk C OK
";
            sock.write_all(payload.as_bytes()).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let now = Utc::now();
        let res = pull_cmk_agent(
            "srv-registered-01",
            plain_addr,
            Duration::from_secs(2),
            Some(180),
            now,
        )
        .await;
        server_task.await.unwrap();

        assert!(res
            .iter()
            .any(|c| c.host_id == "srv-registered-01" && c.service_name.is_none() && c.state == 0));
        assert!(res.iter().any(|c| c.service_name.as_deref() == Some("Disk_C")));

        // 2. Checkmk TLS '16' banner diagnostic
        let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        let tls_task = tokio::spawn(async move {
            let (mut sock, _) = tls_listener.accept().await.unwrap();
            sock.write_all(b"16\x00\x00").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let tls_res = pull_cmk_agent(
            "srv-tls-01",
            tls_addr,
            Duration::from_secs(2),
            Some(180),
            now,
        )
        .await;
        tls_task.await.unwrap();

        assert!(tls_res
            .iter()
            .any(|c| c.service_name.is_none() && c.state == 0));
        let agent_svc = tls_res
            .iter()
            .find(|c| c.service_name.as_deref() == Some("Check_MK_Agent"))
            .unwrap();
        assert_eq!(agent_svc.state, 2);
        assert!(agent_svc.summary.contains("'16' banner"));

        // 3. Closed port -> HostState::Down
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let down_res = pull_cmk_agent(
            "srv-down-01",
            closed_addr,
            Duration::from_secs(1),
            Some(180),
            now,
        )
        .await;
        assert_eq!(down_res.len(), 1);
        assert_eq!(down_res[0].service_name, None);
        assert_eq!(down_res[0].state, 1);
    }

    #[tokio::test]
    async fn cmk_agent_pull_detects_open_socket_tls_16_banner_without_timeout() {
        use crate::cmk_agent::pull_cmk_agent;
        use std::time::Instant;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(b"16").await.unwrap();
            sock.flush().await.unwrap();
            // Keep socket open just like cmkagent-rust waiting for a TLS ClientHello.
            let _ = done_rx.await;
        });

        let started = Instant::now();
        let res = pull_cmk_agent(
            "srv-mtls-open",
            addr,
            Duration::from_secs(3),
            Some(180),
            Utc::now(),
        )
        .await;
        let elapsed = started.elapsed();
        let _ = done_tx.send(());
        server_task.await.unwrap();

        assert!(
            elapsed < Duration::from_secs(1),
            "expected immediate TLS '16' banner detection, took {elapsed:?}"
        );
        assert!(res
            .iter()
            .any(|c| c.service_name.is_none() && c.state == 0));
        let agent_svc = res
            .iter()
            .find(|c| c.service_name.as_deref() == Some("Check_MK_Agent"))
            .unwrap();
        assert_eq!(agent_svc.state, 2);
        assert!(agent_svc.summary.contains("'16' banner"));
    }

    #[tokio::test]
    async fn cmk_agent_pull_completes_full_mtls_handshake_with_zlib_and_inventory() {
        use crate::cmk_agent::{AgentMtlsPullCredentials, pull_cmk_agent_full};
        use crate::mtls_pki::{
            build_ecdsa_csr_pem, decode_pem, ensure_ring_provider, generate_ca_and_site_identity,
            sign_agent_csr_pem,
        };
        use rustls::ServerConfig;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::server::WebPkiClientVerifier;
        use shared_proto::zlib_inflate::encode_zlib_stored;
        use std::sync::Arc;
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let pki = generate_ca_and_site_identity().expect("generate CA & site");
        let ca_der = decode_pem(&pki.ca_cert_pem, "CERTIFICATE").unwrap();
        let site_cert_der = decode_pem(&pki.site_cert_pem, "CERTIFICATE").unwrap();

        let agent_uuid = "550e8400-e29b-41d4-a716-446655440099";
        let (csr_pem, agent_key_der) = build_ecdsa_csr_pem(agent_uuid).unwrap();
        let agent_cert_pem =
            sign_agent_csr_pem(&pki.ca_key_pkcs8_der, &csr_pem, agent_uuid).expect("sign CSR");
        let agent_cert_der = decode_pem(&agent_cert_pem, "CERTIFICATE").unwrap();

        let provider = ensure_ring_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der.clone()))
            .unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .unwrap();
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(agent_cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(agent_key_der)),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            // Send Checkmk 2.x "16" banner first before TLS handshake
            tcp.write_all(b"16").await.unwrap();
            tcp.flush().await.unwrap();

            let mut tls = acceptor.accept(tcp).await.unwrap();
            let raw_payload = concat!(
                "<<<check_mk>>>\n",
                "Version: Agen BMS : 1.0.2\n",
                "AgentOS: windows\n",
                "Hostname: WIN-TEST-01\n",
                "<<<mem>>>\n",
                "MemTotal:     33273288 kB\n",
                "MemFree:      17420000 kB\n",
                "<<<win_system:sep(58)>>>\n",
                "Manufacturer: Dell Inc.\n",
                "Model: Vostro 3400\n",
                "<<<win_reg_uninstall:sep(124)>>>\n",
                "7-Zip|Igor Pavlov||7-Zip|24.09|5200|20261117|\n",
                "<<<local:sep(0)>>>\n",
                "0 \"CPU_Info\" temp=49C;80;90 CPU Temp 49C\n",
            );
            let mut framed = vec![0x00, 0x00, 0x01];
            framed.extend_from_slice(&encode_zlib_stored(raw_payload.as_bytes()));
            tls.write_all(&framed).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let creds = AgentMtlsPullCredentials {
            ca_cert_der: &ca_der,
            client_cert_der: &site_cert_der,
            client_key_pkcs8_der: &pki.site_key_pkcs8_der,
            agent_uuid,
        };
        let pulled = pull_cmk_agent_full(
            "win-srv-01",
            addr,
            Duration::from_secs(5),
            Some(180),
            Some(&creds),
            Utc::now(),
        )
        .await;
        srv.await.unwrap();

        assert!(
            pulled
                .results
                .iter()
                .any(|c| c.service_name.is_none() && c.state == 0),
            "expected Host UP, got {:?}",
            pulled.results
        );
        assert!(pulled
            .results
            .iter()
            .any(|c| c.service_name.as_deref() == Some("Memory")));
        assert!(pulled
            .results
            .iter()
            .any(|c| c.service_name.as_deref() == Some("CPU_Info")));
        assert!(pulled
            .results
            .iter()
            .any(|c| c.service_name.as_deref() == Some("Check_MK_HW_SW_Inventory")));

        let inv = pulled.inventory.expect("inventory extracted");
        assert_eq!(inv.system.get("Model").map(String::as_str), Some("Vostro 3400"));
        assert_eq!(inv.software_packages.len(), 1);
        assert_eq!(inv.software_packages[0].name, "7-Zip");
    }
}
