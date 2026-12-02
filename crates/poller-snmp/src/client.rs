//! Async UDP SNMPv2c/v3 transport and mockable `SnmpTransport` trait.

use crate::SnmpError;
use crate::pdu::{
    Oid, PDU_GET_BULK_REQUEST, PDU_GET_NEXT_REQUEST, PDU_GET_REQUEST, PDU_REPORT,
    SnmpAuthProtocol, SnmpPrivProtocol, SnmpValue, V3SecurityParams, VarBind, decode_v2c_response,
    decode_v3_packet, encode_v2c_request, encode_v3_discovery, encode_v3_request,
};
use dashmap::DashMap;
use rand::RngCore;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;

const MAX_WALK_ROWS: usize = 4096;
const MAX_UDP_PACKET: usize = 65535;

/// SNMP credentials for v2c or v3 polling.
#[derive(Debug, Clone)]
pub enum SnmpCredentials {
    V2c {
        community: String,
    },
    V3 {
        username: String,
        auth_protocol: SnmpAuthProtocol,
        auth_password: String,
        priv_protocol: SnmpPrivProtocol,
        priv_password: String,
    },
}

/// Target device endpoint + credentials.
#[derive(Debug, Clone)]
pub struct SnmpTarget {
    pub addr: SocketAddr,
    pub credentials: SnmpCredentials,
    pub timeout: Duration,
    pub max_repetitions: u32,
}

/// Abstract async SNMP transport so `SnmpPoller` can be tested cleanly without raw UDP mocks.
pub trait SnmpTransport: Send + Sync {
    fn get_scalar(
        &self,
        target: &SnmpTarget,
        oid: &Oid,
    ) -> impl Future<Output = Result<Option<SnmpValue>, SnmpError>> + Send;

    fn walk_subtree(
        &self,
        target: &SnmpTarget,
        base_oid: &Oid,
    ) -> impl Future<Output = Result<Vec<VarBind>, SnmpError>> + Send;
}

#[derive(Debug, Clone)]
struct V3EngineCache {
    engine_id: Vec<u8>,
    engine_boots: u32,
    engine_time: u32,
}

/// Real non-blocking Tokio UDP SNMPv2c / SNMPv3 USM transport.
pub struct UdpSnmpTransport {
    next_id: AtomicI32,
    v3_engines: DashMap<SocketAddr, V3EngineCache>,
}

impl Default for UdpSnmpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpSnmpTransport {
    pub fn new() -> Self {
        Self {
            next_id: AtomicI32::new(100),
            v3_engines: DashMap::new(),
        }
    }

    fn alloc_id(&self) -> i32 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id < 1 { 100 } else { id }
    }

    async fn exchange_udp(
        addr: SocketAddr,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, SnmpError> {
        let bind_addr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        sock.send(payload).await?;

        let mut buf = vec![0u8; MAX_UDP_PACKET];
        let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
            .await
            .map_err(|_| SnmpError::Timeout)??;
        buf.truncate(n);
        Ok(buf)
    }

    async fn ensure_v3_engine(
        &self,
        target: &SnmpTarget,
    ) -> Result<V3EngineCache, SnmpError> {
        if let Some(cached) = self.v3_engines.get(&target.addr) {
            return Ok(cached.clone());
        }
        let msg_id = self.alloc_id();
        let req_id = self.alloc_id();
        let pkt = encode_v3_discovery(msg_id, req_id)?;
        let resp = Self::exchange_udp(target.addr, &pkt, target.timeout).await?;
        let decoded = decode_v3_packet(&resp, None)?;
        if decoded.engine_id.is_empty() {
            return Err(SnmpError::Auth("SNMPv3 engine discovery returned empty engine_id".to_string()));
        }
        let info = V3EngineCache {
            engine_id: decoded.engine_id,
            engine_boots: decoded.engine_boots,
            engine_time: decoded.engine_time,
        };
        self.v3_engines.insert(target.addr, info.clone());
        Ok(info)
    }

    async fn send_pdu(
        &self,
        target: &SnmpTarget,
        pdu_tag: u8,
        max_repetitions: i32,
        oids: &[Oid],
    ) -> Result<Vec<VarBind>, SnmpError> {
        let req_id = self.alloc_id();
        match &target.credentials {
            SnmpCredentials::V2c { community } => {
                let pkt = encode_v2c_request(community, pdu_tag, req_id, max_repetitions, oids);
                let resp = Self::exchange_udp(target.addr, &pkt, target.timeout).await?;
                let (resp_req_id, err_status, vbs) = decode_v2c_response(&resp)?;
                if resp_req_id != req_id {
                    return Err(SnmpError::Ber("mismatched SNMPv2c request_id".to_string()));
                }
                if err_status != 0 {
                    return Err(SnmpError::AgentError(err_status));
                }
                Ok(vbs)
            }
            SnmpCredentials::V3 {
                username,
                auth_protocol,
                auth_password,
                priv_protocol,
                priv_password,
            } => {
                let engine = self.ensure_v3_engine(target).await?;
                let msg_id = self.alloc_id();
                let salt = rand::thread_rng().next_u64();
                let params = V3SecurityParams {
                    username,
                    auth_protocol: *auth_protocol,
                    auth_password,
                    priv_protocol: *priv_protocol,
                    priv_password,
                    engine_id: &engine.engine_id,
                    engine_boots: engine.engine_boots,
                    engine_time: engine.engine_time,
                    salt,
                };
                let pkt = encode_v3_request(msg_id, req_id, pdu_tag, max_repetitions, oids, &params)?;
                let resp = Self::exchange_udp(target.addr, &pkt, target.timeout).await?;
                let decoded = decode_v3_packet(&resp, Some(&params))?;

                if decoded.pdu_type == PDU_REPORT {
                    // Refresh cached boots/time if agent reports NotInTimeWindows.
                    self.v3_engines.insert(
                        target.addr,
                        V3EngineCache {
                            engine_id: decoded.engine_id.clone(),
                            engine_boots: decoded.engine_boots,
                            engine_time: decoded.engine_time,
                        },
                    );
                    let retry_req_id = self.alloc_id();
                    let retry_msg_id = self.alloc_id();
                    let retry_params = V3SecurityParams {
                        username,
                        auth_protocol: *auth_protocol,
                        auth_password,
                        priv_protocol: *priv_protocol,
                        priv_password,
                        engine_id: &decoded.engine_id,
                        engine_boots: decoded.engine_boots,
                        engine_time: decoded.engine_time,
                        salt: rand::thread_rng().next_u64(),
                    };
                    let retry_pkt = encode_v3_request(
                        retry_msg_id,
                        retry_req_id,
                        pdu_tag,
                        max_repetitions,
                        oids,
                        &retry_params,
                    )?;
                    let retry_resp = Self::exchange_udp(target.addr, &retry_pkt, target.timeout).await?;
                    let retry_dec = decode_v3_packet(&retry_resp, Some(&retry_params))?;
                    if retry_dec.error_status != 0 {
                        return Err(SnmpError::AgentError(retry_dec.error_status));
                    }
                    return Ok(retry_dec.varbinds);
                }

                if decoded.error_status != 0 {
                    return Err(SnmpError::AgentError(decoded.error_status));
                }
                Ok(decoded.varbinds)
            }
        }
    }
}

impl SnmpTransport for UdpSnmpTransport {
    async fn get_scalar(
        &self,
        target: &SnmpTarget,
        oid: &Oid,
    ) -> Result<Option<SnmpValue>, SnmpError> {
        let vbs = self
            .send_pdu(target, PDU_GET_REQUEST, 0, std::slice::from_ref(oid))
            .await?;
        let Some(first) = vbs.into_iter().next() else {
            return Ok(None);
        };
        if first.value.is_missing_or_end() {
            Ok(None)
        } else {
            Ok(Some(first.value))
        }
    }

    async fn walk_subtree(
        &self,
        target: &SnmpTarget,
        base_oid: &Oid,
    ) -> Result<Vec<VarBind>, SnmpError> {
        let mut results = Vec::new();
        let mut cursor = base_oid.clone();
        let max_rep = i32::try_from(target.max_repetitions.clamp(1, 32)).unwrap_or(16);

        loop {
            if results.len() >= MAX_WALK_ROWS {
                break;
            }
            let pdu_tag = if max_rep > 1 {
                PDU_GET_BULK_REQUEST
            } else {
                PDU_GET_NEXT_REQUEST
            };
            let vbs = self
                .send_pdu(target, pdu_tag, max_rep, std::slice::from_ref(&cursor))
                .await?;
            if vbs.is_empty() {
                break;
            }

            let mut advanced = false;
            let mut finished = false;
            for vb in vbs {
                if vb.value.is_missing_or_end() || !vb.oid.starts_with(base_oid) || vb.oid <= cursor {
                    finished = true;
                    break;
                }
                cursor = vb.oid.clone();
                results.push(vb);
                advanced = true;
                if results.len() >= MAX_WALK_ROWS {
                    finished = true;
                    break;
                }
            }
            if finished || !advanced {
                break;
            }
        }

        Ok(results)
    }
}
