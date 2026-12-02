//! ASN.1 BER codec and SNMPv2c / SNMPv3 USM packet encoder & decoder.

use crate::SnmpError;
use crate::aes128_cfb::{aes128_cfb_decrypt, aes128_cfb_encrypt};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_IP_ADDRESS: u8 = 0x40;
pub const TAG_COUNTER32: u8 = 0x41;
pub const TAG_GAUGE32: u8 = 0x42;
pub const TAG_TIMETICKS: u8 = 0x43;
pub const TAG_OPAQUE: u8 = 0x44;
pub const TAG_COUNTER64: u8 = 0x46;
pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

pub const PDU_GET_REQUEST: u8 = 0xA0;
pub const PDU_GET_NEXT_REQUEST: u8 = 0xA1;
pub const PDU_GET_RESPONSE: u8 = 0xA2;
pub const PDU_GET_BULK_REQUEST: u8 = 0xA5;
pub const PDU_REPORT: u8 = 0xA8;

/// Numeric ASN.1 Object Identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    /// Returns `true` if `self` lies under `prefix` (inclusive).
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.len() >= prefix.0.len() && self.0[..prefix.0.len()] == prefix.0[..]
    }

    /// Returns the dot-joined suffix after `prefix` (e.g. table row index).
    pub fn suffix_after(&self, prefix: &Oid) -> Option<String> {
        if self.0.len() <= prefix.0.len() || self.0[..prefix.0.len()] != prefix.0[..] {
            return None;
        }
        let parts: Vec<String> = self.0[prefix.0.len()..]
            .iter()
            .map(ToString::to_string)
            .collect();
        Some(parts.join("."))
    }
}

impl FromStr for Oid {
    type Err = SnmpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim().trim_start_matches('.');
        if trimmed.is_empty() {
            return Err(SnmpError::InvalidOid(s.to_string()));
        }
        let mut arcs = Vec::new();
        for part in trimmed.split('.') {
            let arc = part
                .parse::<u32>()
                .map_err(|_| SnmpError::InvalidOid(s.to_string()))?;
            arcs.push(arc);
        }
        if arcs.len() < 2 {
            return Err(SnmpError::InvalidOid(s.to_string()));
        }
        Ok(Self(arcs))
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, arc) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

/// Decoded SNMP variable binding value.
#[derive(Debug, Clone, PartialEq)]
pub enum SnmpValue {
    Integer(i64),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Counter64(u64),
    OctetString(Vec<u8>),
    ObjectIdentifier(Oid),
    IpAddress([u8; 4]),
    Null,
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl SnmpValue {
    pub fn is_missing_or_end(&self) -> bool {
        matches!(
            self,
            Self::NoSuchObject | Self::NoSuchInstance | Self::EndOfMibView | Self::Null
        )
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Integer(v) => Some(*v),
            Self::Counter32(v) | Self::Gauge32(v) | Self::TimeTicks(v) => Some(i64::from(*v)),
            Self::Counter64(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer(v) => u64::try_from(*v).ok(),
            Self::Counter32(v) | Self::Gauge32(v) | Self::TimeTicks(v) => Some(u64::from(*v)),
            Self::Counter64(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Integer(v) => Some(*v as f64),
            Self::Counter32(v) | Self::Gauge32(v) | Self::TimeTicks(v) => Some(f64::from(*v)),
            Self::Counter64(v) => Some(*v as f64),
            Self::OctetString(bytes) => std::str::from_utf8(bytes).ok()?.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    pub fn as_lossy_string(&self) -> String {
        match self {
            Self::OctetString(bytes) => String::from_utf8_lossy(bytes)
                .trim_end_matches('\0')
                .trim()
                .to_string(),
            Self::Integer(v) => v.to_string(),
            Self::Counter32(v) | Self::Gauge32(v) | Self::TimeTicks(v) => v.to_string(),
            Self::Counter64(v) => v.to_string(),
            Self::ObjectIdentifier(oid) => oid.to_string(),
            Self::IpAddress(ip) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            _ => String::new(),
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::OctetString(bytes) => Some(bytes.as_slice()),
            _ => None,
        }
    }
}

/// OID + value pair inside an SNMP PDU.
#[derive(Debug, Clone, PartialEq)]
pub struct VarBind {
    pub oid: Oid,
    pub value: SnmpValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpAuthProtocol {
    None,
    Md5,
    Sha1,
    Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnmpPrivProtocol {
    None,
    Aes128,
}

#[derive(Debug, Clone)]
pub struct V3SecurityParams<'a> {
    pub username: &'a str,
    pub auth_protocol: SnmpAuthProtocol,
    pub auth_password: &'a str,
    pub priv_protocol: SnmpPrivProtocol,
    pub priv_password: &'a str,
    pub engine_id: &'a [u8],
    pub engine_boots: u32,
    pub engine_time: u32,
    pub salt: u64,
}

#[derive(Debug, Clone)]
pub struct V3DecodedPacket {
    pub msg_id: i32,
    pub pdu_type: u8,
    pub request_id: i32,
    pub error_status: i32,
    pub engine_id: Vec<u8>,
    pub engine_boots: u32,
    pub engine_time: u32,
    pub varbinds: Vec<VarBind>,
}

// -----------------------------------------------------------------------------
// BER Primitives
// -----------------------------------------------------------------------------

pub fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    encode_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

pub fn encode_integer(val: i64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let curr = be[start];
        let next_msb = (be[start + 1] & 0x80) != 0;
        if (curr == 0x00 && !next_msb) || (curr == 0xff && next_msb) {
            start += 1;
        } else {
            break;
        }
    }
    encode_tlv(TAG_INTEGER, &be[start..])
}

pub fn encode_unsigned_tlv(tag: u8, val: u64) -> Vec<u8> {
    let be = val.to_be_bytes();
    let mut start = 0usize;
    while start < 7 && be[start] == 0 {
        start += 1;
    }
    let mut bytes = Vec::with_capacity(9);
    if (be[start] & 0x80) != 0 {
        bytes.push(0x00);
    }
    bytes.extend_from_slice(&be[start..]);
    encode_tlv(tag, &bytes)
}

pub fn encode_oid(oid: &Oid) -> Vec<u8> {
    let mut body = Vec::with_capacity(oid.0.len() * 2);
    if oid.0.len() >= 2 {
        body.push((oid.0[0].saturating_mul(40).saturating_add(oid.0[1])) as u8);
        for &arc in &oid.0[2..] {
            encode_vlq(arc, &mut body);
        }
    }
    encode_tlv(TAG_OID, &body)
}

fn encode_vlq(mut val: u32, out: &mut Vec<u8>) {
    let mut buf = [0u8; 5];
    let mut idx = 4usize;
    buf[idx] = (val & 0x7f) as u8;
    val >>= 7;
    while val > 0 && idx > 0 {
        idx -= 1;
        buf[idx] = ((val & 0x7f) as u8) | 0x80;
        val >>= 7;
    }
    out.extend_from_slice(&buf[idx..]);
}

pub fn decode_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), SnmpError> {
    if input.len() < 2 {
        return Err(SnmpError::Ber("truncated BER TLV".to_string()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(SnmpError::Ber("invalid BER length".to_string()));
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_octets] {
            l = (l << 8) | usize::from(b);
        }
        (l, 2 + num_octets)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| SnmpError::Ber("BER length overflow".to_string()))?;
    if end > input.len() {
        return Err(SnmpError::Ber("BER value exceeds packet bounds".to_string()));
    }
    Ok((tag, &input[hdr_len..end], &input[end..]))
}

pub fn decode_integer(bytes: &[u8]) -> Result<i64, SnmpError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(SnmpError::Ber("invalid BER INTEGER length".to_string()));
    }
    let sign = if (bytes[0] & 0x80) != 0 { -1i64 } else { 0i64 };
    let mut acc = sign;
    for &b in bytes {
        acc = (acc << 8) | i64::from(b);
    }
    Ok(acc)
}

pub fn decode_u64(bytes: &[u8]) -> Result<u64, SnmpError> {
    if bytes.is_empty() || bytes.len() > 9 {
        return Err(SnmpError::Ber("invalid BER unsigned integer".to_string()));
    }
    let slice = if bytes.len() == 9 && bytes[0] == 0 {
        &bytes[1..]
    } else {
        bytes
    };
    let mut acc = 0u64;
    for &b in slice {
        acc = (acc << 8) | u64::from(b);
    }
    Ok(acc)
}

pub fn decode_oid(bytes: &[u8]) -> Result<Oid, SnmpError> {
    if bytes.is_empty() {
        return Err(SnmpError::Ber("empty BER OID".to_string()));
    }
    let first = u32::from(bytes[0]);
    let mut arcs = vec![(first / 40).min(2), first - (first / 40).min(2) * 40];
    let mut curr = 0u32;
    let mut in_subid = false;
    for &b in &bytes[1..] {
        in_subid = true;
        curr = curr
            .checked_shl(7)
            .ok_or_else(|| SnmpError::Ber("OID arc overflow".to_string()))?
            | u32::from(b & 0x7f);
        if (b & 0x80) == 0 {
            arcs.push(curr);
            curr = 0;
            in_subid = false;
        }
    }
    if in_subid {
        return Err(SnmpError::Ber("unterminated OID subidentifier".to_string()));
    }
    Ok(Oid(arcs))
}

fn encode_pdu_body(pdu_tag: u8, req_id: i32, err_or_non_rep: i32, err_idx_or_max_rep: i32, oids: &[Oid]) -> Vec<u8> {
    let mut varbinds_bytes = Vec::new();
    for oid in oids {
        let mut vb = encode_oid(oid);
        vb.extend_from_slice(&encode_tlv(TAG_NULL, &[]));
        varbinds_bytes.extend_from_slice(&encode_tlv(TAG_SEQUENCE, &vb));
    }
    let mut pdu = encode_integer(i64::from(req_id));
    pdu.extend_from_slice(&encode_integer(i64::from(err_or_non_rep)));
    pdu.extend_from_slice(&encode_integer(i64::from(err_idx_or_max_rep)));
    pdu.extend_from_slice(&encode_tlv(TAG_SEQUENCE, &varbinds_bytes));
    encode_tlv(pdu_tag, &pdu)
}

fn decode_pdu_body(pdu_tag: u8, bytes: &[u8]) -> Result<(i32, i32, Vec<VarBind>), SnmpError> {
    let (req_tag, req_b, rest) = decode_tlv(bytes)?;
    if req_tag != TAG_INTEGER {
        return Err(SnmpError::Ber(format!("expected request_id INTEGER in PDU {pdu_tag:#x}")));
    }
    let req_id = decode_integer(req_b)? as i32;

    let (err_tag, err_b, rest) = decode_tlv(rest)?;
    if err_tag != TAG_INTEGER {
        return Err(SnmpError::Ber("expected error_status INTEGER".to_string()));
    }
    let err_status = decode_integer(err_b)? as i32;

    let (idx_tag, _idx_b, rest) = decode_tlv(rest)?;
    if idx_tag != TAG_INTEGER {
        return Err(SnmpError::Ber("expected error_index INTEGER".to_string()));
    }

    let (vb_list_tag, mut vb_list_bytes, _) = decode_tlv(rest)?;
    if vb_list_tag != TAG_SEQUENCE {
        return Err(SnmpError::Ber("expected VarBindList SEQUENCE".to_string()));
    }

    let mut varbinds = Vec::new();
    while !vb_list_bytes.is_empty() {
        let (vb_tag, vb_body, next_list) = decode_tlv(vb_list_bytes)?;
        vb_list_bytes = next_list;
        if vb_tag != TAG_SEQUENCE {
            return Err(SnmpError::Ber("expected VarBind SEQUENCE".to_string()));
        }
        let (oid_tag, oid_b, val_rest) = decode_tlv(vb_body)?;
        if oid_tag != TAG_OID {
            return Err(SnmpError::Ber("expected OID in VarBind".to_string()));
        }
        let oid = decode_oid(oid_b)?;
        let (val_tag, val_b, _) = decode_tlv(val_rest)?;
        let value = match val_tag {
            TAG_INTEGER => SnmpValue::Integer(decode_integer(val_b)?),
            TAG_COUNTER32 => SnmpValue::Counter32(decode_u64(val_b)? as u32),
            TAG_GAUGE32 => SnmpValue::Gauge32(decode_u64(val_b)? as u32),
            TAG_TIMETICKS => SnmpValue::TimeTicks(decode_u64(val_b)? as u32),
            TAG_COUNTER64 => SnmpValue::Counter64(decode_u64(val_b)?),
            TAG_OCTET_STRING | TAG_OPAQUE => SnmpValue::OctetString(val_b.to_vec()),
            TAG_OID => SnmpValue::ObjectIdentifier(decode_oid(val_b)?),
            TAG_IP_ADDRESS if val_b.len() == 4 => {
                SnmpValue::IpAddress([val_b[0], val_b[1], val_b[2], val_b[3]])
            }
            TAG_NULL => SnmpValue::Null,
            TAG_NO_SUCH_OBJECT => SnmpValue::NoSuchObject,
            TAG_NO_SUCH_INSTANCE => SnmpValue::NoSuchInstance,
            TAG_END_OF_MIB_VIEW => SnmpValue::EndOfMibView,
            _ => SnmpValue::OctetString(val_b.to_vec()),
        };
        varbinds.push(VarBind { oid, value });
    }

    Ok((req_id, err_status, varbinds))
}

// -----------------------------------------------------------------------------
// SNMPv2c Codec
// -----------------------------------------------------------------------------

pub fn encode_v2c_request(
    community: &str,
    pdu_tag: u8,
    req_id: i32,
    max_repetitions: i32,
    oids: &[Oid],
) -> Vec<u8> {
    let mut msg = encode_integer(1); // version = 1 (SNMPv2c)
    msg.extend_from_slice(&encode_tlv(TAG_OCTET_STRING, community.as_bytes()));
    let (non_rep, max_rep) = if pdu_tag == PDU_GET_BULK_REQUEST {
        (0, max_repetitions.max(1))
    } else {
        (0, 0)
    };
    msg.extend_from_slice(&encode_pdu_body(pdu_tag, req_id, non_rep, max_rep, oids));
    encode_tlv(TAG_SEQUENCE, &msg)
}

pub fn decode_v2c_response(packet: &[u8]) -> Result<(i32, i32, Vec<VarBind>), SnmpError> {
    let (msg_tag, msg_body, _) = decode_tlv(packet)?;
    if msg_tag != TAG_SEQUENCE {
        return Err(SnmpError::Ber("expected SNMPv2c top SEQUENCE".to_string()));
    }
    let (ver_tag, ver_b, rest) = decode_tlv(msg_body)?;
    if ver_tag != TAG_INTEGER || decode_integer(ver_b)? != 1 {
        return Err(SnmpError::Ber("expected SNMPv2c version 1".to_string()));
    }
    let (comm_tag, _comm_b, rest) = decode_tlv(rest)?;
    if comm_tag != TAG_OCTET_STRING {
        return Err(SnmpError::Ber("expected community OCTET STRING".to_string()));
    }
    let (pdu_tag, pdu_b, _) = decode_tlv(rest)?;
    if pdu_tag != PDU_GET_RESPONSE {
        return Err(SnmpError::Ber(format!("unexpected SNMPv2c PDU tag {pdu_tag:#x}")));
    }
    decode_pdu_body(pdu_tag, pdu_b)
}

// -----------------------------------------------------------------------------
// SNMPv3 USM Key Localization & Codec (RFC 3414 / RFC 3826 / RFC 7860)
// -----------------------------------------------------------------------------

pub fn password_to_key(proto: SnmpAuthProtocol, password: &str) -> Vec<u8> {
    let pass_bytes = password.as_bytes();
    if pass_bytes.is_empty() || proto == SnmpAuthProtocol::None {
        return Vec::new();
    }
    let mut buf = [0u8; 64];
    let mut count = 0usize;
    let total = 1_048_576usize;
    let mut idx = 0usize;

    match proto {
        SnmpAuthProtocol::None => Vec::new(),
        SnmpAuthProtocol::Md5 => {
            let mut hasher = Md5::new();
            while count < total {
                for b in &mut buf {
                    *b = pass_bytes[idx % pass_bytes.len()];
                    idx += 1;
                }
                hasher.update(buf);
                count += 64;
            }
            hasher.finalize().to_vec()
        }
        SnmpAuthProtocol::Sha1 => {
            let mut hasher = Sha1::new();
            while count < total {
                for b in &mut buf {
                    *b = pass_bytes[idx % pass_bytes.len()];
                    idx += 1;
                }
                hasher.update(buf);
                count += 64;
            }
            hasher.finalize().to_vec()
        }
        SnmpAuthProtocol::Sha256 => {
            let mut hasher = Sha256::new();
            while count < total {
                for b in &mut buf {
                    *b = pass_bytes[idx % pass_bytes.len()];
                    idx += 1;
                }
                hasher.update(buf);
                count += 64;
            }
            hasher.finalize().to_vec()
        }
    }
}

pub fn localize_key(proto: SnmpAuthProtocol, ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    match proto {
        SnmpAuthProtocol::None => Vec::new(),
        SnmpAuthProtocol::Md5 => {
            let mut h = Md5::new();
            h.update(ku);
            h.update(engine_id);
            h.update(ku);
            h.finalize().to_vec()
        }
        SnmpAuthProtocol::Sha1 => {
            let mut h = Sha1::new();
            h.update(ku);
            h.update(engine_id);
            h.update(ku);
            h.finalize().to_vec()
        }
        SnmpAuthProtocol::Sha256 => {
            let mut h = Sha256::new();
            h.update(ku);
            h.update(engine_id);
            h.update(ku);
            h.finalize().to_vec()
        }
    }
}

fn compute_auth_mac(proto: SnmpAuthProtocol, key: &[u8], msg: &[u8]) -> Result<[u8; 12], SnmpError> {
    let mut out = [0u8; 12];
    match proto {
        SnmpAuthProtocol::None => return Ok(out),
        SnmpAuthProtocol::Md5 => {
            let mut mac = <Hmac<Md5>>::new_from_slice(key)
                .map_err(|_| SnmpError::Auth("invalid MD5 key".to_string()))?;
            mac.update(msg);
            let res = mac.finalize().into_bytes();
            out.copy_from_slice(&res[..12]);
        }
        SnmpAuthProtocol::Sha1 => {
            let mut mac = <Hmac<Sha1>>::new_from_slice(key)
                .map_err(|_| SnmpError::Auth("invalid SHA-1 key".to_string()))?;
            mac.update(msg);
            let res = mac.finalize().into_bytes();
            out.copy_from_slice(&res[..12]);
        }
        SnmpAuthProtocol::Sha256 => {
            let mut mac = <Hmac<Sha256>>::new_from_slice(key)
                .map_err(|_| SnmpError::Auth("invalid SHA-256 key".to_string()))?;
            mac.update(msg);
            let res = mac.finalize().into_bytes();
            out.copy_from_slice(&res[..12]);
        }
    }
    Ok(out)
}

fn build_aes128_iv(engine_boots: u32, engine_time: u32, salt: &[u8; 8]) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&engine_boots.to_be_bytes());
    iv[4..8].copy_from_slice(&engine_time.to_be_bytes());
    iv[8..16].copy_from_slice(salt);
    iv
}

pub fn encode_v3_discovery(msg_id: i32, req_id: i32) -> Result<Vec<u8>, SnmpError> {
    let params = V3SecurityParams {
        username: "",
        auth_protocol: SnmpAuthProtocol::None,
        auth_password: "",
        priv_protocol: SnmpPrivProtocol::None,
        priv_password: "",
        engine_id: &[],
        engine_boots: 0,
        engine_time: 0,
        salt: 0,
    };
    encode_v3_request(msg_id, req_id, PDU_GET_REQUEST, 0, &[], &params)
}

pub fn encode_v3_request(
    msg_id: i32,
    req_id: i32,
    pdu_tag: u8,
    max_repetitions: i32,
    oids: &[Oid],
    v3: &V3SecurityParams<'_>,
) -> Result<Vec<u8>, SnmpError> {
    let use_auth = v3.auth_protocol != SnmpAuthProtocol::None;
    let use_priv = use_auth && v3.priv_protocol == SnmpPrivProtocol::Aes128;

    let mut flags: u8 = 0x04; // reportable
    if use_auth {
        flags |= 0x01;
    }
    if use_priv {
        flags |= 0x02;
    }

    let mut global_data = encode_integer(i64::from(msg_id));
    global_data.extend_from_slice(&encode_integer(65507)); // msgMaxSize
    global_data.extend_from_slice(&encode_tlv(TAG_OCTET_STRING, &[flags]));
    global_data.extend_from_slice(&encode_integer(3)); // USM = 3
    let global_seq = encode_tlv(TAG_SEQUENCE, &global_data);

    let (non_rep, max_rep) = if pdu_tag == PDU_GET_BULK_REQUEST {
        (0, max_repetitions.max(1))
    } else {
        (0, 0)
    };
    let pdu_bytes = encode_pdu_body(pdu_tag, req_id, non_rep, max_rep, oids);
    let mut scoped_inner = encode_tlv(TAG_OCTET_STRING, v3.engine_id);
    scoped_inner.extend_from_slice(&encode_tlv(TAG_OCTET_STRING, &[])); // contextName = ""
    scoped_inner.extend_from_slice(&pdu_bytes);
    let scoped_pdu = encode_tlv(TAG_SEQUENCE, &scoped_inner);

    let salt_bytes = v3.salt.to_be_bytes();
    let (scoped_data_tlv, priv_params) = if use_priv {
        let ku = password_to_key(v3.auth_protocol, v3.priv_password);
        let kul = localize_key(v3.auth_protocol, &ku, v3.engine_id);
        let priv_key: [u8; 16] = kul
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| SnmpError::Auth("localized priv key < 16 bytes".to_string()))?;
        let iv = build_aes128_iv(v3.engine_boots, v3.engine_time, &salt_bytes);
        let encrypted = aes128_cfb_encrypt(&priv_key, &iv, &scoped_pdu);
        (encode_tlv(TAG_OCTET_STRING, &encrypted), salt_bytes.as_slice())
    } else {
        (scoped_pdu, &[][..])
    };

    let auth_placeholder = if use_auth { &[0u8; 12][..] } else { &[][..] };

    let mut usm_inner = encode_tlv(TAG_OCTET_STRING, v3.engine_id);
    usm_inner.extend_from_slice(&encode_integer(i64::from(v3.engine_boots)));
    usm_inner.extend_from_slice(&encode_integer(i64::from(v3.engine_time)));
    usm_inner.extend_from_slice(&encode_tlv(TAG_OCTET_STRING, v3.username.as_bytes()));
    let usm_auth_tlv_offset = usm_inner.len();
    usm_inner.extend_from_slice(&encode_tlv(TAG_OCTET_STRING, auth_placeholder));
    usm_inner.extend_from_slice(&encode_tlv(TAG_OCTET_STRING, priv_params));

    let usm_seq = encode_tlv(TAG_SEQUENCE, &usm_inner);
    let usm_seq_hdr_len = usm_seq.len() - usm_inner.len();
    let sec_params_tlv = encode_tlv(TAG_OCTET_STRING, &usm_seq);
    let sec_params_hdr_len = sec_params_tlv.len() - usm_seq.len();

    let mut msg_body = encode_integer(3); // SNMPv3
    msg_body.extend_from_slice(&global_seq);
    let pre_sec_len = msg_body.len();
    msg_body.extend_from_slice(&sec_params_tlv);
    msg_body.extend_from_slice(&scoped_data_tlv);

    let mut packet = encode_tlv(TAG_SEQUENCE, &msg_body);
    let outer_hdr_len = packet.len() - msg_body.len();

    if use_auth {
        let auth_val_offset = outer_hdr_len
            + pre_sec_len
            + sec_params_hdr_len
            + usm_seq_hdr_len
            + usm_auth_tlv_offset
            + 2; // tag (0x04) + len (0x0c)
        let ku = password_to_key(v3.auth_protocol, v3.auth_password);
        let kul = localize_key(v3.auth_protocol, &ku, v3.engine_id);
        let mac = compute_auth_mac(v3.auth_protocol, &kul, &packet)?;
        packet[auth_val_offset..auth_val_offset + 12].copy_from_slice(&mac);
    }

    Ok(packet)
}

pub fn decode_v3_packet(
    packet: &[u8],
    v3: Option<&V3SecurityParams<'_>>,
) -> Result<V3DecodedPacket, SnmpError> {
    let (msg_tag, msg_body, _) = decode_tlv(packet)?;
    if msg_tag != TAG_SEQUENCE {
        return Err(SnmpError::Ber("expected SNMPv3 top SEQUENCE".to_string()));
    }
    let (ver_tag, ver_b, rest) = decode_tlv(msg_body)?;
    if ver_tag != TAG_INTEGER || decode_integer(ver_b)? != 3 {
        return Err(SnmpError::Ber("expected SNMPv3 version 3".to_string()));
    }

    let (global_tag, global_b, rest) = decode_tlv(rest)?;
    if global_tag != TAG_SEQUENCE {
        return Err(SnmpError::Ber("expected msgGlobalData SEQUENCE".to_string()));
    }
    let (_, msg_id_b, grest) = decode_tlv(global_b)?;
    let msg_id = decode_integer(msg_id_b)? as i32;
    let (_, _, grest) = decode_tlv(grest)?; // msgMaxSize
    let (_, flags_b, _) = decode_tlv(grest)?;
    let flags = flags_b.first().copied().unwrap_or(0);
    let auth_flag = (flags & 0x01) != 0;
    let priv_flag = (flags & 0x02) != 0;

    let (sec_tag, sec_b, scoped_rest) = decode_tlv(rest)?;
    if sec_tag != TAG_OCTET_STRING {
        return Err(SnmpError::Ber("expected msgSecurityParameters OCTET STRING".to_string()));
    }
    let (usm_tag, usm_b, _) = decode_tlv(sec_b)?;
    if usm_tag != TAG_SEQUENCE {
        return Err(SnmpError::Ber("expected USM SEQUENCE".to_string()));
    }
    let (_, engine_id_b, urest) = decode_tlv(usm_b)?;
    let engine_id = engine_id_b.to_vec();
    let (_, boots_b, urest) = decode_tlv(urest)?;
    let engine_boots = decode_u64(boots_b)? as u32;
    let (_, time_b, urest) = decode_tlv(urest)?;
    let engine_time = decode_u64(time_b)? as u32;
    let (_, _user_b, urest) = decode_tlv(urest)?;
    let (_, auth_params_b, urest) = decode_tlv(urest)?;
    let (_, priv_params_b, _) = decode_tlv(urest)?;

    if auth_flag && let Some(params) = v3 && params.auth_protocol != SnmpAuthProtocol::None {
        if auth_params_b.len() != 12 {
            return Err(SnmpError::Auth("SNMPv3 authParameters must be 12 bytes".to_string()));
        }
        // Zero out the 12-byte authParams slice inside a copy of packet to verify HMAC.
        let mut verify_buf = packet.to_vec();
        let offset = auth_params_b.as_ptr() as usize - packet.as_ptr() as usize;
        verify_buf[offset..offset + 12].fill(0);
        let ku = password_to_key(params.auth_protocol, params.auth_password);
        let kul = localize_key(params.auth_protocol, &ku, &engine_id);
        let expected_mac = compute_auth_mac(params.auth_protocol, &kul, &verify_buf)?;
        let mut diff = 0u8;
        for (a, b) in auth_params_b.iter().zip(expected_mac.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(SnmpError::Auth("SNMPv3 HMAC verification failed".to_string()));
        }
    }

    let (scoped_tag, scoped_b, _) = decode_tlv(scoped_rest)?;
    let decrypted_owned: Vec<u8>;
    let scoped_plain = if priv_flag {
        let params = v3.ok_or_else(|| SnmpError::Auth("encrypted v3 response without credentials".to_string()))?;
        if scoped_tag != TAG_OCTET_STRING {
            return Err(SnmpError::Ber("expected encryptedScopedPDU OCTET STRING".to_string()));
        }
        let salt: [u8; 8] = priv_params_b
            .try_into()
            .map_err(|_| SnmpError::Auth("SNMPv3 privParameters must be 8 bytes".to_string()))?;
        let ku = password_to_key(params.auth_protocol, params.priv_password);
        let kul = localize_key(params.auth_protocol, &ku, &engine_id);
        let priv_key: [u8; 16] = kul
            .get(..16)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| SnmpError::Auth("localized priv key < 16 bytes".to_string()))?;
        let iv = build_aes128_iv(engine_boots, engine_time, &salt);
        decrypted_owned = aes128_cfb_decrypt(&priv_key, &iv, scoped_b);
        let (inner_tag, inner_b, _) = decode_tlv(&decrypted_owned)?;
        if inner_tag != TAG_SEQUENCE {
            return Err(SnmpError::Ber("expected decrypted ScopedPDU SEQUENCE".to_string()));
        }
        inner_b
    } else {
        if scoped_tag != TAG_SEQUENCE {
            return Err(SnmpError::Ber("expected ScopedPDU SEQUENCE".to_string()));
        }
        scoped_b
    };

    let (_, _ctx_engine, srest) = decode_tlv(scoped_plain)?;
    let (_, _ctx_name, srest) = decode_tlv(srest)?;
    let (pdu_tag, pdu_b, _) = decode_tlv(srest)?;
    let (request_id, error_status, varbinds) = decode_pdu_body(pdu_tag, pdu_b)?;

    Ok(V3DecodedPacket {
        msg_id,
        pdu_type: pdu_tag,
        request_id,
        error_status,
        engine_id,
        engine_boots,
        engine_time,
        varbinds,
    })
}
