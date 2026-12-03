//! Pure-Rust X.509 v3 / PKCS#10 CSR PKI and `rustls` mTLS builders compatible with Checkmk 2.x / `cmkagent-rust`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Datelike, Duration as ChronoDuration, Timelike, Utc};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Canonical Common Name / DNS SAN for RustMon's receiver & pull client certificate.
/// Must NOT be a UUID because `cmkagent-rust` rejects client certs whose CN parses as UUID.
pub const RUSTMON_SITE_CN: &str = "rustmon.local";
const RUSTMON_CA_CN: &str = "RustMon Agent Root CA";

// Standard OID content bytes
const OID_CN: &[u8] = &[0x55, 0x04, 0x03]; // 2.5.4.3
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]; // 1.2.840.113549.1.1.11
const OID_EXT_SKI: &[u8] = &[0x55, 0x1d, 0x0e]; // 2.5.29.14
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_EXT_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_EXT_AKI: &[u8] = &[0x55, 0x1d, 0x23]; // 2.5.29.35
const OID_EXT_EKU: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1
const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]; // 1.3.6.1.5.5.7.3.2

/// Generated CA + site certificate material stored encrypted in SQLite.
#[derive(Debug, Clone)]
pub struct GeneratedSitePki {
    pub ca_cert_pem: String,
    pub ca_key_pkcs8_der: Vec<u8>,
    pub site_cert_pem: String,
    pub site_key_pkcs8_der: Vec<u8>,
}

/// Ensures the `ring` rustls `CryptoProvider` is installed once per process.
pub fn ensure_ring_provider() -> Arc<CryptoProvider> {
    if CryptoProvider::get_default().is_none() {
        let _ = default_provider().install_default();
    }
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(default_provider()))
}

// --- Minimal DER encoder helpers ---

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(1 + 4 + len);
    out.push(tag);
    if len < 128 {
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
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    der_tlv(0x30, &inner)
}

fn der_set(parts: &[&[u8]]) -> Vec<u8> {
    let mut inner = Vec::new();
    for p in parts {
        inner.extend_from_slice(p);
    }
    der_tlv(0x31, &inner)
}

fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

fn der_int_bytes(raw: &[u8]) -> Vec<u8> {
    let mut trimmed = raw;
    while trimmed.len() > 1 && trimmed[0] == 0 && (trimmed[1] & 0x80) == 0 {
        trimmed = &trimmed[1..];
    }
    if trimmed.is_empty() || (trimmed[0] & 0x80) != 0 {
        let mut prefixed = Vec::with_capacity(trimmed.len() + 1);
        prefixed.push(0);
        prefixed.extend_from_slice(trimmed);
        der_tlv(0x02, &prefixed)
    } else {
        der_tlv(0x02, trimmed)
    }
}

fn der_int_u8(val: u8) -> Vec<u8> {
    der_tlv(0x02, &[val])
}

fn der_bool(val: bool) -> Vec<u8> {
    der_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

fn der_bit_string(unused_bits: u8, payload: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(payload.len() + 1);
    inner.push(unused_bits);
    inner.extend_from_slice(payload);
    der_tlv(0x03, &inner)
}

fn der_explicit_ctx(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | (tag_num & 0x1f), inner)
}

fn der_implicit_ctx(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0x80 | (tag_num & 0x1f), inner)
}

fn der_name_cn(cn: &str) -> Vec<u8> {
    let oid = der_oid(OID_CN);
    let val = der_tlv(0x0c, cn.as_bytes()); // UTF8String
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn der_ec_p256_spki(pub_point: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[&der_oid(OID_EC_PUBLIC_KEY), &der_oid(OID_PRIME256V1)]);
    let bits = der_bit_string(0, pub_point);
    der_seq(&[&alg, &bits])
}

fn der_ecdsa_sha256_alg() -> Vec<u8> {
    der_seq(&[&der_oid(OID_ECDSA_SHA256)])
}

fn der_validity_days(days_valid: i64) -> Vec<u8> {
    let now = Utc::now();
    let start = now - ChronoDuration::days(1);
    let end = now + ChronoDuration::days(days_valid);
    let start_der = der_asn1_time(start);
    let end_der = der_asn1_time(end);
    der_seq(&[&start_der, &end_der])
}

fn der_asn1_time(dt: chrono::DateTime<Utc>) -> Vec<u8> {
    let year = dt.year();
    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, s.as_bytes()) // UTCTime
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, s.as_bytes()) // GeneralizedTime
    }
}

fn der_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid_der = der_oid(oid);
    let oct = der_tlv(0x04, value);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid_der, &crit, &oct])
    } else {
        der_seq(&[&oid_der, &oct])
    }
}

fn ski_20(pub_bytes: &[u8]) -> [u8; 20] {
    let digest = Sha256::digest(pub_bytes);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

fn random_positive_serial() -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    ring::rand::SecureRandom::fill(&rng, &mut bytes)
        .map_err(|_| "RNG failed generating certificate serial".to_string())?;
    bytes[0] &= 0x7f;
    if bytes[0] == 0 {
        bytes[0] = 0x01;
    }
    Ok(der_int_bytes(&bytes))
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

/// Decodes the first PEM block matching `label` into raw DER bytes.
pub fn decode_pem(pem: &str, label: &str) -> Result<Vec<u8>, String> {
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");
    let mut inside = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == begin_marker {
            inside = true;
            continue;
        }
        if line == end_marker && inside {
            return B64
                .decode(&b64)
                .map_err(|e| format!("Invalid base64 in PEM '{label}': {e}"));
        }
        if inside && !line.is_empty() {
            b64.push_str(line);
        }
    }
    Err(format!("PEM block '{label}' not found"))
}

fn sign_tbs_certificate(ca_key: &EcdsaKeyPair, tbs: &[u8]) -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let sig = ca_key
        .sign(&rng, tbs)
        .map_err(|_| "ECDSA certificate signing failed".to_string())?;
    let sig_alg = der_ecdsa_sha256_alg();
    let sig_bits = der_bit_string(0, sig.as_ref());
    Ok(der_seq(&[tbs, &sig_alg, &sig_bits]))
}

fn build_leaf_extensions(leaf_ski: &[u8; 20], ca_ski: &[u8; 20], dns_san: &str) -> Vec<u8> {
    let bc = der_extension(OID_EXT_BASIC_CONSTRAINTS, true, &der_seq(&[]));
    let ku = der_extension(OID_EXT_KEY_USAGE, true, &der_bit_string(7, &[0x80]));
    let eku = der_extension(
        OID_EXT_EKU,
        false,
        &der_seq(&[
            &der_oid(OID_EKU_SERVER_AUTH),
            &der_oid(OID_EKU_CLIENT_AUTH),
        ]),
    );
    let ski = der_extension(OID_EXT_SKI, false, &der_tlv(0x04, leaf_ski));
    let aki = der_extension(
        OID_EXT_AKI,
        false,
        &der_seq(&[&der_implicit_ctx(0, ca_ski)]),
    );
    let san = der_extension(
        OID_EXT_SAN,
        false,
        &der_seq(&[&der_implicit_ctx(2, dns_san.as_bytes())]),
    );
    let ext_seq = der_seq(&[&bc, &ku, &eku, &ski, &aki, &san]);
    der_explicit_ctx(3, &ext_seq)
}

/// Computes the 20-byte CA SubjectKeyIdentifier directly from the CA PKCS#8 private key DER.
pub fn ca_ski_from_pkcs8(ca_pkcs8_der: &[u8]) -> Result<[u8; 20], String> {
    let rng = SystemRandom::new();
    let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8_der, &rng)
        .map_err(|e| format!("Invalid CA PKCS#8 key: {e}"))?;
    Ok(ski_20(ca_key.public_key().as_ref()))
}

/// Generates an internal ECDSA P-256 Root CA and site server/client certificate (`CN=rustmon.local`).
pub fn generate_ca_and_site_identity() -> Result<GeneratedSitePki, String> {
    let rng = SystemRandom::new();
    let ca_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "Failed to generate Root CA keypair".to_string())?;
    let ca_key_pkcs8_der = ca_doc.as_ref().to_vec();
    let ca_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &ca_key_pkcs8_der, &rng)
            .map_err(|e| format!("Failed loading generated CA key: {e}"))?;
    let ca_pub = ca_key.public_key().as_ref();
    let ca_ski = ski_20(ca_pub);

    let ca_bc = der_extension(OID_EXT_BASIC_CONSTRAINTS, true, &der_seq(&[&der_bool(true)]));
    // keyUsage: keyCertSign (bit 5 = 0x04) + cRLSign (bit 6 = 0x02) -> 0x06 with 1 unused bit
    let ca_ku = der_extension(OID_EXT_KEY_USAGE, true, &der_bit_string(1, &[0x06]));
    let ca_ski_ext = der_extension(OID_EXT_SKI, false, &der_tlv(0x04, &ca_ski));
    let ca_exts = der_explicit_ctx(3, &der_seq(&[&ca_bc, &ca_ku, &ca_ski_ext]));

    let ca_name = der_name_cn(RUSTMON_CA_CN);
    let ca_tbs = der_seq(&[
        &der_explicit_ctx(0, &der_int_u8(2)),
        &random_positive_serial()?,
        &der_ecdsa_sha256_alg(),
        &ca_name,
        &der_validity_days(3650),
        &ca_name,
        &der_ec_p256_spki(ca_pub),
        &ca_exts,
    ]);
    let ca_cert_der = sign_tbs_certificate(&ca_key, &ca_tbs)?;
    let ca_cert_pem = encode_pem("CERTIFICATE", &ca_cert_der);

    // Site certificate for HTTPS Agent Receiver (port 8000) AND mTLS Pull Client
    let site_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "Failed to generate Site keypair".to_string())?;
    let site_key_pkcs8_der = site_doc.as_ref().to_vec();
    let site_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &site_key_pkcs8_der, &rng)
            .map_err(|e| format!("Failed loading generated site key: {e}"))?;
    let site_pub = site_key.public_key().as_ref();
    let site_ski = ski_20(site_pub);

    let site_tbs = der_seq(&[
        &der_explicit_ctx(0, &der_int_u8(2)),
        &random_positive_serial()?,
        &der_ecdsa_sha256_alg(),
        &ca_name,
        &der_validity_days(825),
        &der_name_cn(RUSTMON_SITE_CN),
        &der_ec_p256_spki(site_pub),
        &build_leaf_extensions(&site_ski, &ca_ski, RUSTMON_SITE_CN),
    ]);
    let site_cert_der = sign_tbs_certificate(&ca_key, &site_tbs)?;
    let site_cert_pem = encode_pem("CERTIFICATE", &site_cert_der);

    Ok(GeneratedSitePki {
        ca_cert_pem,
        ca_key_pkcs8_der,
        site_cert_pem,
        site_key_pkcs8_der,
    })
}

// --- Minimal DER reader for X.509 Name / PKCS#10 CSR parsing ---

struct DerNode<'a> {
    tag: u8,
    raw_tlv: &'a [u8],
    content: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Result<(DerNode<'_>, &[u8]), String> {
    if input.len() < 2 {
        return Err("truncated DER TLV".to_string());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err("invalid DER length octets".to_string());
        }
        let mut val = 0usize;
        for &b in &input[2..2 + count] {
            val = (val << 8) | usize::from(b);
        }
        (val, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > input.len() {
        return Err("DER element exceeds buffer".to_string());
    }
    Ok((
        DerNode {
            tag,
            raw_tlv: &input[..end],
            content: &input[hdr_len..end],
        },
        &input[end..],
    ))
}

fn read_der_children(seq_content: &[u8]) -> Result<Vec<DerNode<'_>>, String> {
    let mut rest = seq_content;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (node, next) = read_der_tlv(rest)?;
        out.push(node);
        rest = next;
    }
    Ok(out)
}

fn extract_cns_from_name(name_content: &[u8]) -> Result<Vec<String>, String> {
    let mut cns = Vec::new();
    for rdn in read_der_children(name_content)? {
        if rdn.tag != 0x31 {
            continue;
        }
        for atv in read_der_children(rdn.content)? {
            if atv.tag != 0x30 {
                continue;
            }
            let parts = read_der_children(atv.content)?;
            if parts.len() >= 2 && parts[0].tag == 0x06 && parts[0].content == OID_CN {
                let s = std::str::from_utf8(parts[1].content)
                    .map_err(|_| "Certificate CN is not valid UTF-8".to_string())?;
                cns.push(s.trim().to_string());
            }
        }
    }
    Ok(cns)
}

/// Extracts the single Subject Common Name (CN) from an X.509 DER certificate.
pub fn extract_cert_single_cn(cert_der: &[u8]) -> Result<String, String> {
    let (cert_seq, _) = read_der_tlv(cert_der)?;
    if cert_seq.tag != 0x30 {
        return Err("Invalid certificate outer SEQUENCE".to_string());
    }
    let cert_fields = read_der_children(cert_seq.content)?;
    let tbs = cert_fields
        .first()
        .ok_or_else(|| "Missing tbsCertificate".to_string())?;
    if tbs.tag != 0x30 {
        return Err("Invalid tbsCertificate SEQUENCE".to_string());
    }
    let tbs_fields = read_der_children(tbs.content)?;
    // Skip optional version [0] tag (0xa0)
    let offset = usize::from(tbs_fields.first().is_some_and(|n| n.tag == 0xa0));
    // Expected after version: serial(0), signature(1), issuer(2), validity(3), subject(4)
    let subject = tbs_fields
        .get(offset + 4)
        .ok_or_else(|| "Missing Subject Name in certificate".to_string())?;
    if subject.tag != 0x30 {
        return Err("Invalid Subject Name DER".to_string());
    }
    let cns = extract_cns_from_name(subject.content)?;
    if cns.len() != 1 {
        return Err(format!("Expected exactly 1 CN, found {}", cns.len()));
    }
    Ok(cns.into_iter().next().unwrap_or_default())
}

/// Verifies a PKCS#10 CSR PEM from `cmkagent-rust`, validates CN matches `expected_uuid`,
/// and issues a signed X.509 v3 certificate PEM chained to RustMon's Root CA.
pub fn sign_agent_csr_pem(
    ca_pkcs8_der: &[u8],
    csr_pem: &str,
    expected_uuid: &str,
) -> Result<String, String> {
    let expected_lower = expected_uuid.trim().to_ascii_lowercase();
    if expected_lower.is_empty() {
        return Err("expected_uuid cannot be empty".to_string());
    }

    let csr_der = decode_pem(csr_pem, "CERTIFICATE REQUEST")?;
    let (csr_seq, trailing) = read_der_tlv(&csr_der)?;
    if csr_seq.tag != 0x30 || !trailing.is_empty() {
        return Err("Invalid PKCS#10 CSR SEQUENCE".to_string());
    }
    let csr_parts = read_der_children(csr_seq.content)?;
    if csr_parts.len() != 3 {
        return Err("Expected 3 elements in CertificationRequest".to_string());
    }
    let cri = &csr_parts[0];
    let sig_alg = &csr_parts[1];
    let sig_bits = &csr_parts[2];
    if cri.tag != 0x30 || sig_alg.tag != 0x30 || sig_bits.tag != 0x03 || sig_bits.content.is_empty()
    {
        return Err("Malformed CertificationRequest fields".to_string());
    }

    let cri_parts = read_der_children(cri.content)?;
    if cri_parts.len() < 3 {
        return Err("Missing fields in CertificationRequestInfo".to_string());
    }
    let subject = &cri_parts[1];
    let spki = &cri_parts[2];
    if subject.tag != 0x30 || spki.tag != 0x30 {
        return Err("Invalid CSR subject or SubjectPublicKeyInfo".to_string());
    }

    let cns = extract_cns_from_name(subject.content)?;
    if cns.len() != 1 || !cns[0].eq_ignore_ascii_case(&expected_lower) {
        return Err(format!(
            "CSR Common Name mismatch (expected '{}', got {:?})",
            expected_lower, cns
        ));
    }

    // Extract raw public key bits from SubjectPublicKeyInfo
    let spki_parts = read_der_children(spki.content)?;
    if spki_parts.len() != 2 || spki_parts[0].tag != 0x30 || spki_parts[1].tag != 0x03 {
        return Err("Malformed SubjectPublicKeyInfo in CSR".to_string());
    }
    if spki_parts[1].content.is_empty() || spki_parts[1].content[0] != 0 {
        return Err("Invalid SPKI public key BIT STRING".to_string());
    }
    let pubkey_bytes = &spki_parts[1].content[1..];
    let spki_alg_parts = read_der_children(spki_parts[0].content)?;
    let spki_oid = spki_alg_parts
        .first()
        .filter(|n| n.tag == 0x06)
        .ok_or_else(|| "Missing SPKI algorithm OID".to_string())?
        .content;

    let sig_alg_parts = read_der_children(sig_alg.content)?;
    let sig_oid = sig_alg_parts
        .first()
        .filter(|n| n.tag == 0x06)
        .ok_or_else(|| "Missing CSR signatureAlgorithm OID".to_string())?
        .content;
    if sig_bits.content[0] != 0 {
        return Err("Unsupported CSR signature unused bit count".to_string());
    }
    let sig_bytes = &sig_bits.content[1..];

    // Verify self-signature over CertificationRequestInfo
    if sig_oid == OID_RSA_SHA256 && spki_oid == OID_RSA_ENCRYPTION {
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pubkey_bytes)
            .verify(cri.raw_tlv, sig_bytes)
            .map_err(|_| "CSR RSA-SHA256 self-signature verification failed".to_string())?;
    } else if sig_oid == OID_ECDSA_SHA256 && spki_oid == OID_EC_PUBLIC_KEY {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pubkey_bytes)
            .verify(cri.raw_tlv, sig_bytes)
            .map_err(|_| "CSR ECDSA-SHA256 self-signature verification failed".to_string())?;
    } else {
        return Err("Unsupported CSR signature/key algorithm (expected RSA-SHA256 or ECDSA-P256-SHA256)".to_string());
    }

    let rng = SystemRandom::new();
    let ca_key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ca_pkcs8_der, &rng)
        .map_err(|e| format!("Failed loading Root CA private key: {e}"))?;
    let ca_ski = ski_20(ca_key.public_key().as_ref());
    let leaf_ski = ski_20(pubkey_bytes);

    let tbs = der_seq(&[
        &der_explicit_ctx(0, &der_int_u8(2)),
        &random_positive_serial()?,
        &der_ecdsa_sha256_alg(),
        &der_name_cn(RUSTMON_CA_CN),
        &der_validity_days(730),
        &der_name_cn(&expected_lower),
        spki.raw_tlv,
        &build_leaf_extensions(&leaf_ski, &ca_ski, &expected_lower),
    ]);
    let cert_der = sign_tbs_certificate(&ca_key, &tbs)?;
    Ok(encode_pem("CERTIFICATE", &cert_der))
}

#[derive(Debug)]
struct UuidAgentServerVerifier {
    provider: Arc<CryptoProvider>,
    inner: Arc<dyn ServerCertVerifier>,
    expected_uuid: String,
}

impl ServerCertVerifier for UuidAgentServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let cn = extract_cert_single_cn(end_entity.as_ref()).map_err(RustlsError::General)?;
        if !cn.eq_ignore_ascii_case(&self.expected_uuid) {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }
        let sn = ServerName::try_from(self.expected_uuid.clone())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::NotValidForName))?;
        self.inner
            .verify_server_cert(end_entity, intermediates, &sn, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` for mTLS pull verification against an agent's registered UUID.
pub fn build_mtls_pull_client_config(
    ca_cert_der: &[u8],
    client_cert_der: &[u8],
    client_key_pkcs8_der: &[u8],
    expected_uuid: &str,
) -> Result<Arc<ClientConfig>, String> {
    let provider = ensure_ring_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert_der.to_vec()))
        .map_err(|e| format!("Failed adding Root CA to pull store: {e}"))?;

    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| format!("Failed building WebPkiServerVerifier: {e}"))?;

    let verifier = Arc::new(UuidAgentServerVerifier {
        provider: provider.clone(),
        inner: webpki,
        expected_uuid: expected_uuid.trim().to_ascii_lowercase(),
    });

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key_pkcs8_der.to_vec()));
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![CertificateDer::from(client_cert_der.to_vec())], key)
        .map_err(|e| format!("Failed setting site client auth certificate: {e}"))?;

    Ok(Arc::new(cfg))
}

/// Builds a `rustls::ServerConfig` for the port `8000` Agent Receiver supporting both initial
/// TLS registration (no client cert) and mTLS certificate renewal (verified client cert).
pub fn build_receiver_tls_server_config(
    ca_cert_der: &[u8],
    site_cert_der: &[u8],
    site_key_pkcs8_der: &[u8],
) -> Result<Arc<ServerConfig>, String> {
    let provider = ensure_ring_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert_der.to_vec()))
        .map_err(|e| format!("Failed adding Root CA to receiver store: {e}"))?;

    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| format!("Failed building receiver client verifier: {e}"))?;

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(site_key_pkcs8_der.to_vec()));
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![CertificateDer::from(site_cert_der.to_vec())], key)
        .map_err(|e| format!("Failed setting receiver TLS server certificate: {e}"))?;

    Ok(Arc::new(cfg))
}

/// Test/utility helper: builds a minimal ECDSA-P256 PKCS#10 CSR PEM for `cn`.
pub fn build_ecdsa_csr_pem(cn: &str) -> Result<(String, Vec<u8>), String> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "Failed generating test ECDSA key".to_string())?;
    let pkcs8 = doc.as_ref().to_vec();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, &rng)
        .map_err(|e| format!("Failed loading test ECDSA key: {e}"))?;
    let cri = der_seq(&[
        &der_int_u8(0),
        &der_name_cn(cn),
        &der_ec_p256_spki(key.public_key().as_ref()),
        &der_explicit_ctx(0, &[]),
    ]);
    let sig = key
        .sign(&rng, &cri)
        .map_err(|_| "CSR sign failed".to_string())?;
    let csr_der = der_seq(&[
        &cri,
        &der_ecdsa_sha256_alg(),
        &der_bit_string(0, sig.as_ref()),
    ]);
    Ok((encode_pem("CERTIFICATE REQUEST", &csr_der), pkcs8))
}
