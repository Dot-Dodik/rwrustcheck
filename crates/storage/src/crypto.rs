//! AES-256-GCM credential encryption (`ring::aead`) and SHA-256 token hashing utilities.

use crate::StorageError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

const NONCE_LEN: usize = 12;

/// Symmetric AES-256-GCM cipher for encrypting credentials at rest in SQLite.
#[derive(Clone)]
pub struct CredentialCipher {
    key: [u8; 32],
}

impl CredentialCipher {
    /// Constructs a cipher from a 32-byte key.
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Parses a 64-character hex string (`RUSTMON_MASTER_KEY`) into a cipher.
    pub fn from_hex(hex_key: &str) -> Result<Self, StorageError> {
        let bytes = hex::decode(hex_key.trim())
            .map_err(|e| StorageError::InvalidMasterKey(e.to_string()))?;
        let key: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            StorageError::InvalidMasterKey(format!("got {} bytes, expected 32", v.len()))
        })?;
        Ok(Self { key })
    }

    /// Encrypts plaintext bytes with associated data into `12-byte nonce || ciphertext || 16-byte tag`.
    pub fn encrypt_bytes_with_aad(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| StorageError::Encryption)?;
        let key = LessSafeKey::new(unbound);

        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| StorageError::Encryption)?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| StorageError::Encryption)?;

        let mut combined = Vec::with_capacity(NONCE_LEN + in_out.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&in_out);
        Ok(combined)
    }

    /// Decrypts a `12-byte nonce || ciphertext || tag` payload with associated data.
    pub fn decrypt_bytes_with_aad(
        &self,
        combined: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        if combined.len() <= NONCE_LEN {
            return Err(StorageError::Decryption);
        }
        let mut raw = combined.to_vec();
        let nonce_bytes: [u8; NONCE_LEN] = raw[..NONCE_LEN]
            .try_into()
            .map_err(|_| StorageError::Decryption)?;
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key)
            .map_err(|_| StorageError::Decryption)?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let plaintext = key
            .open_in_place(nonce, Aad::from(aad), &mut raw[NONCE_LEN..])
            .map_err(|_| StorageError::Decryption)?;
        Ok(plaintext.to_vec())
    }

    /// Encrypts plaintext UTF-8 string into `base64(12-byte nonce || ciphertext || 16-byte tag)`.
    pub fn encrypt_str(&self, plaintext: &str) -> Result<String, StorageError> {
        let combined = self.encrypt_bytes_with_aad(plaintext.as_bytes(), &[])?;
        Ok(BASE64_STANDARD.encode(combined))
    }

    /// Decrypts a `base64(12-byte nonce || ciphertext || tag)` payload back to UTF-8 string.
    pub fn decrypt_str(&self, encoded: &str) -> Result<String, StorageError> {
        let raw = BASE64_STANDARD
            .decode(encoded.trim())
            .map_err(|_| StorageError::Decryption)?;
        let plaintext = self.decrypt_bytes_with_aad(&raw, &[])?;
        String::from_utf8(plaintext).map_err(|_| StorageError::Decryption)
    }

    /// Serializes a value as JSON and encrypts it.
    pub fn encrypt_json<T: Serialize>(&self, value: &T) -> Result<String, StorageError> {
        let json = serde_json::to_string(value)?;
        self.encrypt_str(&json)
    }

    /// Decrypts a payload and deserializes it from JSON.
    pub fn decrypt_json<T: DeserializeOwned>(&self, encoded: &str) -> Result<T, StorageError> {
        let json = self.decrypt_str(encoded)?;
        Ok(serde_json::from_str(&json)?)
    }
}

/// Computes lowercase SHA-256 hex digest for bearer tokens.
pub fn sha256_hex(raw_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_token.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_roundtrip_and_tamper_detection() {
        let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let cipher = CredentialCipher::from_hex(key_hex).expect("valid key");

        let enc1 = cipher.encrypt_str("super-secret-community").expect("encrypt 1");
        let enc2 = cipher.encrypt_str("super-secret-community").expect("encrypt 2");
        assert_ne!(enc1, enc2, "random nonces must produce distinct ciphertexts");

        let dec = cipher.decrypt_str(&enc1).expect("decrypt");
        assert_eq!(dec, "super-secret-community");

        let mut bytes = BASE64_STANDARD.decode(&enc1).expect("b64");
        let last_idx = bytes.len() - 1;
        bytes[last_idx] ^= 0xFF;
        let tampered = BASE64_STANDARD.encode(bytes);
        assert!(matches!(
            cipher.decrypt_str(&tampered),
            Err(StorageError::Decryption)
        ));
    }

    #[test]
    fn reject_invalid_master_key_length() {
        let err = CredentialCipher::from_hex("abcd")
            .err()
            .expect("short key must fail");
        assert!(matches!(err, StorageError::InvalidMasterKey(_)));
    }

    #[test]
    fn sha256_hex_is_deterministic() {
        let h1 = sha256_hex("rm_tok_12345");
        let h2 = sha256_hex("rm_tok_12345");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);
    }
}
