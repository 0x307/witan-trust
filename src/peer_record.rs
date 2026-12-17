//! Compatibility for identities enrolled with the published v1 components.

use sha2::{Digest, Sha256};

pub use erand_nats::acl::peer_record::*;

/// witan 0.2.1: `hex(SHA-256(x25519_raw ‖ mlkem_raw ‖ sig_pk))`.
pub fn derive_node_id(x25519_pk: &[u8], mlkem_pk: &[u8], sig_pk: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(x25519_pk);
    h.update(mlkem_pk);
    h.update(sig_pk);
    hex::encode(h.finalize())
}

/// erand-nats 0.1.1: hashes the **base64url text** of the hybrid public key halves
/// (`HybridPublicKey::{x25519_key, mlkem_key}`), then the raw signature key.
pub fn derive_node_id_erand(x25519_key_b64: &str, mlkem_key_b64: &str, sig_pk: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(x25519_key_b64.as_bytes());
    h.update(mlkem_key_b64.as_bytes());
    h.update(sig_pk);
    hex::encode(h.finalize())
}
