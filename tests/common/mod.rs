//! Shared fixtures. Test-gate tags in comments follow docs/plan/08 (SG-x.y).
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use witan::profile::{sha3_512_concat, CryptoDigest};
use witan::secure::native::NativeIdentity;
use witan::secure::EnvelopeSigner;
use witan_trust::credential::TrustedIssuer;
use witan_trust::issuer::{issue_credential_with_epoch, CredentialSigner, InMemoryIssuer};
use witan_trust::registry::{Clock, CredentialRegistry, RegistryConfig};
use witan_trust::revocation::RevokedKey;
use witan_trust::roles::{Role, RoleParams};
use witan_trust::{issue_revocation_list, Credential};

pub const T0: u64 = 1_700_000_000_000;
pub const NETWORK: &str = "testnet";
pub const EPOCH: &str = "7";
pub const TTL: u64 = 900_000;

pub fn issuer(node_id: &str) -> InMemoryIssuer {
    InMemoryIssuer::generate(node_id, "issuer-e1").unwrap()
}

pub fn trusted(i: &dyn CredentialSigner) -> TrustedIssuer {
    TrustedIssuer {
        node_id: i.node_id().to_string(),
        sig_public_key: i.sig_public_key().to_vec(),
    }
}

pub fn witan(node_id: &str) -> NativeIdentity {
    NativeIdentity::generate_with_node_id(node_id).unwrap()
}

pub fn key_hash(w: &NativeIdentity) -> CryptoDigest {
    CryptoDigest::Sha3_512(sha3_512_concat(&[w.sig_public_key()]))
}

pub fn cred(
    iss: &dyn CredentialSigner,
    w: &NativeIdentity,
    key_epoch: &str,
    now: u64,
    ttl: u64,
) -> Credential {
    let perms = Role::FullValidator
        .permissions(RoleParams {
            network: NETWORK,
            node_id: w.node_id(),
            epoch: None,
        })
        .unwrap();
    issue_credential_with_epoch(
        iss,
        key_epoch,
        w.node_id(),
        w.sig_public_key(),
        perms,
        now,
        ttl,
    )
    .unwrap()
}

/// A manually advanced clock.
#[derive(Clone)]
pub struct ManualClock(pub Arc<AtomicU64>);

impl ManualClock {
    pub fn new(t: u64) -> Self {
        Self(Arc::new(AtomicU64::new(t)))
    }
    pub fn set(&self, t: u64) {
        self.0.store(t, Ordering::SeqCst);
    }
    pub fn clock(&self) -> Clock {
        let a = self.0.clone();
        Arc::new(move || a.load(Ordering::SeqCst))
    }
}

/// Node id of the shared test **revocation signer** (WP-P1a: distinct from every issuer).
pub const REVOKER_ID: &str = "gov-revocation";

/// The shared revocation signer of the test fixtures (one key per test binary).
pub fn revoker() -> &'static InMemoryIssuer {
    static R: std::sync::OnceLock<InMemoryIssuer> = std::sync::OnceLock::new();
    R.get_or_init(|| InMemoryIssuer::generate(REVOKER_ID, "rev-e1").unwrap())
}

/// Registry trusting `iss` as credential issuer and [`revoker`] as revocation signer.
pub fn registry_cfg(iss: &dyn CredentialSigner) -> RegistryConfig {
    RegistryConfig::new(vec![trusted(iss)], vec![trusted(revoker())])
}

/// Registry trusting `iss` (+ [`revoker`]), with a **fresh** (empty) revocation list serial 1
/// valid until `T0 + 600 s`, signed by the revocation signer.
pub fn registry_with_list(iss: &dyn CredentialSigner, clock: &ManualClock) -> CredentialRegistry {
    let reg = CredentialRegistry::with_clock(registry_cfg(iss), clock.clock()).unwrap();
    let list = issue_revocation_list(revoker(), NETWORK, 1, T0, T0 + 600_000, vec![]).unwrap();
    reg.apply_revocation_list(&list, T0).unwrap();
    reg
}

pub fn revoked(w: &NativeIdentity) -> RevokedKey {
    RevokedKey::from_public_key(w.node_id(), w.sig_public_key(), T0)
}
