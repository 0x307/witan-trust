//! Dual-signed trust records and peer admission over erand-nats credentials.
//!
//! Erand owns credential issuance, admission, revocation and signature verification.
//! This crate owns the application control-record format and its dual verification policy.

#![forbid(unsafe_code)]

#[cfg(feature = "baseline-erand")]
pub mod control;
#[cfg(feature = "baseline-erand")]
pub mod peer_record;

#[cfg(feature = "baseline-erand")]
pub use erand_nats::acl::{
    anchor, control_proof, credential, error, issuer, js, key_epoch, permissions, pop, registry,
    release, revocation, roles, sigctx, subject,
};
#[cfg(feature = "baseline-erand")]
pub use erand_nats::acl::{
    decode_announcement, encode_announcement, issue_credential_with_epoch, issue_revocation_list,
    pattern_covers, patterns_overlap, subject_matches, Credential, CredentialError,
    CredentialRegistry, CredentialSigner, InMemoryIssuer, Permissions, RegistryConfig,
    RevocationList, RevokedKey, Role, RoleParams, SignerRole, TrustConfigError, TrustedIssuer,
    DEFAULT_ROTATION_GRACE_MS,
};

#[cfg(feature = "archive-pq")]
pub mod archive;
