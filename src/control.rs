//! **Signed KV records** (spec §18.4). *Nothing read from KV is trusted unsigned*: every value in
//! the four buckets is a [`KvRecord`] signed by a governance key (ML-DSA-65, FIPS 204 context)
//! that binds `(network, bucket, key, kind, issued_at, payload)` — so a value cannot be moved to
//! another key / bucket / network, cannot change kind, and cannot be forged by whoever can write
//! to the store (which, by ACL, is only the governance principals anyway).
//!
//! | bucket | key | record kind | payload | signer role (WP-P1a) | FIPS 204 context |
//! |---|---|---|---|---|---|
//! | `…_REGISTRY` | `{node_id}.{hex(credential digest)[..32]}` | `Credential` | `Credential::encode()` (issuer-signed itself) | credential issuer | `AETHEL_KV_RECORD_V1` |
//! | `…_REVOCATION` | `list` | `RevocationList` | `RevocationList::encode()` (monotonic serial, CAS-updated) | **revocation signer** | `AETHEL_REVOCATION_KV_RECORD_V1` |
//! | `…_ANNOUNCE` | `{node_id}` | `Announcement` | `encode_announcement(credential)` — the latest credential of the node | credential issuer | `AETHEL_KV_RECORD_V1` |
//! | `…_PINS` | `{sentinel_node_id}` | `SentinelPin` | [`PinRecord`] | credential issuer | `AETHEL_KV_RECORD_V1` |
//!
//! The bucket → role mapping is the single exhaustive [`bucket_role`]; the anchor set **and** the
//! signature context are both chosen from it ([`KvRecord::sign`] / [`KvRecord::open`]), so a
//! revocation-signer signature never verifies for an issuer bucket and vice versa — even if both
//! anchor sets were (mis)configured to contain the same key.

use crate::anchor::SignerRole;
use crate::credential::{Credential, TrustedIssuer};
use crate::issuer::CredentialSigner;
use crate::sigctx::{labels, verify, Convention};
use sha2::{Digest, Sha256};

use crate::js::KvBucket;

pub const RECORD_VERSION: u8 = 1;
const MAX_STR: usize = 256;
/// Larger than a maximal revocation list (1 MiB) plus framing.
pub const MAX_PAYLOAD: usize = 1_100_000;
const SIG_LEN: usize = 3309;
/// The single key of the revocation bucket.
pub const REVOCATION_KEY: &str = "list";

/// What the payload is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecordKind {
    Credential = 1,
    RevocationList = 2,
    Announcement = 3,
    SentinelPin = 4,
}

impl RecordKind {
    fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Credential,
            2 => Self::RevocationList,
            3 => Self::Announcement,
            4 => Self::SentinelPin,
            _ => return None,
        })
    }
}

/// WP-P1a: the governance role whose key signs `bucket`'s records (single source of truth, no
/// default arm: a new bucket must be classified explicitly).
pub fn bucket_role(bucket: KvBucket) -> SignerRole {
    match bucket {
        KvBucket::Registry => SignerRole::CredentialIssuer,
        KvBucket::Announce => SignerRole::CredentialIssuer,
        KvBucket::Pins => SignerRole::CredentialIssuer,
        KvBucket::Revocation => SignerRole::RevocationSigner,
    }
}

/// The FIPS 204 context of a role's KV-record signatures.
pub fn role_label(role: SignerRole) -> &'static [u8] {
    match role {
        SignerRole::CredentialIssuer => labels::AETHEL_KV_RECORD,
        SignerRole::RevocationSigner => labels::AETHEL_REVOCATION_KV_RECORD,
    }
}

/// The only record kind a bucket may hold.
pub fn bucket_kind(bucket: KvBucket) -> RecordKind {
    match bucket {
        KvBucket::Registry => RecordKind::Credential,
        KvBucket::Revocation => RecordKind::RevocationList,
        KvBucket::Announce => RecordKind::Announcement,
        KvBucket::Pins => RecordKind::SentinelPin,
    }
}

/// The bucket whose name for `network` is exactly `name`.
pub fn resolve_bucket(network: &str, name: &str) -> Option<KvBucket> {
    KvBucket::ALL.into_iter().find(|b| b.name(network) == name)
}

/// The trust anchors of both roles; [`KvRecord::open`] picks the set by bucket.
#[derive(Debug, Clone, Copy)]
pub struct KvAnchors<'a> {
    pub credential_issuers: &'a [TrustedIssuer],
    pub revocation_signers: &'a [TrustedIssuer],
}

impl<'a> KvAnchors<'a> {
    pub fn new(
        credential_issuers: &'a [TrustedIssuer],
        revocation_signers: &'a [TrustedIssuer],
    ) -> Self {
        Self {
            credential_issuers,
            revocation_signers,
        }
    }

    /// Only revocation-signer anchors (the refresher): every issuer bucket is `UntrustedIssuer`.
    pub fn revocation_only(revocation_signers: &'a [TrustedIssuer]) -> Self {
        Self::new(&[], revocation_signers)
    }

    /// Only credential-issuer anchors: the `REVOCATION` bucket is `UntrustedIssuer`.
    pub fn issuer_only(credential_issuers: &'a [TrustedIssuer]) -> Self {
        Self::new(credential_issuers, &[])
    }

    pub fn for_role(&self, role: SignerRole) -> &'a [TrustedIssuer] {
        match role {
            SignerRole::CredentialIssuer => self.credential_issuers,
            SignerRole::RevocationSigner => self.revocation_signers,
        }
    }
}

/// Why a record was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    Malformed(&'static str),
    UnsupportedVersion(u8),
    /// network / bucket / key / kind differ from where the value was found.
    WrongBinding(&'static str),
    UntrustedIssuer,
    BadSignature,
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RecordError {}

/// Where the record is expected to live.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    pub network: &'a str,
    pub bucket: &'a str,
    pub key: &'a str,
    pub kind: RecordKind,
}

/// A governance-signed KV value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvRecord {
    pub version: u8,
    pub kind: RecordKind,
    pub network: String,
    pub bucket: String,
    pub key: String,
    pub issued_at_ms: u64,
    pub issuer_node_id: String,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

fn put_u64(o: &mut Vec<u8>, v: u64) {
    o.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes(o: &mut Vec<u8>, b: &[u8]) {
    put_u64(o, b.len() as u64);
    o.extend_from_slice(b);
}

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RecordError> {
        if self.0.len() < n {
            return Err(RecordError::Malformed("truncated"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, RecordError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, RecordError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn bytes(&mut self, max: usize) -> Result<&'a [u8], RecordError> {
        let n = self.u64()?;
        if n > max as u64 || n > self.0.len() as u64 {
            return Err(RecordError::Malformed("length out of range"));
        }
        self.take(n as usize)
    }
    fn string(&mut self) -> Result<String, RecordError> {
        String::from_utf8(self.bytes(MAX_STR)?.to_vec())
            .map_err(|_| RecordError::Malformed("utf-8"))
    }
}

impl KvRecord {
    fn fields(&self, o: &mut Vec<u8>) {
        o.push(self.version);
        o.push(self.kind as u8);
        put_bytes(o, self.network.as_bytes());
        put_bytes(o, self.bucket.as_bytes());
        put_bytes(o, self.key.as_bytes());
        put_u64(o, self.issued_at_ms);
        put_bytes(o, self.issuer_node_id.as_bytes());
        put_bytes(o, &self.payload);
    }

    /// The signed bytes.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut o = Vec::new();
        self.fields(&mut o);
        o
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        self.fields(&mut o);
        put_bytes(&mut o, &self.signature);
        o
    }

    /// Strict decode (no signature check).
    pub fn decode(b: &[u8]) -> Result<Self, RecordError> {
        let mut r = Rd(b);
        let version = r.u8()?;
        if version != RECORD_VERSION {
            return Err(RecordError::UnsupportedVersion(version));
        }
        let kind = RecordKind::from_u8(r.u8()?).ok_or(RecordError::Malformed("kind"))?;
        let network = r.string()?;
        let bucket = r.string()?;
        let key = r.string()?;
        let issued_at_ms = r.u64()?;
        let issuer_node_id = r.string()?;
        let payload = r.bytes(MAX_PAYLOAD)?.to_vec();
        let signature = r.bytes(SIG_LEN)?.to_vec();
        if !r.0.is_empty() {
            return Err(RecordError::Malformed("trailing bytes"));
        }
        Ok(Self {
            version,
            kind,
            network,
            bucket,
            key,
            issued_at_ms,
            issuer_node_id,
            payload,
            signature,
        })
    }

    /// The bucket `e` names and its role, after checking that `kind` is the one record kind the
    /// bucket may hold.
    fn classify(e: &Expect<'_>, kind: RecordKind) -> Result<SignerRole, RecordError> {
        let bucket =
            resolve_bucket(e.network, e.bucket).ok_or(RecordError::WrongBinding("bucket"))?;
        if bucket_kind(bucket) != kind || e.kind != kind {
            return Err(RecordError::WrongBinding("kind"));
        }
        Ok(bucket_role(bucket))
    }

    /// Sign for `e`'s bucket with the context of that bucket's role ([`bucket_role`]). The caller
    /// must pass the key of that role; a wrong key simply never verifies.
    pub fn sign(
        signer: &dyn CredentialSigner,
        kind: RecordKind,
        e: Expect<'_>,
        issued_at_ms: u64,
        payload: Vec<u8>,
    ) -> Result<Self, RecordError> {
        let role = Self::classify(&e, kind)?;
        let mut r = Self {
            version: RECORD_VERSION,
            kind,
            network: e.network.to_string(),
            bucket: e.bucket.to_string(),
            key: e.key.to_string(),
            issued_at_ms,
            issuer_node_id: signer.node_id().to_string(),
            payload,
            signature: Vec::new(),
        };
        r.signature = signer
            .sign_with_fips_context(role_label(role), &r.signing_bytes())
            .map_err(|_| RecordError::BadSignature)?;
        Ok(r)
    }

    /// Verify the original ML-DSA layer for historical or compatibility use.
    /// Decode **and verify** bytes read from `expect`'s location. The bucket decides the role
    /// ([`bucket_role`]): only that role's anchors (node id *and* key) and that role's context are
    /// accepted. Every failure is a refusal.
    pub fn open(
        bytes: &[u8],
        expect: Expect<'_>,
        anchors: KvAnchors<'_>,
    ) -> Result<Self, RecordError> {
        let (bytes, _) = crate::control_proof::split(bytes).map_err(RecordError::Malformed)?;
        let r = Self::decode(bytes)?;
        if r.network != expect.network {
            return Err(RecordError::WrongBinding("network"));
        }
        if r.bucket != expect.bucket {
            return Err(RecordError::WrongBinding("bucket"));
        }
        if r.key != expect.key {
            return Err(RecordError::WrongBinding("key"));
        }
        if r.kind != expect.kind {
            return Err(RecordError::WrongBinding("kind"));
        }
        let role = Self::classify(&expect, r.kind)?;
        let label = role_label(role);
        let mut any = false;
        let msg = r.signing_bytes();
        for t in anchors
            .for_role(role)
            .iter()
            .filter(|t| t.node_id == r.issuer_node_id)
        {
            any = true;
            if verify(
                &t.sig_public_key,
                Convention::Fips204Context,
                label,
                &msg,
                &r.signature,
            ) {
                return Ok(r);
            }
        }
        Err(if any {
            RecordError::BadSignature
        } else {
            RecordError::UntrustedIssuer
        })
    }
}

/// A Sentinel pin (`PINS` bucket payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinRecord {
    pub node_id: String,
    pub kem_public_key_json: String,
    pub sig_public_key: Vec<u8>,
    pub pinned_at_ms: u64,
    /// Scheduled retirement of this identity (rotation overlap), if any.
    pub retire_at_ms: Option<u64>,
}

impl PinRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        put_bytes(&mut o, self.node_id.as_bytes());
        put_bytes(&mut o, self.kem_public_key_json.as_bytes());
        put_bytes(&mut o, &self.sig_public_key);
        put_u64(&mut o, self.pinned_at_ms);
        match self.retire_at_ms {
            Some(t) => {
                o.push(1);
                put_u64(&mut o, t);
            }
            None => o.push(0),
        }
        o
    }

    pub fn decode(b: &[u8]) -> Result<Self, RecordError> {
        let mut r = Rd(b);
        let node_id = r.string()?;
        let kem = String::from_utf8(r.bytes(16 * 1024)?.to_vec())
            .map_err(|_| RecordError::Malformed("utf-8"))?;
        let sig_public_key = r.bytes(4096)?.to_vec();
        let pinned_at_ms = r.u64()?;
        let retire_at_ms = match r.u8()? {
            0 => None,
            1 => Some(r.u64()?),
            _ => return Err(RecordError::Malformed("retire tag")),
        };
        if !r.0.is_empty() {
            return Err(RecordError::Malformed("trailing bytes"));
        }
        Ok(Self {
            node_id,
            kem_public_key_json: kem,
            sig_public_key,
            pinned_at_ms,
            retire_at_ms,
        })
    }
}

/// Stable key for the deployed registry layout.
pub fn registry_key(c: &Credential) -> String {
    format!(
        "{}.{}",
        c.subject_node_id,
        hex::encode(&Sha256::digest(c.encode())[..16])
    )
}

impl KvRecord {
    /// Verify the deployed record with both governance proofs and the expected storage binding.
    pub fn open_dual(
        value: &[u8],
        expect: Expect<'_>,
        anchors: KvAnchors<'_>,
        registry_key: &crate::control_proof::ControlKey,
        revocation_key: &crate::control_proof::ControlKey,
    ) -> Result<Self, RecordError> {
        use crate::control_proof::{split, ControlKind};

        if registry_key.as_bytes() == revocation_key.as_bytes() {
            return Err(RecordError::UntrustedIssuer);
        }
        let (body, proof) = split(value).map_err(RecordError::Malformed)?;
        let (key, kind) = match Self::classify(&expect, expect.kind)? {
            SignerRole::CredentialIssuer => (registry_key, ControlKind::Registry),
            SignerRole::RevocationSigner => (revocation_key, ControlKind::Revocation),
        };
        key.verify(kind, body, proof.ok_or(RecordError::BadSignature)?)
            .map_err(|_| RecordError::BadSignature)?;
        Self::open(body, expect, anchors)
    }
}

/// Exact signed bytes and trust inputs for the production release verifier.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseEvidence<'a> {
    pub manifest: &'a [u8],
    pub threshold_signatures: &'a [u8],
    pub trust_root: &'a [u8],
    pub slh_signature: &'a [u8],
}

#[derive(Debug)]
pub enum ReleaseVerificationError {
    Threshold(crate::release::ReleaseError),
    Slh(&'static str),
}

/// Verify the release threshold and the independent SLH proof before accepting a manifest.
pub fn verify_production_release(
    evidence: ReleaseEvidence<'_>,
    slh_key: &crate::control_proof::ControlKey,
    network: &str,
    now_ms: u64,
) -> Result<crate::release::VerifiedRelease, ReleaseVerificationError> {
    let verified = crate::release::verify_release(
        evidence.manifest,
        evidence.threshold_signatures,
        evidence.trust_root,
        network,
        now_ms,
        false,
    )
    .map_err(ReleaseVerificationError::Threshold)?;
    slh_key
        .verify(
            crate::control_proof::ControlKind::Release,
            evidence.manifest,
            evidence.slh_signature,
        )
        .map_err(ReleaseVerificationError::Slh)?;
    Ok(verified)
}
