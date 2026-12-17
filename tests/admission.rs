//! Registry-backed admission (WP3). Every rejection reason of `CredentialRegistry` has a test.
//!
//! Gate tags: SG-2.3 fail-closed revocation, SG-2.2 deny-by-default (see `acl_templates.rs`),
//! SG-4.3 / spec §8.4 step 6 (admission), WP2 open item D10 (`credential_digest`, key_epoch grace).

mod common;

use common::*;
use witan::profile::CryptoDigest;
use witan::secure::{AdmissionError, AdmissionPolicy};
use witan_trust::error::{CredentialError, RegisterError, RevocationError};
use witan_trust::registry::{CredentialRegistry, RegistryConfig};
use witan_trust::{issue_revocation_list, Credential, RevocationList};

struct World {
    clock: ManualClock,
    iss: witan_trust::InMemoryIssuer,
    reg: CredentialRegistry,
    w: witan::secure::native::NativeIdentity,
}

fn world() -> World {
    let clock = ManualClock::new(T0);
    let iss = issuer("gov-issuer");
    let reg = registry_with_list(&iss, &clock);
    let w = witan("witan-node-1");
    World { clock, iss, reg, w }
}

impl World {
    fn register(&self, key_epoch: &str, issued: u64, ttl: u64) -> (CryptoDigest, Credential) {
        let c = cred(&self.iss, &self.w, key_epoch, issued, ttl);
        let d = self.reg.register_credential(&c.encode(), issued).unwrap();
        assert_eq!(d, c.digest());
        (d, c)
    }
    fn admit(&self, epoch: &str, digest: &CryptoDigest, now: u64) -> Result<(), AdmissionError> {
        self.reg
            .admit_frame(self.w.node_id(), &key_hash(&self.w), epoch, digest, now)
    }
    fn list(&self, serial: u64, now: u64, entries: Vec<witan_trust::RevokedKey>) -> RevocationList {
        issue_revocation_list(revoker(), NETWORK, serial, now, now + 600_000, entries).unwrap()
    }
}

use witan::secure::EnvelopeSigner as _;

#[test]
fn sg23_valid_frame_is_admitted() {
    let w = world();
    let (d, _) = w.register("e1", T0, TTL);
    assert_eq!(w.admit("e1", &d, T0 + 1), Ok(()));
    assert_eq!(w.reg.admitted_nodes(), vec!["witan-node-1".to_string()]);
}

#[test]
fn plain_admit_without_digest_always_fails_closed() {
    let w = world();
    w.register("e1", T0, TTL);
    assert_eq!(
        w.reg.admit("witan-node-1", &key_hash(&w.w), "e1", T0),
        Err(AdmissionError::CredentialDigestMismatch)
    );
}

#[test]
fn rejects_expired_credential() {
    let w = world();
    let (d, c) = w.register("e1", T0, TTL);
    // inside the ±30 s tolerance: still accepted (same arithmetic as erand-nats)
    w.clock.set(c.expires_at_ms + 30_000);
    let l = w.list(2, c.expires_at_ms, vec![]);
    w.reg.apply_revocation_list(&l, c.expires_at_ms).unwrap();
    assert_eq!(w.admit("e1", &d, c.expires_at_ms + 30_000), Ok(()));
    assert_eq!(
        w.admit("e1", &d, c.expires_at_ms + 30_001),
        Err(AdmissionError::CredentialExpired)
    );
    // and registration of an already-expired credential is refused outright
    let old = cred(&w.iss, &w.w, "e1", T0 - 2 * TTL, TTL);
    assert_eq!(
        w.reg.register_credential(&old.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::Expired)
    );
}

#[test]
fn rejects_not_yet_valid_credential() {
    let w = world();
    // registration: issued far in the future
    let future = cred(&w.iss, &w.w, "e1", T0 + 100_000, TTL);
    assert_eq!(
        w.reg.register_credential(&future.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::NotYetValid)
    );
    // admission: registered inside the skew, then the (injected) clock is behind
    let near = cred(&w.iss, &w.w, "e1", T0 + 25_000, TTL);
    let d = w.reg.register_credential(&near.encode(), T0).unwrap();
    assert_eq!(w.admit("e1", &d, T0), Ok(()));
    assert_eq!(
        w.admit("e1", &d, T0 - 10_000),
        Err(AdmissionError::CredentialNotYetValid)
    );
}

#[test]
fn rejects_untrusted_issuer_including_key_forgery() {
    let w = world();
    let rogue = issuer("rogue-issuer");
    let c = cred(&rogue, &w.w, "e1", T0, TTL);
    assert_eq!(
        w.reg.register_credential(&c.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::UntrustedIssuer)
    );

    // erand-nats forgery regression: same issuer *node id*, attacker key. A check on the id
    // alone would accept it; ours binds the key.
    let imposter = witan_trust::InMemoryIssuer::generate("gov-issuer", "issuer-e1").unwrap();
    let forged = cred(&imposter, &w.w, "e1", T0, TTL);
    assert_eq!(
        w.reg.register_credential(&forged.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::UntrustedIssuer)
    );

    // issuer removed after registration ⇒ rejected at the next admission
    let (d, _) = w.register("e1", T0, TTL);
    assert_eq!(w.admit("e1", &d, T0), Ok(()));
    w.reg.set_trusted_issuers(vec![trusted(&rogue)]).unwrap();
    assert_eq!(w.admit("e1", &d, T0), Err(AdmissionError::UntrustedIssuer));
}

#[test]
fn rejects_tampered_credential_signature() {
    let w = world();
    let mut c = cred(&w.iss, &w.w, "e1", T0, TTL);
    c.permissions.publish_allow.push("erend.testnet.>".into());
    assert_eq!(
        w.reg.register_credential(&c.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::SignatureInvalid)
    );
}

#[test]
fn rejects_subject_key_mismatch() {
    let w = world();
    let (d, _) = w.register("e1", T0, TTL);
    // another witan key presents *this* node's id and digest
    let other = witan("witan-node-1");
    assert_eq!(
        w.reg
            .admit_frame("witan-node-1", &key_hash(&other), "e1", &d, T0),
        Err(AdmissionError::KeyMismatch)
    );
    // another node replays the digest under its own id: the digest is not registered for it
    let thief = witan("witan-node-2");
    assert_eq!(
        w.reg
            .admit_frame("witan-node-2", &key_hash(&thief), "e1", &d, T0),
        Err(AdmissionError::NotAdmitted)
    );
    // unknown sender
    assert_eq!(
        w.reg.admit_frame("nobody", &key_hash(&thief), "e1", &d, T0),
        Err(AdmissionError::NotAdmitted)
    );
}

#[test]
fn rejects_credential_digest_mismatch() {
    let w = world();
    let (d, _) = w.register("e1", T0, TTL);
    let mut bad = d;
    bad[0] ^= 1;
    assert_eq!(
        w.admit("e1", &bad, T0),
        Err(AdmissionError::CredentialDigestMismatch)
    );
    assert_eq!(
        w.admit("e1", &CryptoDigest::Sha3_512([0; 64]), T0),
        Err(AdmissionError::CredentialDigestMismatch)
    );
}

#[test]
fn sg23_rejects_revoked_key_and_refuses_to_register_it() {
    let w = world();
    let (d, _) = w.register("e1", T0, TTL);
    let l = w.list(2, T0 + 10, vec![revoked(&w.w)]);
    w.reg.apply_revocation_list(&l, T0 + 10).unwrap();
    assert_eq!(w.admit("e1", &d, T0 + 11), Err(AdmissionError::Revoked));
    assert!(w.reg.admitted_nodes().is_empty());
    let fresh = cred(&w.iss, &w.w, "e1", T0 + 20, TTL);
    assert_eq!(
        w.reg
            .register_credential(&fresh.encode(), T0 + 20)
            .unwrap_err(),
        RegisterError::Credential(CredentialError::Revoked)
    );
}

#[test]
fn sg23_never_loaded_revocation_state_fails_closed() {
    let iss = issuer("gov-issuer");
    let reg = CredentialRegistry::new(registry_cfg(&iss)).unwrap();
    let w = witan("n1");
    let c = cred(&iss, &w, "e1", T0, TTL);
    // cannot even register: revocation state unknown
    assert_eq!(
        reg.register_credential(&c.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::RevocationUnavailable)
    );
    assert_eq!(
        reg.admit_frame("n1", &key_hash(&w), "e1", &c.digest(), T0),
        Err(AdmissionError::Unavailable)
    );
    assert!(reg.admitted_nodes().is_empty());
}

#[test]
fn sg23_stale_revocation_list_fails_closed_then_recovers() {
    let w = world();
    let (d, _) = w.register("e1", T0, TTL);
    // list valid until T0 + 600 s
    assert_eq!(w.admit("e1", &d, T0 + 600_000), Ok(()));
    assert_eq!(
        w.admit("e1", &d, T0 + 600_001),
        Err(AdmissionError::RevocationStale)
    );
    w.clock.set(T0 + 700_000);
    assert!(
        w.reg.admitted_nodes().is_empty(),
        "stale ⇒ nobody is admitted"
    );
    // a fresh list restores service
    let l = w.list(2, T0 + 700_000, vec![]);
    w.reg.apply_revocation_list(&l, T0 + 700_000).unwrap();
    assert_eq!(w.admit("e1", &d, T0 + 700_001), Ok(()));
    // max_age caps even a list whose next_update is far away
    let long = issue_revocation_list(
        revoker(),
        NETWORK,
        3,
        T0 + 700_000,
        T0 + 100_000_000,
        vec![],
    )
    .unwrap();
    w.reg.apply_revocation_list(&long, T0 + 700_000).unwrap();
    assert_eq!(
        w.admit("e1", &d, T0 + 700_000 + 900_001),
        Err(AdmissionError::RevocationStale)
    );
}

#[test]
fn key_epoch_rotation_grace_is_300_seconds() {
    let w = world();
    let (d1, _) = w.register("e1", T0, TTL);
    let t_switch = T0 + 100_000;
    let (d2, _) = w.register("e2", t_switch, TTL);

    // both epochs are admitted inside the grace window (inclusive boundary)
    assert_eq!(w.admit("e1", &d1, t_switch + 1), Ok(()));
    assert_eq!(w.admit("e2", &d2, t_switch + 1), Ok(()));
    assert_eq!(w.admit("e1", &d1, t_switch + 300_000), Ok(()));
    // …and the old one is refused one millisecond after
    assert_eq!(
        w.admit("e1", &d1, t_switch + 300_001),
        Err(AdmissionError::KeyEpochSuperseded)
    );
    assert_eq!(w.admit("e2", &d2, t_switch + 300_001), Ok(()));

    // label/digest cross-use is refused
    assert_eq!(
        w.admit("e2", &d1, t_switch),
        Err(AdmissionError::KeyEpochMismatch)
    );
    assert_eq!(
        w.admit("e1", &d2, t_switch),
        Err(AdmissionError::KeyEpochMismatch)
    );
    // an epoch nobody registered
    assert_eq!(
        w.admit("e9", &d1, t_switch),
        Err(AdmissionError::KeyEpochMismatch)
    );
}

#[test]
fn replayed_older_epoch_credential_cannot_take_over() {
    let w = world();
    let c1 = cred(&w.iss, &w.w, "e1", T0, TTL);
    let (d2, _) = w.register("e2", T0 + 50_000, TTL);
    // e1 is registered *after* e2 although issued earlier: it is born superseded
    let d1 = w
        .reg
        .register_credential(&c1.encode(), T0 + 60_000)
        .unwrap();
    assert_eq!(w.admit("e2", &d2, T0 + 60_001), Ok(()));
    assert_eq!(w.admit("e1", &d1, T0 + 60_001), Ok(())); // still inside grace of e2's arrival
    assert_eq!(
        w.admit("e1", &d1, T0 + 50_000 + 300_001),
        Err(AdmissionError::KeyEpochSuperseded)
    );
}

#[test]
fn same_epoch_different_key_is_a_conflict_and_refresh_keeps_old_digest() {
    let w = world();
    let (d1, _) = w.register("e1", T0, TTL);
    // refresh (same key, same epoch, later issue time): both digests are admitted
    let (d1b, _) = w.register("e1", T0 + 400_000, TTL);
    assert_ne!(d1, d1b);
    assert_eq!(w.admit("e1", &d1, T0 + 400_001), Ok(()));
    assert_eq!(w.admit("e1", &d1b, T0 + 400_001), Ok(()));

    // a different key under the same node id and epoch is refused
    let other = witan("witan-node-1");
    let bad = cred(&w.iss, &other, "e1", T0 + 1, TTL);
    assert_eq!(
        w.reg
            .register_credential(&bad.encode(), T0 + 1)
            .unwrap_err(),
        RegisterError::KeyConflict
    );
    // re-registering the same bytes is idempotent
    assert_eq!(
        w.reg
            .register_credential(&w.register("e1", T0, TTL).1.encode(), T0)
            .unwrap(),
        d1
    );
}

#[test]
fn revocation_list_monotonic_serial_and_authenticity() {
    let w = world();
    // rollback
    let l5 = w.list(5, T0 + 1, vec![]);
    w.reg.apply_revocation_list(&l5, T0 + 1).unwrap();
    let l4 = w.list(4, T0 + 2, vec![]);
    assert_eq!(
        w.reg.apply_revocation_list(&l4, T0 + 2).unwrap_err(),
        RevocationError::SerialRollback {
            current: 5,
            offered: 4
        }
    );
    // identical re-apply is a no-op; same serial different content conflicts
    assert!(w.reg.apply_revocation_list(&l5, T0 + 3).is_ok());
    let l5b = w.list(5, T0 + 1, vec![revoked(&w.w)]);
    assert_eq!(
        w.reg.apply_revocation_list(&l5b, T0 + 3).unwrap_err(),
        RevocationError::SerialConflict(5)
    );
    assert_eq!(w.reg.revocation_serial(), Some(5));

    // un-revoking is refused (cumulative lists)
    let l6 = w.list(6, T0 + 4, vec![revoked(&w.w)]);
    w.reg.apply_revocation_list(&l6, T0 + 4).unwrap();
    let l7 = w.list(7, T0 + 5, vec![]);
    assert_eq!(
        w.reg.apply_revocation_list(&l7, T0 + 5).unwrap_err(),
        RevocationError::NotCumulative
    );

    // wrong signer (revocation signer's node id, attacker key) / unknown issuer / tampered
    let rogue = witan_trust::InMemoryIssuer::generate(REVOKER_ID, "rev-e1").unwrap();
    let forged = issue_revocation_list(&rogue, NETWORK, 99, T0, T0 + 600_000, vec![]).unwrap();
    assert_eq!(
        w.reg.apply_revocation_list(&forged, T0 + 5).unwrap_err(),
        RevocationError::SignatureInvalid
    );
    let other = issuer("someone-else");
    let foreign = issue_revocation_list(&other, NETWORK, 99, T0, T0 + 600_000, vec![]).unwrap();
    assert_eq!(
        w.reg.apply_revocation_list(&foreign, T0 + 5).unwrap_err(),
        RevocationError::UntrustedIssuer
    );
    let mut tampered = w.list(8, T0 + 6, vec![revoked(&w.w)]);
    tampered.entries.clear();
    assert_eq!(
        w.reg.apply_revocation_list(&tampered, T0 + 6).unwrap_err(),
        RevocationError::SignatureInvalid
    );
    // not fresh at apply time
    let stale = issue_revocation_list(revoker(), NETWORK, 10, T0, T0 + 1000, vec![]).unwrap();
    assert_eq!(
        w.reg.apply_revocation_list(&stale, T0 + 5000).unwrap_err(),
        RevocationError::NotFresh
    );
    let future = issue_revocation_list(
        revoker(),
        NETWORK,
        11,
        T0 + 1_000_000,
        T0 + 2_000_000,
        vec![],
    )
    .unwrap();
    assert_eq!(
        w.reg.apply_revocation_list(&future, T0).unwrap_err(),
        RevocationError::NotFresh
    );
}

// ───────────── WP-P1a: split governance roles (credential issuer ≠ revocation signer) ─────────────

#[test]
fn split_roles_revocation_list_signed_by_the_issuer_is_rejected_and_state_stays_closed() {
    let iss = issuer("gov-issuer");
    let reg = CredentialRegistry::new(registry_cfg(&iss)).unwrap();
    // the credential-issuer key signs a perfectly well-formed list
    let by_issuer = issue_revocation_list(&iss, NETWORK, 1, T0, T0 + 600_000, vec![]).unwrap();
    assert_eq!(
        reg.apply_revocation_list(&by_issuer, T0).unwrap_err(),
        RevocationError::UntrustedIssuer,
        "the issuer's node id is not a revocation signer"
    );
    assert_eq!(
        reg.apply_revocation_bytes(&by_issuer.encode(), T0)
            .unwrap_err(),
        RevocationError::UntrustedIssuer
    );
    // …and even claiming the revocation signer's node id does not help: the key is bound
    let mut relabelled = by_issuer.clone();
    relabelled.issuer_node_id = REVOKER_ID.into();
    let resigned = witan_trust::CredentialSigner::sign_with_fips_context(
        &iss,
        witan_trust::sigctx::labels::AETHEL_REVOCATION_LIST,
        &relabelled.signing_bytes(),
    )
    .unwrap();
    relabelled.signature = resigned;
    assert_eq!(
        reg.apply_revocation_list(&relabelled, T0).unwrap_err(),
        RevocationError::SignatureInvalid
    );
    // nothing was applied: the registry is still unavailable (fail closed)
    assert_eq!(reg.revocation_serial(), None);
    let w = witan("n1");
    let c = cred(&iss, &w, "e1", T0, TTL);
    assert_eq!(
        reg.register_credential(&c.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::RevocationUnavailable)
    );
    assert_eq!(
        reg.admit_frame("n1", &key_hash(&w), "e1", &c.digest(), T0),
        Err(AdmissionError::Unavailable)
    );
}

#[test]
fn split_roles_issuer_signed_list_does_not_extend_a_stale_registry() {
    let w = world();
    let (d, _) = w.register("e1", T0, TTL);
    let by_issuer =
        issue_revocation_list(&w.iss, NETWORK, 2, T0 + 700_000, T0 + 1_300_000, vec![]).unwrap();
    assert_eq!(
        w.reg
            .apply_revocation_list(&by_issuer, T0 + 700_000)
            .unwrap_err(),
        RevocationError::UntrustedIssuer
    );
    assert_eq!(w.reg.revocation_serial(), Some(1));
    assert_eq!(
        w.admit("e1", &d, T0 + 700_001),
        Err(AdmissionError::RevocationStale),
        "stale stays stale"
    );
}

#[test]
fn split_roles_credential_signed_by_the_revocation_key_is_rejected() {
    let w = world();
    let rogue_cred = cred(revoker(), &w.w, "e1", T0, TTL);
    // register (bytes and decoded), archive, announcement path all refuse it
    assert_eq!(
        w.reg
            .register_credential(&rogue_cred.encode(), T0)
            .unwrap_err(),
        RegisterError::Credential(CredentialError::UntrustedIssuer)
    );
    assert_eq!(
        w.reg.register(rogue_cred.clone(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::UntrustedIssuer)
    );
    assert_eq!(
        w.reg
            .archive_credential(rogue_cred.clone(), T0)
            .unwrap_err(),
        RegisterError::Credential(CredentialError::UntrustedIssuer)
    );
    // admission / connect check: never admitted
    assert_eq!(
        w.admit("e1", &rogue_cred.digest(), T0),
        Err(AdmissionError::NotAdmitted)
    );
    assert_eq!(
        w.reg
            .check_credential_for_connect(&rogue_cred.digest(), T0)
            .unwrap_err(),
        AdmissionError::NotAdmitted
    );
    assert!(w.reg.admitted_nodes().is_empty());
    // the revocation signer cannot be promoted to issuer at run time either
    assert!(matches!(
        w.reg
            .set_trusted_issuers(vec![trusted(&w.iss), trusted(revoker())])
            .unwrap_err(),
        RegisterError::TrustConfig(witan_trust::TrustConfigError::SharedKey)
    ));
    assert_eq!(
        w.reg
            .register_credential(&rogue_cred.encode(), T0)
            .unwrap_err(),
        RegisterError::Credential(CredentialError::UntrustedIssuer),
        "the refused change left the issuer set untouched"
    );
}

#[test]
fn split_roles_registry_config_overlap_and_empty_sets_are_refused() {
    use witan_trust::TrustConfigError as E;
    let iss = issuer("gov-issuer");
    let other = issuer("gov-2");
    let new = |a: Vec<_>, b: Vec<_>| CredentialRegistry::new(RegistryConfig::new(a, b)).err();
    assert_eq!(
        new(vec![], vec![trusted(revoker())]),
        Some(E::NoCredentialIssuers)
    );
    assert_eq!(
        new(vec![trusted(&iss)], vec![]),
        Some(E::NoRevocationSigners)
    );
    // same key in both sets (even under different node ids)
    let same_key = witan_trust::TrustedIssuer {
        node_id: "renamed".into(),
        sig_public_key: trusted(&iss).sig_public_key,
    };
    assert_eq!(new(vec![trusted(&iss)], vec![same_key]), Some(E::SharedKey));
    // same node id in both sets (different keys)
    let same_id = witan_trust::TrustedIssuer {
        node_id: "gov-issuer".into(),
        sig_public_key: trusted(&other).sig_public_key,
    };
    assert_eq!(
        new(vec![trusted(&iss)], vec![same_id.clone()]),
        Some(E::SharedNodeId("gov-issuer".into()))
    );
    assert!(RegistryConfig::new(vec![trusted(&iss)], vec![same_id])
        .validate()
        .is_err());
    // with_clock is fail-closed too
    assert!(CredentialRegistry::with_clock(
        RegistryConfig::new(vec![trusted(&iss)], vec![]),
        ManualClock::new(T0).clock()
    )
    .is_err());
    // run-time changes re-check the rule and leave the state untouched on refusal
    let w = world();
    assert!(w.reg.set_trusted_issuers(vec![]).is_err());
    assert!(w.reg.set_trusted_revocation_signers(vec![]).is_err());
    assert!(w
        .reg
        .set_trusted_revocation_signers(vec![trusted(&w.iss)])
        .is_err());
    let (d, _) = w.register("e1", T0, TTL);
    assert_eq!(w.admit("e1", &d, T0 + 1), Ok(()));
    // a legitimate revocation-signer rotation is accepted and only affects lists
    let rev2 = issuer("gov-revocation-2");
    w.reg
        .set_trusted_revocation_signers(vec![trusted(&rev2)])
        .unwrap();
    assert_eq!(
        w.admit("e1", &d, T0 + 2),
        Ok(()),
        "applied list still in force"
    );
    let old = w.list(2, T0 + 3, vec![]);
    assert_eq!(
        w.reg.apply_revocation_list(&old, T0 + 3).unwrap_err(),
        RevocationError::UntrustedIssuer
    );
    let l = issue_revocation_list(&rev2, NETWORK, 2, T0 + 3, T0 + 600_000, vec![]).unwrap();
    w.reg.apply_revocation_list(&l, T0 + 3).unwrap();
    // the serial floor survives the rotation
    let rollback = issue_revocation_list(&rev2, NETWORK, 1, T0 + 4, T0 + 600_000, vec![]).unwrap();
    assert!(matches!(
        w.reg.apply_revocation_list(&rollback, T0 + 4),
        Err(RevocationError::SerialRollback { .. })
    ));
}

#[test]
fn revocation_list_codec_roundtrip_and_strictness() {
    let w = world();
    let l = w.list(3, T0, vec![revoked(&w.w), revoked(&witan("zzz"))]);
    let bytes = l.encode();
    assert_eq!(RevocationList::decode(&bytes).unwrap(), l);
    // trailing / truncated
    let mut t = bytes.clone();
    t.push(0);
    assert!(RevocationList::decode(&t).is_err());
    assert!(RevocationList::decode(&bytes[..bytes.len() - 1]).is_err());
    // apply from bytes works
    w.reg.apply_revocation_bytes(&bytes, T0).unwrap();
    assert!(w.reg.apply_revocation_bytes(&bytes[..100], T0).is_err());
}

#[test]
fn credential_lookup_for_the_callout() {
    let w = world();
    let (d, c) = w.register("e1", T0, TTL);
    assert_eq!(w.reg.credential_by_digest(&d), Some(c.clone()));
    assert!(w
        .reg
        .credential_by_digest(&CryptoDigest::Sha3_512([7; 64]))
        .is_none());
    assert_eq!(w.reg.check_credential_for_connect(&d, T0 + 1).unwrap(), c);
    assert_eq!(
        w.reg
            .check_credential_for_connect(&CryptoDigest::Sha3_512([7; 64]), T0)
            .unwrap_err(),
        AdmissionError::NotAdmitted
    );
    let l = w.list(2, T0 + 5, vec![revoked(&w.w)]);
    w.reg.apply_revocation_list(&l, T0 + 5).unwrap();
    assert_eq!(
        w.reg.check_credential_for_connect(&d, T0 + 6).unwrap_err(),
        AdmissionError::Revoked
    );
}

#[test]
fn credential_codec_is_strict() {
    let w = world();
    let c = cred(&w.iss, &w.w, "e1", T0, TTL);
    let bytes = c.encode();
    assert_eq!(Credential::decode(&bytes).unwrap(), c);
    // ~7.5 KB before WP6; the JetStream/KV read grants add ≈ 2.5 KB (still ≤ 16 KiB codec bound)
    assert!(
        bytes.len() < 11_000,
        "credential is ~10 KB, got {}",
        bytes.len()
    );
    let mut t = bytes.clone();
    t.push(0);
    assert!(Credential::decode(&t).is_err());
    assert!(Credential::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(Credential::decode(&[]).is_err());
    let mut v = bytes.clone();
    v[0] = 2;
    assert!(Credential::decode(&v).is_err());
    // invalid permission pattern (empty token) is refused at registration
    let mut c2 = cred(&w.iss, &w.w, "e1", T0, TTL);
    c2.permissions.publish_allow = vec!["erend.testnet..tx".into()];
    // re-sign so only the pattern is wrong
    let signed = witan_trust::issue_credential_with_epoch(
        &w.iss,
        "e1",
        w.w.node_id(),
        w.w.sig_public_key(),
        c2.permissions.clone(),
        T0,
        TTL,
    )
    .unwrap();
    assert_eq!(
        w.reg.register_credential(&signed.encode(), T0).unwrap_err(),
        RegisterError::Credential(CredentialError::InvalidPermissions)
    );
}
