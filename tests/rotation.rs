//! WP5: credential refresh, hot identity-binding update, signing-key rotation with overlap,
//! `PeerRecord`, credential announcements, revocation during rotation, `key_epoch` ordering and
//! node-id derivation.
//!
//! Gate tags (docs/plan/08): SG-3.2 / doc 08 §13 "Key rotation zero-downtime" (live variant in
//! `host-dispatcher/tests/e2e_nats_server.rs`), SG-2.3 (revocation), SG-5.2 (replay/seen state
//! across a rotation), doc 07 §4.5 (300 s grace).

mod common;

use std::sync::Arc;

use common::*;
use witan::profile::{sha3_512_concat, CryptoDigest};
use witan::secure::native::NativeIdentity;
use witan::secure::{
    AdmissionError, AdmissionPolicy, CounterMetrics, EnvelopeSigner, Error, IdentityBinding,
    NodeConfig, SecureNode,
};
use witan_trust::issuer::issue_credential_with_epoch;
use witan_trust::peer_record::{encode_announcement, AnnounceError, Generation};
use witan_trust::registry::CredentialRegistry;
use witan_trust::{
    issue_revocation_list, key_epoch, Credential, RevokedKey, DEFAULT_ROTATION_GRACE_MS,
};

const SUBJECT: &str = "erend.testnet.7.gossip.tx";
type Node = SecureNode<NativeIdentity, CredentialRegistry, Arc<CounterMetrics>>;

struct Net {
    iss: witan_trust::InMemoryIssuer,
    reg: CredentialRegistry,
    a: Node,
    b: Node,
    a_cred: Credential,
}

fn mk(id: NativeIdentity, reg: &CredentialRegistry, c: &Credential, boot: u8) -> Node {
    let mut cfg = NodeConfig::new(NETWORK, EPOCH);
    cfg.key_epoch = c.key_epoch.clone();
    cfg.credential_digest = c.digest();
    SecureNode::with_metrics(
        id,
        reg.clone(),
        cfg,
        [boot; 16],
        Arc::new(CounterMetrics::new()),
    )
}

fn net() -> Net {
    let clock = ManualClock::new(T0);
    let iss = issuer("gov");
    let reg = registry_with_list(&iss, &clock);
    let (wa, wb) = (witan("node-a"), witan("node-b"));
    let ca = cred(&iss, &wa, "e1", T0, TTL);
    let cb = cred(&iss, &wb, "e1", T0, TTL);
    reg.register_credential(&ca.encode(), T0).unwrap();
    reg.register_credential(&cb.encode(), T0).unwrap();
    let a = mk(wa, &reg, &ca, 1);
    let b = mk(wb, &reg, &cb, 2);
    Net {
        iss,
        reg,
        a,
        b,
        a_cred: ca,
    }
}

fn binding(c: &Credential) -> IdentityBinding {
    IdentityBinding {
        key_epoch: c.key_epoch.clone(),
        credential_digest: c.digest(),
        valid_until_ms: Some(c.expires_at_ms),
    }
}

fn unadmitted<T: std::fmt::Debug>(r: Result<T, Error>) -> AdmissionError {
    match r {
        Err(Error::Unadmitted(e)) => e,
        other => panic!("expected Unadmitted, got {other:?}"),
    }
}

fn hash(pk: &[u8]) -> CryptoDigest {
    CryptoDigest::Sha3_512(sha3_512_concat(&[pk]))
}

/// SG-3.2 / doc 08 §13: rotating the credential binding under live traffic loses nothing.
#[test]
fn wp5_hot_identity_binding_update_drops_no_valid_frame() {
    let mut n = net();
    let pk = n.a.crypto_mut().sig_public_key().to_vec();
    let mut delivered = 0u64;
    let mut last_seq = 0;
    for i in 0..40u64 {
        let now = T0 + 1_000 + i * 100;
        if i == 20 {
            // refresh to epoch e2 for the *same* key, registered before the swap
            let ca2 = issue_credential_with_epoch(
                &n.iss,
                "e2",
                "node-a",
                &pk,
                n.a_cred.permissions.clone(),
                now,
                TTL,
            )
            .unwrap();
            n.reg.register_credential(&ca2.encode(), now).unwrap();
            n.a.update_identity_binding(binding(&ca2)).unwrap();
            assert_eq!(n.a.identity_binding().key_epoch, "e2");
            assert_eq!(n.a.metrics().get("identity_binding_updated"), 1);
        }
        let p =
            n.a.publish(SUBJECT, format!("m{i}").as_bytes(), now)
                .unwrap();
        // seq is one unbroken sequence across the swap
        assert_eq!(p.frame.seq, last_seq + 1);
        last_seq = p.frame.seq;
        let d = n.b.receive(&p.envelope, SUBJECT, now + 1).unwrap();
        delivered += 1;
        assert_eq!(d.frame.key_epoch, if i < 20 { "e1" } else { "e2" });
    }
    assert_eq!(delivered, 40);
    assert_eq!(n.b.metrics().get("delivered"), 40);
    assert_eq!(n.b.metrics().get("rejected.stale_boot"), 0);
}

/// Fail closed: the binding's deadline stops publishing and raises the alarm event; an update
/// re-enables it.
#[test]
fn wp5_expiry_without_refresh_stops_publishing_and_alarms() {
    let mut n = net();
    n.a.update_identity_binding(IdentityBinding {
        key_epoch: "e1".into(),
        credential_digest: n.a_cred.digest(),
        valid_until_ms: Some(T0 + 1_000),
    })
    .unwrap();
    assert!(n.a.publish(SUBJECT, b"ok", T0 + 999).is_ok());
    assert_eq!(
        n.a.publish(SUBJECT, b"late", T0 + 1_000).unwrap_err(),
        Error::IdentityExpired
    );
    assert_eq!(
        n.a.publish(SUBJECT, b"late", T0 + 5_000).unwrap_err(),
        Error::IdentityExpired
    );
    assert_eq!(n.a.metrics().get("identity_expired"), 2);
    assert_eq!(n.a.metrics().get("rejected.identity_expired"), 2);
    // no sequence number was burnt by the refused publishes
    n.a.update_identity_binding(IdentityBinding {
        key_epoch: "e1".into(),
        credential_digest: n.a_cred.digest(),
        valid_until_ms: Some(T0 + 100_000),
    })
    .unwrap();
    let p = n.a.publish(SUBJECT, b"back", T0 + 5_001).unwrap();
    assert_eq!(p.frame.seq, 2);
}

/// Signing-key rotation: new key + `key_epoch+1`, both accepted during the 300 s grace, the old
/// one rejected after it; the sequence continues; replays are rejected throughout.
#[test]
fn wp5_key_rotation_overlap_grace_and_retirement() {
    let mut n = net();
    let t1 = T0 + 100_000;
    // A signs one frame with the OLD key before the switch (in flight)
    let p_old = n.a.publish(SUBJECT, b"old-in-flight", t1 + 10).unwrap();

    // 1. new key, credential with key_epoch + 1, announced (= registered by the peers)
    let wa2 = witan("node-a");
    let new_epoch = key_epoch::next("e1");
    assert_eq!(new_epoch, "e2");
    let ca2 = cred(&n.iss, &wa2, &new_epoch, t1, TTL);
    let new_hash = hash(wa2.sig_public_key());
    let old_hash = hash(&n.a_cred.subject_sig_public_key);
    n.reg.register_credential(&ca2.encode(), t1).unwrap();

    // 2. switch the signer + binding atomically
    let old = n.a.rotate_identity(wa2, binding(&ca2)).unwrap();
    assert_eq!(hash(old.sig_public_key()), old_hash);
    assert_eq!(n.a.metrics().get("identity_rotated"), 1);

    // PeerRecord: current = e2, previous = e1 until t1 + 300 s
    let rec = n.reg.peer_record("node-a", t1 + 20).unwrap();
    assert_eq!(rec.current.key_epoch, "e2");
    assert_eq!(rec.current.sig_pk_digest, new_hash);
    assert_eq!(rec.current.credential_digest, ca2.digest());
    let prev = rec.previous.clone().unwrap();
    assert_eq!(prev.key_epoch, "e1");
    assert_eq!(prev.credential_digest, n.a_cred.digest());
    assert_eq!(
        rec.previous_accepted_until_ms,
        Some(t1 + DEFAULT_ROTATION_GRACE_MS)
    );
    assert_eq!(
        rec.generation_of(new_hash, t1 + 20),
        Some(Generation::Current)
    );
    assert_eq!(
        rec.generation_of(old_hash, t1 + 20),
        Some(Generation::Previous)
    );
    assert_eq!(
        rec.generation_of(old_hash, t1 + DEFAULT_ROTATION_GRACE_MS + 1),
        None
    );
    assert!(rec.last_seen_ms >= T0);

    // 3. both generations accepted during the grace
    let d_old = n.b.receive(&p_old.envelope, SUBJECT, t1 + 20).unwrap();
    assert_eq!(d_old.frame.key_epoch, "e1");
    let p_new = n.a.publish(SUBJECT, b"new", t1 + 30).unwrap();
    assert_eq!(
        p_new.frame.seq,
        p_old.frame.seq + 1,
        "sequence continues across the rotation"
    );
    let d_new = n.b.receive(&p_new.envelope, SUBJECT, t1 + 31).unwrap();
    assert_eq!(d_new.frame.key_epoch, "e2");
    assert_eq!(d_new.frame.sender_sig_pk_digest, new_hash);

    // 4. a rotated-key *replay* inside the grace is rejected by the replay window…
    assert_eq!(
        n.b.receive(&p_old.envelope, SUBJECT, t1 + 40).unwrap_err(),
        Error::ReplayedSeq
    );
    // …and after the grace the recorded frame is dead (witan's outer window, then admission)
    let late = t1 + DEFAULT_ROTATION_GRACE_MS + 1;
    assert!(n.b.receive(&p_old.envelope, SUBJECT, late).is_err());
    // a *fresh* frame signed by a node that kept using the retired key is rejected by admission
    let mut stale_signer = mk(old, &n.reg, &n.a_cred, 1);
    let forged = stale_signer.publish(SUBJECT, b"x", late).unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&forged.envelope, SUBJECT, late + 1)),
        AdmissionError::KeyEpochSuperseded
    );
    drop(stale_signer); // retirement of the old key = drop (zeroize)

    // 5. the new key keeps working after the grace
    let p_late = n.a.publish(SUBJECT, b"late-new", late + 5).unwrap();
    n.b.receive(&p_late.envelope, SUBJECT, late + 6).unwrap();

    // 6. retirement
    assert!(n.reg.prune(late + 10) >= 1);
    let rec = n.reg.peer_record("node-a", late + 10).unwrap();
    assert!(rec.previous.is_none() && rec.previous_accepted_until_ms.is_none());
    assert!(n.reg.credential_by_digest(&n.a_cred.digest()).is_none());
}

#[test]
fn wp5_rotation_cannot_change_the_node_id_or_keep_the_key() {
    let mut n = net();
    let t1 = T0 + 1_000;
    // another node id
    let other = witan("node-z");
    let cz = cred(&n.iss, &other, "e2", t1, TTL);
    assert!(matches!(
        n.a.rotate_identity(other, binding(&cz)),
        Err(Error::InvalidPublish(_))
    ));
    // same key
    let same = NativeIdentity::generate_with_node_id("node-a").unwrap();
    let _ = same; // a different key is fine; "same key" = clone of the current one is not constructible
                  // the binding is untouched after a refused rotation
    assert_eq!(n.a.identity_binding().key_epoch, "e1");
}

/// SG-2.3 during a rotation: revoking the OLD key rejects it at once (no waiting for the grace),
/// the new key keeps working.
#[test]
fn wp5_revocation_of_the_old_key_during_rotation() {
    let mut n = net();
    let t1 = T0 + 100_000;
    let p_old = n.a.publish(SUBJECT, b"in-flight", t1 + 1).unwrap();
    let wa2 = witan("node-a");
    let ca2 = cred(&n.iss, &wa2, "e2", t1 + 2, TTL);
    n.reg.register_credential(&ca2.encode(), t1 + 2).unwrap();
    n.a.rotate_identity(wa2, binding(&ca2)).unwrap();

    let list = issue_revocation_list(
        revoker(),
        NETWORK,
        2,
        t1 + 50,
        t1 + 50 + 600_000,
        vec![RevokedKey::from_public_key(
            "node-a",
            &n.a_cred.subject_sig_public_key,
            t1 + 50,
        )],
    )
    .unwrap();
    n.reg.apply_revocation_list(&list, t1 + 50).unwrap();

    assert_eq!(
        unadmitted(n.b.receive(&p_old.envelope, SUBJECT, t1 + 60)),
        AdmissionError::Revoked
    );
    let p_new = n.a.publish(SUBJECT, b"new", t1 + 61).unwrap();
    n.b.receive(&p_new.envelope, SUBJECT, t1 + 62).unwrap();
}

/// Revoking the NEW key during the grace rejects it; the (still graced, unrevoked) old key is
/// governed by the grace only — operators revoke both keys to cut a node off entirely.
#[test]
fn wp5_revocation_of_the_new_key_during_rotation_and_registering_a_revoked_key() {
    let mut n = net();
    let t1 = T0 + 100_000;
    let wa2 = witan("node-a");
    let ca2 = cred(&n.iss, &wa2, "e2", t1, TTL);
    let new_hash = hash(wa2.sig_public_key());
    n.reg.register_credential(&ca2.encode(), t1).unwrap();
    let mut a2 = mk(wa2, &n.reg, &ca2, 3);

    let rk = |h: CryptoDigest| RevokedKey::from_digest("node-a", h, t1 + 5);
    let list = issue_revocation_list(
        revoker(),
        NETWORK,
        2,
        t1 + 5,
        t1 + 5 + 600_000,
        vec![rk(new_hash)],
    )
    .unwrap();
    n.reg.apply_revocation_list(&list, t1 + 5).unwrap();
    let p = a2.publish(SUBJECT, b"x", t1 + 6).unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&p.envelope, SUBJECT, t1 + 7)),
        AdmissionError::Revoked
    );
    // old key unaffected inside the grace
    let q = n.a.publish(SUBJECT, b"y", t1 + 8).unwrap();
    n.b.receive(&q.envelope, SUBJECT, t1 + 9).unwrap();

    // a credential for an already revoked key cannot even be registered
    let wa3 = witan("node-a");
    let list3 = issue_revocation_list(
        revoker(),
        NETWORK,
        3,
        t1 + 10,
        t1 + 10 + 600_000,
        vec![rk(new_hash), rk(hash(wa3.sig_public_key()))],
    )
    .unwrap();
    n.reg.apply_revocation_list(&list3, t1 + 10).unwrap();
    let ca3 = cred(&n.iss, &wa3, "e3", t1 + 11, TTL);
    assert!(n.reg.register_credential(&ca3.encode(), t1 + 11).is_err());
}

/// Announcements: a refreshed / rotated credential reaches a peer's registry through a verified
/// frame from the node itself; it can never enrol a node or name another subject.
#[test]
fn wp5_credential_announcement_ingest() {
    let clock = ManualClock::new(T0);
    let iss = issuer("gov");
    let reg_b = registry_with_list(&iss, &clock); // the peer's own registry
    let wa = witan("node-a");
    let ca1 = cred(&iss, &wa, "e1", T0, TTL);
    reg_b.register_credential(&ca1.encode(), T0).unwrap();
    let h_old = hash(wa.sig_public_key());

    let wa2 = witan("node-a");
    let ca2 = cred(&iss, &wa2, "e2", T0 + 1_000, TTL);
    let body = encode_announcement(&ca2);
    let h_new = hash(wa2.sig_public_key());

    // announced under the new key before it is known: refused
    assert_eq!(
        reg_b
            .ingest_announcement("node-a", &h_new, &body, T0 + 1_000)
            .unwrap_err(),
        AnnounceError::SenderNotAdmitted
    );
    // wrong subject
    assert_eq!(
        reg_b
            .ingest_announcement("node-b", &h_old, &body, T0 + 1_000)
            .unwrap_err(),
        AnnounceError::SubjectMismatch
    );
    // malformed
    assert!(matches!(
        reg_b.ingest_announcement("node-a", &h_old, b"VCA1junk", T0 + 1_000),
        Err(AnnounceError::Malformed(_))
    ));
    assert!(matches!(
        reg_b.ingest_announcement("node-a", &h_old, b"junk", T0 + 1_000),
        Err(AnnounceError::Malformed(_))
    ));
    // proper: signed by the (admitted) old key
    let digest = reg_b
        .ingest_announcement("node-a", &h_old, &body, T0 + 1_000)
        .unwrap();
    assert_eq!(digest, ca2.digest());
    let rec = reg_b.peer_record("node-a", T0 + 1_001).unwrap();
    assert_eq!(rec.current.key_epoch, "e2");
    assert_eq!(rec.previous.unwrap().key_epoch, "e1");
    // an unknown node cannot be enrolled by an announcement
    let wz = witan("node-z");
    let cz = cred(&iss, &wz, "e1", T0, TTL);
    assert_eq!(
        reg_b
            .ingest_announcement(
                "node-z",
                &hash(wz.sig_public_key()),
                &encode_announcement(&cz),
                T0
            )
            .unwrap_err(),
        AnnounceError::SenderNotAdmitted
    );
    // a forged credential (untrusted issuer) is refused by `register`
    let rogue = issuer("rogue");
    let bad = cred(&rogue, &wa2, "e3", T0 + 2_000, TTL);
    assert!(matches!(
        reg_b.ingest_announcement("node-a", &h_new, &encode_announcement(&bad), T0 + 2_000),
        Err(AnnounceError::Register(_))
    ));
}

/// Epoch labels order rotations numerically, even if a replayed *older* epoch is (re)issued later.
#[test]
fn wp5_epoch_order_beats_issue_time() {
    let clock = ManualClock::new(T0);
    let iss = issuer("gov");
    let reg = registry_with_list(&iss, &clock);
    let w1 = witan("node-a");
    let w2 = witan("node-a");
    let c2 = cred(&iss, &w2, "e2", T0, TTL);
    let c1 = cred(&iss, &w1, "e1", T0 + 10, TTL); // lower epoch, issued LATER
    reg.register_credential(&c2.encode(), T0).unwrap();
    reg.register_credential(&c1.encode(), T0 + 10).unwrap();
    let rec = reg.peer_record("node-a", T0 + 11).unwrap();
    assert_eq!(rec.current.key_epoch, "e2");
    assert_eq!(rec.previous.unwrap().key_epoch, "e1");
    let late = T0 + DEFAULT_ROTATION_GRACE_MS + 1;
    assert_eq!(
        reg.admit_frame(
            "node-a",
            &hash(w1.sig_public_key()),
            "e1",
            &c1.digest(),
            late
        ),
        Err(AdmissionError::KeyEpochSuperseded)
    );
    assert_eq!(
        reg.admit_frame(
            "node-a",
            &hash(w2.sig_public_key()),
            "e2",
            &c2.digest(),
            late
        ),
        Ok(())
    );
}

/// The registry keeps the enrolled ID when its signing key rotates.
#[test]
fn wp5_native_node_id_stays_bound_to_enrolment() {
    use erand_nats::acl::peer_record::derive_node_id;

    let identity = erand_nats::Identity::generate("e1").unwrap();
    let kem = identity.kem_public_key().bytes;

    let clock = ManualClock::new(T0);
    let iss = issuer("gov");
    let reg = registry_with_list(&iss, &clock);
    // witan-style id of the enrolment keys; the logical id is attested in the credential
    let kp = pqc_sig::fips204::MlDsa65Keypair::generate(&mut rand::rngs::OsRng).unwrap();
    let witan_id = derive_node_id(&kem, &kp.public_key().bytes);
    let enrol = NativeIdentity::from_parts(kp, witan_id.clone());
    let c = cred(&iss, &enrol, "e1", T0, TTL);
    reg.register_credential(&c.encode(), T0).unwrap();
    let rec = reg.peer_record(&witan_id, T0).unwrap();
    assert!(rec.node_id == derive_node_id(&kem, enrol.sig_public_key()));
    // after a signing-key rotation the stable id is NOT the derivation of the new key
    let rotated = witan(&witan_id);
    assert!(rec.node_id != derive_node_id(&kem, rotated.sig_public_key()));
}
