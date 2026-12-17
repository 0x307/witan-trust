//! End-to-end: `CredentialRegistry` wired into the WP2 `SecureNode` pipeline as its
//! `AdmissionPolicy` (closes WP2 D10: `credential_digest` is now verified; spec §8.4 step 6).
//!
//! Gates: SG-4.3 (no delivery without admission), SG-2.3 (fail-closed revocation reaches the
//! pipeline), plan 09 "Tampered-replay rejection" (digest field tampering).

mod common;

use std::sync::Arc;

use common::*;
use witan::profile::{sha3_512_concat, CryptoDigest};
use witan::secure::native::NativeIdentity;
use witan::secure::outer::OuterEnvelope;
use witan::secure::{
    AdmissionError, AdmissionPolicy, CounterMetrics, EnvelopeSigner, Error, NodeConfig,
    SecureFrame, SecureNode,
};
use witan_trust::issuer::issue_credential_with_epoch;
use witan_trust::registry::CredentialRegistry;
use witan_trust::{issue_revocation_list, Credential, RevokedKey};

const SUBJECT: &str = "erend.testnet.7.gossip.tx";
type Node = SecureNode<NativeIdentity, CredentialRegistry, Arc<CounterMetrics>>;

struct Net {
    clock: ManualClock,
    iss: witan_trust::InMemoryIssuer,
    reg: CredentialRegistry,
    a: Node,
    b: Node,
    a_cred: Credential,
}

fn node(id: NativeIdentity, reg: &CredentialRegistry, c: &Credential, boot: u8) -> Node {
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
    let a = node(wa, &reg, &ca, 1);
    let b = node(wb, &reg, &cb, 2);
    Net {
        clock,
        iss,
        reg,
        a,
        b,
        a_cred: ca,
    }
}

fn unadmitted(r: Result<impl Sized, Error>) -> AdmissionError {
    match r {
        Err(Error::Unadmitted(e)) => e,
        Err(other) => panic!("expected Unadmitted, got {other:?}"),
        Ok(_) => panic!("expected Unadmitted, got Ok"),
    }
}

fn key_hash_of(n: &mut Node) -> CryptoDigest {
    CryptoDigest::Sha3_512(sha3_512_concat(&[n.crypto_mut().sig_public_key()]))
}

#[test]
fn happy_path_delivers_with_registry_admission() {
    let mut n = net();
    let p = n.a.publish(SUBJECT, b"hello", T0).unwrap();
    let d = n.b.receive(&p.envelope, SUBJECT, T0 + 5).unwrap();
    assert_eq!(d.frame.body, b"hello");
    assert_eq!(d.frame.credential_digest, n.a_cred.digest());
    assert_eq!(
        n.reg.admitted_nodes(),
        vec!["node-a".to_string(), "node-b".to_string()]
    );
    assert_eq!(n.b.metrics().get("delivered"), 1);
}

#[test]
fn tampered_credential_digest_in_a_signed_frame_is_rejected() {
    let mut n = net();
    let p = n.a.publish(SUBJECT, b"x", T0).unwrap();
    let o = OuterEnvelope::decode(&p.envelope).unwrap();
    let mut frame = SecureFrame::decode(&o.payload).unwrap();
    // the (validly signed!) frame names someone else's credential
    frame.credential_digest = CryptoDigest::Sha3_512([0xAA; 64]);
    let env =
        n.a.crypto_mut()
            .sign_envelope(frame.payload_type, &frame.encode().unwrap(), T0, 8)
            .unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&env, SUBJECT, T0 + 1)),
        AdmissionError::CredentialDigestMismatch
    );
    assert_eq!(n.b.metrics().get("rejected.unadmitted_signer"), 1);
    assert_eq!(n.b.metrics().get("delivered"), 0);
}

#[test]
fn a_node_that_never_configured_its_credential_digest_is_rejected() {
    let mut n = net();
    let wa = witan("node-a"); // different key than the registered node-a; digest default is zero
    let mut cfg = NodeConfig::new(NETWORK, EPOCH);
    cfg.key_epoch = "e1".into();
    let mut a: Node = SecureNode::with_metrics(
        wa,
        n.reg.clone(),
        cfg,
        [7; 16],
        Arc::new(CounterMetrics::new()),
    );
    let p = a.publish(SUBJECT, b"x", T0).unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&p.envelope, SUBJECT, T0 + 1)),
        AdmissionError::CredentialDigestMismatch
    );
}

#[test]
fn unregistered_sender_is_rejected_even_with_a_valid_credential() {
    let mut n = net();
    let rogue = witan("node-x");
    let rc = cred(&n.iss, &rogue, "e1", T0, TTL); // validly issued, never registered here
    let mut r = node(rogue, &n.reg, &rc, 9);
    let p = r.publish(SUBJECT, b"x", T0).unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&p.envelope, SUBJECT, T0 + 1)),
        AdmissionError::NotAdmitted
    );
}

#[test]
fn revocation_reaches_the_pipeline() {
    let mut n = net();
    let p1 = n.a.publish(SUBJECT, b"1", T0).unwrap();
    n.b.receive(&p1.envelope, SUBJECT, T0 + 1).unwrap();

    let list = issue_revocation_list(
        revoker(),
        NETWORK,
        2,
        T0 + 10,
        T0 + 610_000,
        vec![RevokedKey::from_public_key(
            "node-a",
            n.a.crypto_mut().sig_public_key(),
            T0 + 10,
        )],
    )
    .unwrap();
    n.reg.apply_revocation_list(&list, T0 + 10).unwrap();

    let p2 = n.a.publish(SUBJECT, b"2", T0 + 11).unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&p2.envelope, SUBJECT, T0 + 12)),
        AdmissionError::Revoked
    );
    // node-b is unaffected: node-a (revoked) can still *verify* nothing from it, but the
    // registry admits b's frames
    let q = n.b.publish(SUBJECT, b"3", T0 + 13).unwrap();
    let b_hash = key_hash_of(&mut n.b);
    assert_eq!(
        n.reg
            .admit_frame("node-b", &b_hash, "e1", &q.frame.credential_digest, T0 + 14),
        Ok(())
    );
    assert_eq!(n.reg.admitted_nodes(), vec!["node-b".to_string()]);
}

#[test]
fn stale_revocation_list_blocks_every_frame() {
    let mut n = net();
    let p = n.a.publish(SUBJECT, b"1", T0).unwrap();
    n.b.receive(&p.envelope, SUBJECT, T0 + 1).unwrap();
    let late = T0 + 610_001; // list valid until T0 + 600 s
    n.clock.set(late);
    let q = n.a.publish(SUBJECT, b"2", late).unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&q.envelope, SUBJECT, late + 1)),
        AdmissionError::RevocationStale
    );
    assert!(n.reg.admitted_nodes().is_empty());
}

#[test]
fn rotation_grace_through_the_pipeline() {
    let mut n = net();
    let t_switch = T0 + 100_000;
    // A's new key-epoch credential for the *same* witan key
    let pk = n.a.crypto_mut().sig_public_key().to_vec();
    let ca2 = issue_credential_with_epoch(
        &n.iss,
        "e2",
        "node-a",
        &pk,
        n.a_cred.permissions.clone(),
        t_switch,
        TTL,
    )
    .unwrap();
    n.reg.register_credential(&ca2.encode(), t_switch).unwrap();

    // frames still sent under epoch e1: fine inside the 300 s grace…
    let p_old = n.a.publish(SUBJECT, b"old", t_switch + 1).unwrap();
    n.b.receive(&p_old.envelope, SUBJECT, t_switch + 2).unwrap();
    // …rejected after it
    let t_late = t_switch + 300_001;
    let p_old2 = n.a.publish(SUBJECT, b"old2", t_late).unwrap();
    assert_eq!(
        unadmitted(n.b.receive(&p_old2.envelope, SUBJECT, t_late + 1)),
        AdmissionError::KeyEpochSuperseded
    );

    // a node using the new epoch/credential is accepted
    let wa_new = n.a.crypto_mut();
    let _ = wa_new;
    let mut cfg = n.a.config().clone();
    cfg.key_epoch = "e2".into();
    cfg.credential_digest = ca2.digest();
    // (same key ⇒ same NativeIdentity; rebuild a node around a clone is not possible, so
    // adjust the digest/epoch the frames carry by re-signing the published frame)
    let p_new = n.a.publish(SUBJECT, b"new", t_late + 5).unwrap();
    let o = OuterEnvelope::decode(&p_new.envelope).unwrap();
    let mut f = SecureFrame::decode(&o.payload).unwrap();
    f.key_epoch = "e2".into();
    f.credential_digest = ca2.digest();
    let env =
        n.a.crypto_mut()
            .sign_envelope(f.payload_type, &f.encode().unwrap(), t_late + 5, 8)
            .unwrap();
    n.b.receive(&env, SUBJECT, t_late + 6).unwrap();
}
