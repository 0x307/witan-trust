//! WP-P1b C-13: several trust anchors per role with overlap windows — rotation of the credential
//! issuer and of the revocation signer without a flag day, and the split invariant throughout.

mod common;

use common::*;
use witan_trust::anchor::{
    active_trusted, load_anchor, render_anchor_with_window, validate_anchor_sets, Anchor,
};
use witan_trust::registry::CredentialRegistry;
use witan_trust::{issue_revocation_list, SignerRole, TrustConfigError};

fn anchor(
    role: SignerRole,
    i: &dyn witan_trust::CredentialSigner,
    from: Option<u64>,
    until: Option<u64>,
) -> Anchor {
    let b = render_anchor_with_window(
        role,
        i.node_id(),
        Some(i.key_epoch()),
        i.sig_public_key(),
        from,
        until,
    )
    .unwrap();
    load_anchor(&b, role).unwrap()
}

/// `now` → the registry's trust sets re-derived from the anchors (what the node / callout do on
/// every window tick).
fn apply(
    reg: &CredentialRegistry,
    issuers: &[Anchor],
    revokers: &[Anchor],
    now: u64,
) -> Result<(), String> {
    let i = active_trusted(issuers, now)?;
    let r = active_trusted(revokers, now)?;
    reg.set_trust_sets(i, r).map_err(|e| e.to_string())
}

#[test]
fn issuer_rotation_with_an_overlap_window() {
    let (old, new) = (issuer("gov-1"), issuer("gov-2"));
    let revoker1 = revoker();
    let issuers = [
        // old: until the end of the overlap; new: from the start of the overlap
        anchor(
            SignerRole::CredentialIssuer,
            &old,
            None,
            Some(T0 + 2_000_000),
        ),
        anchor(
            SignerRole::CredentialIssuer,
            &new,
            Some(T0 + 1_000_000),
            None,
        ),
    ];
    let revokers = [anchor(SignerRole::RevocationSigner, revoker1, None, None)];
    validate_anchor_sets(&issuers, &revokers).unwrap();

    let clock = ManualClock::new(T0);
    let reg = CredentialRegistry::with_clock(registry_cfg(&old), clock.clock()).unwrap();
    let list = issue_revocation_list(revoker1, NETWORK, 1, T0, T0 + 600_000, vec![]).unwrap();
    reg.apply_revocation_list(&list, T0).unwrap();
    let (w_old, w_new) = (witan("n-old"), witan("n-new"));
    let c_old = cred(&old, &w_old, "e1", T0, 10_000_000);
    let c_new = cred(&new, &w_new, "e1", T0, 10_000_000);

    // before the overlap: only the old issuer is trusted
    apply(&reg, &issuers, &revokers, T0).unwrap();
    assert!(reg.register(c_old.clone(), T0).is_ok());
    assert!(
        reg.register(c_new.clone(), T0).is_err(),
        "the new issuer is not trusted yet"
    );

    // (the registry fails closed on a stale revocation list: the signer re-issues one per step)
    let fresh = |serial: u64, t: u64| {
        let l = issue_revocation_list(revoker1, NETWORK, serial, t, t + 600_000, vec![]).unwrap();
        reg.apply_revocation_list(&l, t).unwrap();
    };

    // during the overlap: both are trusted (no flag day)
    apply(&reg, &issuers, &revokers, T0 + 1_500_000).unwrap();
    fresh(2, T0 + 1_500_000);
    assert_eq!(reg.trusted_sets().0.len(), 2);
    assert!(reg.register(c_new.clone(), T0 + 1_500_000).is_ok());
    let c_old2 = cred(&old, &witan("n-old2"), "e1", T0 + 1_500_000, 10_000_000);
    assert!(reg.register(c_old2, T0 + 1_500_000).is_ok());

    // after the overlap: the old issuer is no longer trusted for anything new
    apply(&reg, &issuers, &revokers, T0 + 2_000_000).unwrap();
    fresh(3, T0 + 2_000_000);
    assert_eq!(reg.trusted_sets().0.len(), 1);
    let c_old3 = cred(&old, &witan("n-old3"), "e1", T0 + 2_000_000, 10_000_000);
    assert!(reg.register(c_old3, T0 + 2_000_000).is_err());
    let c_new2 = cred(&new, &witan("n-new2"), "e1", T0 + 2_000_000, 10_000_000);
    assert!(reg.register(c_new2, T0 + 2_000_000).is_ok());
}

#[test]
fn revocation_signer_rotation_with_an_overlap_window() {
    let iss = issuer("gov-1");
    let (r_old, r_new) = (revoker(), &*Box::leak(Box::new(issuer("gov-revocation-2"))));
    let issuers = [anchor(SignerRole::CredentialIssuer, &iss, None, None)];
    let revokers = [
        anchor(
            SignerRole::RevocationSigner,
            r_old,
            None,
            Some(T0 + 2_000_000),
        ),
        anchor(
            SignerRole::RevocationSigner,
            r_new,
            Some(T0 + 1_000_000),
            None,
        ),
    ];
    let clock = ManualClock::new(T0);
    let reg = CredentialRegistry::with_clock(registry_cfg(&iss), clock.clock()).unwrap();
    apply(&reg, &issuers, &revokers, T0).unwrap();
    let l1 = issue_revocation_list(r_old, NETWORK, 1, T0, T0 + 600_000, vec![]).unwrap();
    reg.apply_revocation_list(&l1, T0).unwrap();

    // before the overlap the new signer's list is refused (state unchanged)
    let l2 = issue_revocation_list(r_new, NETWORK, 2, T0 + 10, T0 + 600_000, vec![]).unwrap();
    assert!(reg.apply_revocation_list(&l2, T0 + 10).is_err());
    assert_eq!(reg.revocation_serial(), Some(1));

    // during: both signers are accepted; the serial floor is kept across the switch
    let t = T0 + 1_500_000;
    apply(&reg, &issuers, &revokers, t).unwrap();
    let l3 = issue_revocation_list(r_new, NETWORK, 3, t, t + 600_000, vec![]).unwrap();
    reg.apply_revocation_list(&l3, t).unwrap();
    let stale_serial = issue_revocation_list(r_old, NETWORK, 2, t, t + 600_000, vec![]).unwrap();
    assert!(
        reg.apply_revocation_list(&stale_serial, t).is_err(),
        "no serial roll-back"
    );

    // after: the old signer's lists are refused, the new signer's accepted
    let t = T0 + 2_100_000;
    apply(&reg, &issuers, &revokers, t).unwrap();
    let from_old = issue_revocation_list(r_old, NETWORK, 4, t, t + 600_000, vec![]).unwrap();
    assert!(reg.apply_revocation_list(&from_old, t).is_err());
    let from_new = issue_revocation_list(r_new, NETWORK, 4, t, t + 600_000, vec![]).unwrap();
    reg.apply_revocation_list(&from_new, t).unwrap();
}

#[test]
fn the_roles_stay_disjoint_through_every_window_state() {
    let (i1, i2) = (issuer("gov-1"), issuer("gov-2"));
    // a retired issuer key can never be re-introduced as a revocation signer, even while its
    // issuer window is closed: disjointness is checked over ALL loaded anchors
    let issuers = [
        anchor(SignerRole::CredentialIssuer, &i1, None, Some(T0)),
        anchor(SignerRole::CredentialIssuer, &i2, None, None),
    ];
    let hostile = [anchor(SignerRole::RevocationSigner, &i1, None, None)];
    assert_eq!(
        validate_anchor_sets(&issuers, &hostile),
        Err(TrustConfigError::SharedKey)
    );
    // the registry refuses an atomic swap that would violate the split, and keeps its state
    let reg = CredentialRegistry::new(registry_cfg(&i2)).unwrap();
    let before = reg.trusted_sets();
    let err = reg.set_trust_sets(
        vec![trusted(&i2), trusted(revoker())],
        vec![trusted(revoker())],
    );
    assert!(err.is_err());
    assert_eq!(reg.trusted_sets(), before);
    assert!(reg
        .set_trust_sets(vec![], vec![trusted(revoker())])
        .is_err());
    assert!(reg.set_trust_sets(vec![trusted(&i2)], vec![]).is_err());
    assert_eq!(reg.trusted_sets(), before);
    // every window closed → fail closed (no trusted anchor)
    assert!(active_trusted(&issuers[..1], T0).is_err());
}
