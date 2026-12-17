use std::collections::BTreeMap;

use pqc_sig::fips205::SlhDsaShake192fKeypair;
use witan_trust::control::{verify_production_release, ReleaseEvidence, ReleaseVerificationError};
use witan_trust::control_proof::{sign, ControlKey, ControlKind};
use witan_trust::release::{
    combine, sign_manifest, trust_key_from_seed, trust_root_bytes, ComponentEntry, NatsServerEntry,
    ReleaseManifest, MANIFEST_VERSION_PQC,
};

#[test]
fn release_requires_the_threshold_and_a_release_bound_slh_proof() {
    let now = 1_700_000_000_000;
    let manifest = ReleaseManifest {
        v: MANIFEST_VERSION_PQC,
        release: "release-test".into(),
        network: "testnet".into(),
        git: "abcdef0".into(),
        created_at_ms: now - 1,
        expires_at_ms: now + 60_000,
        toolchain: "test".into(),
        components: BTreeMap::from([
            (
                "witan.wasm".into(),
                ComponentEntry::pqc("a".repeat(128), "witan"),
            ),
            (
                "erand_nats_v2.wasm".into(),
                ComponentEntry::pqc("b".repeat(128), "erand-nats"),
            ),
        ]),
        binaries: BTreeMap::from([("node".into(), "c".repeat(128))]),
        images: BTreeMap::new(),
        nats_server: NatsServerEntry::pqc("test-version", "d".repeat(128)),
    }
    .canonical_bytes();
    let seed_a = [0x31; 32];
    let seed_b = [0x32; 32];
    let anchors = trust_root_bytes(
        vec![
            trust_key_from_seed(&seed_a, "a").unwrap(),
            trust_key_from_seed(&seed_b, "b").unwrap(),
        ],
        2,
        false,
    )
    .unwrap();
    let partial = sign_manifest(&manifest, &seed_a, "a").unwrap();
    let signatures = combine(
        &manifest,
        &[
            partial.clone(),
            sign_manifest(&manifest, &seed_b, "b").unwrap(),
        ],
        &anchors,
        now,
    )
    .unwrap();
    let slh_signer = SlhDsaShake192fKeypair::generate(&mut rand::rngs::OsRng).unwrap();
    let slh_key = ControlKey::from_bytes(slh_signer.public_key().bytes).unwrap();
    let proof = sign(&slh_signer, ControlKind::Release, &manifest).unwrap();
    let wrong_role = sign(&slh_signer, ControlKind::Registry, &manifest).unwrap();
    let evidence = ReleaseEvidence {
        manifest: &manifest,
        threshold_signatures: &signatures,
        trust_root: &anchors,
        slh_signature: &proof,
    };
    let verify = |evidence| verify_production_release(evidence, &slh_key, "testnet", now);
    assert!(verify(evidence)
        .unwrap()
        .check_component("witan.wasm", &"a".repeat(128))
        .is_ok());
    assert!(matches!(
        verify(ReleaseEvidence {
            slh_signature: &[],
            ..evidence
        }),
        Err(ReleaseVerificationError::Slh(_))
    ));
    assert!(matches!(
        verify(ReleaseEvidence {
            slh_signature: &wrong_role,
            ..evidence
        }),
        Err(ReleaseVerificationError::Slh(_))
    ));
    let insufficient = partial.to_bytes();
    assert!(matches!(
        verify(ReleaseEvidence {
            threshold_signatures: &insufficient,
            ..evidence
        }),
        Err(ReleaseVerificationError::Threshold(_))
    ));
}
