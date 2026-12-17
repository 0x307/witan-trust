//! Role ACL templates (SG-2.2): deny-by-default, deny-wins, and "each role cannot publish /
//! subscribe outside its subjects".

use erand_nats::NatsPermissions;
use proptest::prelude::*;
use witan_trust::{Permissions, Role, RoleParams};

const N: &str = "testnet";
const ID: &str = "n1";

fn perms(role: Role, epoch: Option<&'static str>) -> Permissions {
    role.permissions(RoleParams {
        network: N,
        node_id: ID,
        epoch,
    })
    .unwrap()
}

/// Subjects covering the whole taxonomy plus hostile neighbours.
fn corpus() -> Vec<&'static str> {
    vec![
        "erend.testnet.7.gossip.tx",
        "erend.testnet.7.gossip.block-proposal",
        "erend.testnet.7.gossip.finality-vote",
        "erend.testnet.7.gossip.state-sync",
        "erend.testnet.8.gossip.tx",
        "erend.testnet.peers.n1.discovery",
        "erend.testnet.peers.n2.discovery",
        "erend.testnet.control.revocation",
        "erend.testnet.control.security-advisory",
        "erend.testnet.control.quorum.request.abc",
        "erend.testnet.control.quorum.reply.abc.n1",
        "erend.testnet.control.quorum.reply.abc.n2",
        "erend.testnet.control.quorum.reply.abc",
        "erend.testnet.control.quorum.reply.abc.n1.extra",
        "erend.other.7.gossip.tx",
        "erend.testnet.7.gossip",
        "erend.testnet.7.gossip.tx.extra",
        "erend.testnet.peers.n1",
        "$SYS.REQ.USER.AUTH",
        "$JS.API.STREAM.CREATE.X",
        "_INBOX.abc",
        "aethel.testnet.7.gossip.tx",
        // WP6 JetStream / KV subjects
        "$JS.API.STREAM.INFO.AETHEL_testnet_BLOCKS",
        "$JS.API.STREAM.INFO.AETHEL_other_BLOCKS",
        "$JS.API.DIRECT.GET.AETHEL_testnet_BLOCKS",
        "$JS.API.STREAM.CREATE.AETHEL_testnet_BLOCKS",
        "$JS.API.STREAM.DELETE.AETHEL_testnet_BLOCKS",
        "$JS.API.STREAM.PURGE.KV_AETHEL_testnet_REVOCATION",
        "$JS.API.STREAM.NAMES",
        "$JS.API.STREAM.INFO.KV_AETHEL_testnet_REVOCATION",
        "$JS.API.CONSUMER.CREATE.KV_AETHEL_testnet_REVOCATION",
        "$JS.API.CONSUMER.CREATE.AETHEL_testnet_BLOCKS.x",
        "$JS.API.CONSUMER.DELETE.KV_AETHEL_testnet_REVOCATION.x",
        "$KV.AETHEL_testnet_REVOCATION.list",
        "$KV.AETHEL_testnet_REGISTRY.n1.abc",
        "$KV.AETHEL_other_REVOCATION.list",
        "_INBOX.n1.x",
        "_INBOX.n2.x",
    ]
}

/// Every JetStream/KV subject of the corpus a role may *publish* to.
fn js_pub(p: &Permissions) -> Vec<&'static str> {
    corpus()
        .into_iter()
        .filter(|s| (s.starts_with("$JS.") || s.starts_with("$KV.")) && p.is_publish_allowed(s))
        .collect()
}

const READ_ONLY_JS: [&str; 4] = [
    "$JS.API.STREAM.INFO.AETHEL_testnet_BLOCKS",
    "$JS.API.DIRECT.GET.AETHEL_testnet_BLOCKS",
    "$JS.API.STREAM.INFO.KV_AETHEL_testnet_REVOCATION",
    "$JS.API.CONSUMER.CREATE.KV_AETHEL_testnet_REVOCATION",
];

#[test]
fn wp6_every_role_is_denied_stream_lifecycle_and_enumeration() {
    for role in Role::ALL {
        let p = perms(role, None);
        for s in [
            "$JS.API.STREAM.CREATE.AETHEL_testnet_BLOCKS",
            "$JS.API.STREAM.DELETE.AETHEL_testnet_BLOCKS",
            "$JS.API.STREAM.PURGE.KV_AETHEL_testnet_REVOCATION",
            "$JS.API.STREAM.NAMES",
            "$JS.API.CONSUMER.DELETE.KV_AETHEL_testnet_REVOCATION.x",
            "$JS.API.CONSUMER.CREATE.AETHEL_testnet_BLOCKS.x", // no consumers on gossip streams
            "$JS.API.STREAM.INFO.AETHEL_other_BLOCKS",         // other network
            "$KV.AETHEL_other_REVOCATION.list",
        ] {
            assert!(!p.is_publish_allowed(s), "{} may publish {s}", role.name());
        }
    }
}

#[test]
fn wp6_validators_read_js_but_cannot_write_kv() {
    let p = perms(Role::FullValidator, None);
    assert_eq!(js_pub(&p), READ_ONLY_JS.to_vec());
    assert!(!p.is_publish_allowed("$KV.AETHEL_testnet_REVOCATION.list"));
    assert!(!p.is_publish_allowed("$KV.AETHEL_testnet_REGISTRY.n1.abc"));
    // own inbox only
    assert!(p.is_subscribe_allowed("_INBOX.n1.x"));
    assert!(p.is_subscribe_allowed("_INBOX.n1.>"));
    assert!(!p.is_subscribe_allowed("_INBOX.n2.x"));
    assert!(!p.is_subscribe_allowed("_INBOX.>"));
}

#[test]
fn wp6_observers_are_strictly_read_only() {
    let p = perms(Role::Archive, None);
    assert_eq!(js_pub(&p), READ_ONLY_JS.to_vec());
    for s in corpus() {
        if s.starts_with("erend.") || s.starts_with("$KV.") {
            assert!(!p.is_publish_allowed(s), "{s}");
        }
    }
    assert!(p.is_subscribe_allowed("_INBOX.n1.x"));
}

#[test]
fn wp6_light_client_and_sentinel_get_least_privilege_reads() {
    let l = perms(Role::LightClient, None);
    assert!(l.is_publish_allowed("$JS.API.STREAM.INFO.AETHEL_testnet_BLOCKS"));
    assert!(l.is_publish_allowed("$JS.API.CONSUMER.CREATE.KV_AETHEL_testnet_REVOCATION"));
    assert!(!l.is_publish_allowed("$JS.API.STREAM.INFO.AETHEL_testnet_STATE")); // not its stream
    assert!(!l.is_publish_allowed("$JS.API.STREAM.INFO.AETHEL_testnet_SYNC"));
    assert!(!l.is_publish_allowed("$JS.API.STREAM.INFO.KV_AETHEL_testnet_PINS"));
    let s = perms(Role::Sentinel, None);
    assert!(s.is_publish_allowed("$JS.API.STREAM.INFO.AETHEL_testnet_CONTROL"));
    assert!(!s.is_publish_allowed("$JS.API.STREAM.INFO.AETHEL_testnet_BLOCKS"));
    assert!(!s.is_publish_allowed("$KV.AETHEL_testnet_PINS.x"));
}

#[test]
fn wp6_only_the_governance_issuer_can_write_kv() {
    for role in Role::ALL {
        let p = perms(role, None);
        let can = [
            "$KV.AETHEL_testnet_REVOCATION.list",
            "$KV.AETHEL_testnet_REGISTRY.n1.abc",
        ]
        .iter()
        .all(|s| p.is_publish_allowed(s));
        assert_eq!(can, role == Role::GovernanceIssuer, "{}", role.name());
        assert!(!p.is_publish_allowed("$KV.AETHEL_other_REVOCATION.list"));
        assert!(!p.is_publish_allowed("$KV.AETHEL_testnet_OTHER.x"));
    }
    // and it cannot touch the gossip plane
    let g = perms(Role::GovernanceIssuer, None);
    for s in corpus().into_iter().filter(|s| s.starts_with("erend.")) {
        assert!(
            !g.is_publish_allowed(s) && !g.is_subscribe_allowed(s),
            "{s}"
        );
    }
}

/// The pre-WP6 part of the corpus (gossip taxonomy); the WP6 JetStream/KV subjects have their own
/// tests below.
fn legacy(s: &str) -> bool {
    !(s.starts_with("$KV.")
        || s.contains("AETHEL_")
        || s.starts_with("_INBOX.n")
        || s.ends_with(".NAMES"))
}

fn allowed_pub(p: &Permissions) -> Vec<&'static str> {
    corpus()
        .into_iter()
        .filter(|s| legacy(s) && p.is_publish_allowed(s))
        .collect()
}

fn allowed_sub(p: &Permissions) -> Vec<&'static str> {
    corpus()
        .into_iter()
        .filter(|s| legacy(s) && p.is_subscribe_allowed(s))
        .collect()
}

#[test]
fn sg22_full_validator_publish_set_is_exactly_its_subjects() {
    let p = perms(Role::FullValidator, None);
    assert_eq!(
        allowed_pub(&p),
        vec![
            "erend.testnet.7.gossip.tx",
            "erend.testnet.7.gossip.block-proposal",
            "erend.testnet.7.gossip.finality-vote",
            "erend.testnet.7.gossip.state-sync",
            "erend.testnet.8.gossip.tx", // epoch wildcard: a 900 s credential outlives an epoch
            "erend.testnet.peers.n1.discovery",
            "erend.testnet.control.quorum.request.abc",
            "erend.testnet.control.quorum.reply.abc.n1",
        ]
    );
    // pinned epoch
    let pinned = perms(Role::FullValidator, Some("7"));
    assert!(pinned.is_publish_allowed("erend.testnet.7.gossip.tx"));
    assert!(!pinned.is_publish_allowed("erend.testnet.8.gossip.tx"));
    // may never publish revocations / advisories / JetStream admin / $SYS, nor ack as someone else
    for s in [
        "erend.testnet.control.revocation",
        "erend.testnet.control.security-advisory",
        "$JS.API.STREAM.CREATE.X",
        "$KV.AETHEL_testnet_REVOCATION.list",
        "$SYS.REQ.USER.AUTH",
        "erend.testnet.control.quorum.reply.abc.n2",
        "erend.testnet.peers.n2.discovery",
    ] {
        assert!(!p.is_publish_allowed(s), "{s}");
    }
}

#[test]
fn sg22_full_validator_subscribe_set() {
    let p = perms(Role::FullValidator, None);
    let got = allowed_sub(&p);
    for ok in [
        "erend.testnet.7.gossip.tx",
        "erend.testnet.8.gossip.tx",
        "erend.testnet.peers.n2.discovery",
        "erend.testnet.control.revocation",
        "erend.testnet.control.security-advisory",
        "erend.testnet.control.quorum.reply.abc.n2",
        "erend.testnet.control.quorum.request.abc",
    ] {
        assert!(got.contains(&ok), "{ok}");
    }
    for no in [
        "erend.other.7.gossip.tx",
        "$SYS.REQ.USER.AUTH",
        "$JS.API.STREAM.CREATE.X",
        "aethel.testnet.7.gossip.tx",
        "erend.testnet.7.gossip", // '>' needs ≥ 1 more token
        "erend.testnet.peers.n1", // not a discovery subject
    ] {
        assert!(!got.contains(&no), "{no}");
    }
    // wildcard subscriptions: allowed only when fully covered
    assert!(p.is_subscribe_allowed("erend.testnet.7.gossip.>"));
    assert!(p.is_subscribe_allowed("erend.testnet.*.gossip.*"));
    assert!(p.is_subscribe_allowed("erend.testnet.control.>"));
    assert!(!p.is_subscribe_allowed("erend.testnet.>"));
    assert!(!p.is_subscribe_allowed(">"));
    assert!(!p.is_subscribe_allowed("*.*.*.*.*"));
    assert!(!p.is_subscribe_allowed("erend.testnet.*.>"));
    assert!(!p.is_subscribe_allowed("$SYS.>"));
}

#[test]
fn sg22_light_client() {
    let p = perms(Role::LightClient, None);
    assert_eq!(allowed_pub(&p), vec!["erend.testnet.peers.n1.discovery"]);
    assert_eq!(
        allowed_sub(&p),
        vec![
            "erend.testnet.7.gossip.block-proposal",
            "erend.testnet.7.gossip.finality-vote",
        ]
    );
    assert!(!p.is_subscribe_allowed("erend.testnet.7.gossip.>"));
    assert!(!p.is_subscribe_allowed("erend.testnet.7.gossip.*"));
}

#[test]
fn sg22_archive_is_read_only() {
    let p = perms(Role::Archive, None);
    assert!(allowed_pub(&p).is_empty());
    let sub = allowed_sub(&p);
    assert!(sub.iter().all(|s| s.starts_with("erend.testnet.")));
    assert!(sub.contains(&"erend.testnet.control.revocation"));
    assert!(p.is_subscribe_allowed("erend.testnet.>"));
    assert!(!p.is_subscribe_allowed("erend.>"));
    assert!(!p.is_subscribe_allowed("$SYS.>"));
    assert_eq!(Role::from_name("observer"), Some(Role::Archive));
}

#[test]
fn sg22_sentinel() {
    let p = perms(Role::Sentinel, None);
    assert_eq!(
        allowed_pub(&p),
        vec![
            "erend.testnet.control.revocation",
            "erend.testnet.control.security-advisory"
        ]
    );
    let sub = allowed_sub(&p);
    assert!(sub.contains(&"erend.testnet.peers.n2.discovery"));
    assert!(sub.contains(&"erend.testnet.control.quorum.reply.abc.n2"));
    assert!(!sub.contains(&"erend.testnet.7.gossip.tx"));
}

#[test]
fn sg22_governance_issuer_has_no_network_access() {
    let p = perms(Role::GovernanceIssuer, None);
    assert!(allowed_pub(&p).is_empty());
    assert!(allowed_sub(&p).is_empty());
}

#[test]
fn sg22_deny_by_default_and_deny_wins() {
    let empty = Permissions::default();
    assert!(!empty.is_publish_allowed("a.b"));
    assert!(!empty.is_subscribe_allowed("a.b"));

    let p = Permissions {
        publish_allow: vec!["a.>".into()],
        publish_deny: vec!["a.b.*".into()],
        subscribe_allow: vec!["a.>".into()],
        subscribe_deny: vec!["a.b.*".into()],
        max_response_count: None,
    };
    assert!(p.is_publish_allowed("a.c"));
    assert!(p.is_publish_allowed("a.b")); // deny pattern needs a third token
    assert!(!p.is_publish_allowed("a.b.c"));
    assert!(p.is_publish_allowed("a.b.c.d")); // `*` is exactly one token
    assert!(p.is_subscribe_allowed("a.c.>"));
    assert!(!p.is_subscribe_allowed("a.b.c"));
    // a broad subscription that *could* match a denied subject is refused (conservative)
    assert!(!p.is_subscribe_allowed("a.>"));
    assert!(!p.is_subscribe_allowed("a.*.c"));
    assert!(p.is_subscribe_allowed("a.*"));
    // unmatched subject
    assert!(!p.is_publish_allowed("b.c"));
}

#[test]
fn malformed_subjects_are_denied_even_under_a_catch_all_allow() {
    let p = Permissions {
        publish_allow: vec![">".into()],
        subscribe_allow: vec![">".into()],
        ..Default::default()
    };
    for bad in ["", ".", "a..b", "a.", ".a", "a.*", "a.>", "a b", "a.\tb"] {
        assert!(!p.is_publish_allowed(bad), "{bad:?}");
    }
    for bad in ["", "a..b", "a.", ".a", "a b", "a.>.b", "a*"] {
        assert!(!p.is_subscribe_allowed(bad), "{bad:?}");
    }
    assert!(p.is_publish_allowed("a.b"));
    // an invalid pattern in a credential is a registration error (see admission.rs); evaluation
    // of such a list matches nothing
    let broken = Permissions {
        publish_allow: vec!["a..b".into(), "a.>.b".into()],
        ..Default::default()
    };
    assert!(!broken.is_publish_allowed("a.x.b"));
    assert!(broken.validate().is_err());
}

fn tok() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "erend",
        "testnet",
        "other",
        "7",
        "8",
        "gossip",
        "tx",
        "block-proposal",
        "state-sync",
        "peers",
        "n1",
        "n2",
        "discovery",
        "control",
        "revocation",
        "security-advisory",
        "quorum",
        "reply",
        "request",
        "abc",
        "$SYS",
        "$JS",
        "API",
        "STREAM",
    ])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    /// For valid concrete subjects every role's decision equals erand-nats' `NatsPermissions`
    /// evaluation of the same lists (so templates behave identically in the published
    /// component), and a role can only ever publish where one of its allow patterns matches.
    #[test]
    fn templates_agree_with_erand_on_valid_subjects(
        toks in prop::collection::vec(tok(), 1..8),
        role in prop::sample::select(Role::ALL.to_vec()),
    ) {
        let s = toks.join(".");
        let p = perms(role, None);
        let e = NatsPermissions {
            publish_allow: p.publish_allow.clone(),
            publish_deny: p.publish_deny.clone(),
            subscribe_allow: p.subscribe_allow.clone(),
            subscribe_deny: p.subscribe_deny.clone(),
            max_response_count: None,
        };
        prop_assert_eq!(p.is_publish_allowed(&s), e.is_publish_allowed(&s), "pub {}", s);
        prop_assert_eq!(p.is_subscribe_allowed(&s), e.is_subscribe_allowed(&s), "sub {}", s);
        if p.is_publish_allowed(&s) {
            prop_assert!(p.publish_allow.iter().any(|a| witan_trust::subject_matches(a, &s)));
            prop_assert!(!p.publish_deny.iter().any(|d| witan_trust::subject_matches(d, &s)));
        }
    }

    /// Subscription requests are never broader than what an allow entry covers.
    #[test]
    fn subscription_requests_are_covered_by_an_allow_entry(
        toks in prop::collection::vec(prop::sample::select(vec!["erend", "testnet", "7", "gossip", "tx", "*", "control", "peers", "n1"]), 1..6),
        gt in any::<bool>(),
        role in prop::sample::select(Role::ALL.to_vec()),
    ) {
        let mut t = toks;
        if gt { t.push(">"); }
        let req = t.join(".");
        let p = perms(role, None);
        if p.is_subscribe_allowed(&req) {
            prop_assert!(p.subscribe_allow.iter().any(|a| witan_trust::pattern_covers(a, &req)));
            prop_assert!(!p.subscribe_deny.iter().any(|d| witan_trust::patterns_overlap(d, &req)));
        }
    }
}
