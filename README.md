# witan-trust

Part of the [Hx4 Open-Source Primitives](https://0x307.com/crates), memory-safe Rust and WebAssembly cryptography built by 0x307.

Dual-signed trust records and peer admission for networks built on [`erand-nats`](https://crates.io/crates/erand-nats) and [`witan`](https://crates.io/crates/witan). Credential issuance, admission, revocation and signature checks come from `erand-nats`. This crate adds the control-record format and its dual verification policy.

- `KvRecord::open_dual` checks registry, revocation, announcement and pin records against both the independent SLH-DSA role key and the role-scoped ML-DSA anchors. `KvRecord::open` checks only the inner ML-DSA record.
- `verify_production_release` checks a threshold-signed release manifest plus a detached SLH-DSA proof bound to the release role.

The domain-separation labels are fixed wire identifiers and do not change between versions.

## Features

| Feature | Default | What it adds |
|---|---|---|
| `baseline-erand` | yes | control records, peer records, the `erand-nats` ACL re-exports |
| `archive-pq` | no | archive admission against dual-signed `pqc-certs` rosters, durable anchors in `witan-store` |
| `archive-sqlite` | no | SQLite backing for the `witan-store` anchor |

`archive-pq` signs archive role, network and genesis under separate domains. A newer roster removes or re-grants access and invalidates the previous epoch's session leases. Archive-only users can turn off default features to drop the `erand-nats` stack.

## Minimum Rust

1.89

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
