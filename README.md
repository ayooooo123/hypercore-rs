# hypercore-rs

`hypercore-rs` implements [Hypercore](https://github.com/holepunchto/hypercore) 11 for Rust and Tokio: signed, sparse, append-only Merkle logs that replicate and share storage byte for byte with npm `hypercore` peers. It is built for Rust P2P developers whose applications need native Hypercore logs that interoperate live and on disk with Node.js Holepunch peers.

## Quick Start

```rust,no_run
use hypercore::{Core, CoreOptions, GetOptions};
use hypercore::crypto::KeyPair;
use hypercore::storage::Store;

# async fn demo(mux: protomux::Mux) -> Result<(), Box<dyn std::error::Error>> {
let store = Store::open("./storage".as_ref())?;
let core = Core::open(&store, CoreOptions { key_pair: Some(KeyPair::generate()), ..Default::default() })?;
core.append(&[b"hello".as_slice(), b"world"]).await?;

// A reader elsewhere: open by key, keep a session active, replicate over a
// Protomux connection (e.g. `Mux::from_secret_stream` on a peeroxide stream).
let reader = Core::open(&store, CoreOptions { key: Some(*core.key()), ..Default::default() })?;
let _session = reader.session(true);
reader.replicate(&mux);
reader.update(None).await?;
let block = reader.get(1, GetOptions::default()).await?;
# Ok(()) }
```

`Cargo.toml` uses sibling path checkouts for `../compact-encoding-rs`, `../hypercore-storage-rs`, `../protomux-rs` (plus `../corestore-rs`, `../hyperbee-rs`, and the `../peeroxide` fork patch for tests). Minimum supported Rust version: **1.90** (2024 edition).

## Architecture & Modules

- `merkle` — v11 flat Merkle tree, proof generation (block, hash, seek, upgrade, additional nodes) and verification, fork (reorg) resolution, byte offsets, and seeks.
- `verifier` — Manifests v0–v3, single signers, quorum multisigs with patches, prologues, and pre-manifest ("compat") cores; deterministic Ed25519 signatures identical to JS.
- `encryption` — Hypercore 11 block encryption (BLAKE2b key derivation, XSalsa20, and the 8-byte padding carrying the blinded fork).
- `replicator` — `hypercore/alpha` Protomux protocol (sync, request/data/noData, cancel, want/unwant, bitfield and range messages, inflight windows, eager upgrades, sparse downloads, seeks, reorgs, and conflict detection). Block takeover follows the hotswap rule: a busy peer only re-requests a block after three times its block RTT; an idle peer takes any. `Core::inflight_requests().await` snapshots live wire requests without per-block atomics.
- `core` — `append`, `get` (local or remote, with timeouts), `update`, download ranges, `seek`, `truncate`, `clear`, `purge`, and sessions. Inactive sessions do not keep downloads active; closing the last session shuts down the physical core once any detached exclusive lease is released. `replication_closed().await` waits for channel/pairer teardown, and `same_instance()` distinguishes physical generations of the same key.
- `storage` — npm `hypercore-storage` directory layout via [`hypercore-storage-rs`](../hypercore-storage-rs): one `corestore` column family holds store head, discovery-key index, aliases, groups, auth, head, hints, blocks, tree nodes, bitfield pages, and user data. A directory written by `corestore` 7.16.1 opens in Rust and vice versa.
- **Events, metadata, cancellation, and pairing:** `Core::events` emits append, replicated download, truncation, conflict, peer, and close notifications (`subscribe` remains for head changes). `set_user_data` persists metadata, and `GetOptions::raw` returns stored ciphertext. `RequestBag` cancels pending and future reads with a sticky reason (`GetOptions::bag`, `download_with_bag`). `Core::replicate` registers its Protomux pairer synchronously so callers can mark the mux ready immediately; closed cores leave pairing to corestore for on-demand reopen.

**Critical usage rule:** Open a key once per process and share the cloned `Core` handle. `Core::open` keeps no registry—two `Core`s on one key act as independent writers with separate locks and trees and will corrupt the log. `corestore-rs` deduplicates opens by discovery key, as npm `corestore` does.

**Not ported:** Push mode, repair mode, recovery mode (`store.setRecovering()`), protocol extensions, block-list ranges, and sessions on named branches/snapshots/atoms. Attach live UDX RTT via `Mux::set_udx_rtt` before replication so the request window uses JS's 50 ms latency scaling and live peer-count factor; other transports use the JS non-UDX limit.

## Verification

```sh
cargo test                                                                # unit, Merkle fixtures, encryption vectors
cd tests/js && npm install && cd ../..
cargo test -- --include-ignored                                           # adds JS interop, storage switch, and crash tests
HC_INTEROP_MB=1024 cargo test --release --test replicate_dht -- --include-ignored --test-threads 1
```

## Documentation

- [`docs/compatibility-and-deviations.md`](docs/compatibility-and-deviations.md) — Interoperability test suites (tree fixtures, encryption vectors, DHT/TCP replication, storage handoff/crash tests) and all deliberate deviations from npm `hypercore`.
- [`docs/benchmarks.md`](docs/benchmarks.md) — Crypto, storage, single-core, and concurrent multi-core benchmark harnesses, measurements, LRU/RSS budgets, and rejected tuning rules.

## Contributing

Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test -- --include-ignored` before opening a pull request. Install the fixture dependencies with `npm ci` in `tests/js` and `fixtures/gen` before the interop tests.

## License

Dual-licensed under MIT OR Apache-2.0.
