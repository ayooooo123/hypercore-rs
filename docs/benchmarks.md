# Benchmarks

## Crypto & Storage Micro-Benchmarks

- **Per-block crypto:** `cargo run --release --example crypto_bench`
  On an Apple M-series laptop (`aarch64`): BLAKE2b leaf hashing ~930 MiB/s, XSalsa20 ~600 MiB/s (512 KiB blocks), Ed25519 signing ~36k/s, and verifying ~24k/s.
- **Storage throughput:** `cargo run --release --example storage_bench -- <dir> 1024`
  Appends and reads back 1 GiB of 512 KiB blocks through `Core`; numbers live in [`hypercore-storage-rs`](../../hypercore-storage-rs#throughput).

## Single-Core Replication (`replication_bench`)

```sh
cargo run --release --example replication_bench -- rust 10000
cargo run --release --example replication_bench -- js 10000
```

Downloads a 10,000-block core (1 KiB deterministic blocks) over an in-memory Protomux stream (`rust`) or npm Hypercore over loopback TCP/secret-stream (`js`). Repeat with 1,000 blocks and without `--release` for the dev profile. Transfer wall time and process CPU-seconds exclude source creation and the subsequent every-block content check. CPU includes both Rust endpoints for Rust-to-Rust, or Rust plus the JS sender for JS-to-Rust.

Replication tree reads batch missing ancestors, proof siblings, and roots. The storage layer shares a bounded tree-node LRU across cores in a store. Shared block verification reuses authenticated nodes from earlier proofs in the same write batch; a parent hash is reused only when both children match exactly, and matching authenticated nodes are persisted only once per batch.

Local arm64 Mac, 2026-11-07: medians of three interleaved fresh-core runs with 1 KiB blocks. Baseline: hypercore `7e0f155`, storage `82e8cd9`; unchanged cryptography, stream, and storage format. These are synthetic local downloads, not an Android or real-network CPU certification.

| Profile | Transfer | Blocks | CPU seconds before → after | Wall seconds before → after |
| --- | --- | ---: | ---: | ---: |
| release | Rust → Rust | 1000 | 0.015076 → 0.012769 | 0.010901 → 0.009581 |
| release | Rust → Rust | 10000 | 0.177226 → 0.147845 | 0.120973 → 0.098150 |
| release | JS → Rust | 1000 | 0.153970 → 0.152329 | 0.072305 → 0.066292 |
| release | JS → Rust | 10000 | 1.104757 → 1.076564 | 0.478879 → 0.456003 |
| dev | Rust → Rust | 1000 | 0.155082 → 0.154799 | 0.134075 → 0.137070 |
| dev | Rust → Rust | 10000 | 1.750974 → 1.663616 | 1.355556 → 1.360207 |
| dev | JS → Rust | 1000 | 0.457095 → 0.458508 | 0.306859 → 0.298475 |
| dev | JS → Rust | 10000 | 4.099539 → 4.037683 | 2.879966 → 2.808512 |

The tree-node LRU is one approximately 4 MiB budget per Store/Corestore, shared by all its cores and sessions, not per core. An 8,192-node cache regressed the 10,000-block workload after eviction; the final bound is 32,768 nodes. For 10,000 blocks, `/usr/bin/time -l` peak RSS (including setup and content validation) was **41.88 → 47.66 MiB** release and **48.45 → 54.47 MiB** dev for Rust → Rust (two separate stores). JS → Rust command peak RSS, including the sender child, was **131.00 → 133.17 MiB** release and **131.14 → 131.84 MiB** dev; it does not isolate the Rust reader's memory. Time the built example, not `cargo`, to reproduce command peak RSS.

## Concurrent Cores & Idle Memory (`multi_core_bench`)

```sh
cargo run --release --example multi_core_bench -- 32 10000 4 4
```

Downloads 32 cores of 10,000 1 KiB blocks over four in-memory Protomux connections on four Tokio workers. Arguments are `<cores> <blocks> <connections> <workers>`; use `0` blocks to measure idle open cores. The harness uses two real Corestores, verifies every downloaded block, and counts live/peak Rust allocation bytes and allocation calls. Native RocksDB allocations are excluded from those counters; measure the built binary with `/usr/bin/time -l` for whole-process peak RSS. Reported replication wall time excludes setup and content validation.

Release measurements on an arm64 Mac, before and after the storage-lock, lazy-event/cache, and bitfield changes (three-run medians unless marked †):

| Cores × blocks | Connections / workers | Replication wall seconds | Process CPU seconds | Peak RSS MiB |
|---|---|---:|---:|---:|
| 8 × 1000 | 1 / 1 | 0.1243 → 0.0879 | 0.19 → 0.19 | 45.72 → 46.92 |
| 8 × 1000 | 1 / 4 | 0.1268 → 0.0781 | 0.36 → 0.42 | 47.63 → 49.06 |
| 8 × 1000 | 4 / 4 | 0.1316 → 0.0936 | 0.41 → 0.50 | 52.44 → 51.81 |
| 32 × 10000 | 1 / 1 † | 18.877 → 15.633 | 27.82 → 23.47 | 93.47 → 93.58 |
| 32 × 10000 | 1 / 4 † | 17.608 → 8.145 | 38.55 → 39.17 | 92.92 → 105.11 |
| 32 × 10000 | 4 / 1 † | 24.174 → 15.033 | 32.32 → 23.19 | 99.28 → 102.20 |
| 32 × 10000 | 4 / 4 | 14.582 → 6.659 | 30.88 → 34.66 | 108.41 → 118.22 |
| 1 × 10000 | 1 / 1 | 0.1198 → 0.1182 | 0.22 → 0.22 | 48.13 → 47.02 |

† One run per revision. Process CPU/RSS cover the entire command, including setup and validation. The counting allocator adds overhead to both revisions. More concurrency improves bulk latency, not necessarily CPU or peak RSS. Four workers beat one by 1.92× on 32 cores/one connection (previously 1.07×). No parallelism was added within a connection or a core's ordered replication actor. The shared tree-node LRU remains capped at 32,768 nodes (about 4 MiB).

With 128 empty cores on each of two stores, aggregate core/session Rust heap falls from 6,315,504 to 3,137,008 bytes; total live Rust heap falls from 14,895,929 to 3,198,761 bytes, and command peak RSS from 17.05 to 13.56 MiB. Event rings are allocated only on the first `events()` subscription, retaining their 256-event capacity. The tree cache starts empty and grows within its existing cap. Discarding already-persisted bitfield dirtiness without encoding pages again, measured separately, reduced 8-core/1000-block/one-worker allocation calls from 313,185 to 293,374 and wall time from 0.1243 to 0.1097 seconds.

The original `replication_bench` (two workers, three release runs) stayed close: Rust→Rust 1000/10000-block wall times 0.00881/0.09543 → 0.00849/0.09050 s; JS→Rust 0.07124/0.42916 → 0.06832/0.42962 s. Combined peer replication CPU for JS→Rust 10000 blocks was 1.02894 → 1.00586 s. Dev-profile sanity: eight cores/1000 blocks/one connection took 0.6636 s with one worker and 0.2408 s with four; one 10000-block core took 0.7189 s with four.

**Rejected as blanket tuning rules:** four workers for one core (one vs four workers: 0.1182 vs 0.1162 s, process CPU 0.22 vs 0.25 s), or extra connections for eight cores (one vs four connections, four workers: 0.0781 vs 0.0936 s). No per-crate pools, request-per-task expansion, smaller cache cap, wire/storage changes, or speculative peer-state rewrites. Corestore, Protomux, and wakeup lifecycle logic is unchanged.
