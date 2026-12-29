**English** | [简体中文](README.zh-CN.md)

# field-engine

`field-engine` is a zero-external-dependency C++20 prototype engine for decentralized causal task scheduling and conserved concurrency control.

> **Status: sealed Stage 2.4 C++20 prototype.** On `macOS ARM64 (Apple Clang)`, 9/9 headers pass syntax checking, 20/20 unit/regression test groups pass in both Release and `ASan`/`UBSan` builds, Bench 1–4 (including 4a–4d) pass, and live 2-process UDP/TCP `SIGKILL` failover checks pass. On `Linux x86_64 (GCC 11.4)`, strict compilation of all 9 modified sources plus tests, node, and benchmark passes, 20/20 tests pass, and one pre-existing untouched-file warning is disclosed in [results/benchmarks.md](results/benchmarks.md). Full measured records and boundaries are in [results/benchmarks.md](results/benchmarks.md).

Related repositories:

- Formal specifications, axioms, and bounded model-checking records: [causal-fields/causal-queue-field](https://github.com/causal-fields/causal-queue-field)
- Quota conservation field experiments: [causal-fields/conservation-field](https://github.com/causal-fields/conservation-field)

No machine-checked refinement proof connects the TLA+ specifications in `causal-queue-field` to this C++20 prototype. Where bounded statistics are compared across checkers, agreement is statistics parity only—not state-graph isomorphism or edge-by-edge equivalence.

## Repository Rules & Architecture Documentation

- Engineering & documentation rules: [AGENTS.md](AGENTS.md) (honesty boundaries, domain-agnostic principles, four evidence tiers, anti-drift constraints, 2-round hard-fix cap, privacy redlines, and pure field-theory anti-degeneration redlines)
- Detailed architecture specification: [DESIGN.md](DESIGN.md) (unified `FieldSlab`, dual storage backends, lazy coalescing L1–L3, transport-agnostic sync over UDP/TCP, symmetric permit dispersion, and applicability boundaries)
- Runtime benchmark & verification report: [results/benchmarks.md](results/benchmarks.md) (Tier 4 measured data, terminal-outcome controls, live failover checks, and limitation disclosures)

## Core Design Summary

- **Unified immutable `FieldSlab` (v2)**: In-memory snapshots, append-only disk segments (`Near`/`Far` horizons), and peer transport share the same endian-safe binary frame and monotone join operator $\sqcup$. Active-segment torn tails truncate at the last valid slab boundary; sealed-segment and mid-segment corruption return hard `Corruption`. No separate WAL dual-write, tombstone file, or background compaction tree exists.
- **Dual backends, zero algorithm changes**: `InMemoryBackend` enforces a non-bypassable cold-start observer guard. `SlabFileBackend` provides group-commit `F_FULLFSYNC`/`fdatasync`, 32B `FSEL` authenticated seal footers, `O_EXCL` directory pre-scan, write-failure rollback, and directory-`fsync`-ordered residual reabsorption with `unlink`.
- **Causal state field with lazy coalescing (L1–L3)**: `(EntityId, SeqNo, due_bucket)` coordinates carry immediate streams, bounded-clock-skew delayed buckets ($|\Delta t| < \Delta_{\text{seal}}$), and DST-free pure-UTC periodic slots (`sched:<job_id>:<utc_slot_ts>`). Hot-key dominance is derived lazily at read time from bucket-scoped 48B `CoalesceWatermarkRecord` witnesses (`witness_due_bucket`, $O(|K_{\text{active\_groups}}| \cdot |B_{\text{unpruned\_touched}}|)$ reclaimed by `pi_W`), projected order-independently before settled-seq skipping; `join` never eagerly mutates tasks into revocations. Entity-scoped monotonic cursors and active-entity `known_seq` carriers stay separate from bucket-scoped `pi_W` GC ($O(|E_{\text{active}}|)$, rejecting orphan retired-entity carriers); safe entity forgetting relies on never reusing closed forks (`close_entity` is library-level while the multi-process demo runner keeps `closed = false`).
- **Symmetric leaderless permits & fencing**: A conserved `CMax` pool uses deterministic initial partitioning, `(slot_gen, slot_handoff_seq)` total-order flux, work-quantum hysteresis (`min_work_quantum_before_yield = 2`) with symmetric local two-tier dispersion (cyclic priority for 0-owned or contended positive-demand peers via `transfer_peer_cursor_`; surplus-by-demand only when all demanding peers already hold a locally observed slot), monotone demand turns with served-turn deduplication, and symmetric leaderless fence takeover arbitrated only by monotonic ballots and sink per-slot atomic claims.
- **Compact heartbeats, relay gossip & streaming recovery sync**: Transport-agnostic authenticated framing runs over `--transport udp|tcp` (default `udp`, MTU capped at IPv4 65507B for UDP and 65536B for TCP) with MTU fragmentation/reassembly. Sync uses 84B `FrontierHeartbeat` payloads, 32B `SlabPullReq`, 24B `RecoverySyncReq`, a per-origin boot authority with relayed boot-id flag and verified WAL pull floors, streaming chunked read-only observer snapshots (`RecoverySyncSnap` plus bounded prefix chunks), and online GC watermark advancement that excludes a `Fenced` peer only when live progress was observed and no replication gap is known.
- **Offline self-healing & local WAL fail-stop boundary**: Temporary offline windows, packet loss, and TCP backpressure self-heal through monotonic state absorption and pull/relay recovery without write quorum; transient local takeover-claim overlaps are arbitrated by the linearizable sink. On any local WAL append/fsync failure (submission, outbound slab, inbound persistence, observer bootstrap, or shutdown), the node exits non-zero instead of continuing; surviving peers then fence and take over symmetrically. No storage-layer cross-replica write quorum masks unreplicated local crash or disk loss; that physical boundary is disclosed explicitly.

## Directory Layout

```text
field-engine/
├── AGENTS.md                           # Repository rules, anti-drift constraints & pure field-theory redlines
├── DESIGN.md                           # C++20 architecture specification & applicability boundaries
├── README.md                           # This file (English)
├── README.zh-CN.md                     # Simplified Chinese README translation
├── CMakeLists.txt                      # CMake 3.16+ C++20 build configuration (supports ASan/UBSan)
├── Makefile                            # Zero-dependency Makefile (g++ / clang++, isolated build dirs)
├── .gitignore
├── docs/
│   └── zh-CN/                          # Simplified Chinese documentation translations
│       ├── AGENTS.md
│       ├── DESIGN.md
│       └── results/
│           └── benchmarks.md
├── audit/
│   └── field-theory/                   # Standalone field-theory audit scripts, terminal control & theory review
├── include/
│   └── field_engine/
│       ├── types.hpp                   # Core scalar types, node-disjoint ballot encoding & overflow checks, keys & status codes
│       ├── crypto_crc.hpp              # Self-contained C++20 CRC32C and HMAC-SHA256 interfaces
│       ├── field_slab.hpp              # Unified immutable FieldSlab binary header, 6 record types & join operator declarations
│       ├── outcome_verifier.hpp        # Independent per-key expected-outcome verifier (A1 positive/negative controls)
│       ├── storage_backend.hpp         # StorageBackend abstraction and InMemory/SlabFile backend declarations
│       ├── state_field.hpp             # Causal state field, lazy coalescing L1–L3, periodic slots, GC watermark & dual-path barrier
│       ├── permit_field.hpp            # Conserved permit field, totally ordered flux ledger, demand turns & symmetric leaderless takeover
│       ├── sync_protocol.hpp           # 88B authenticated frames, 1024-bit anti-replay, fragmentation, relay gossip & recovery sync
│       └── sink_interface.hpp          # Linearizable sink interface with per-bucket fencing, per-slot claiming & in-flight protection
├── src/
│   ├── CMakeLists.txt
│   ├── crypto_crc.cpp
│   ├── field_slab.cpp
│   ├── storage_backend.cpp
│   ├── state_field.cpp
│   ├── permit_field.cpp
│   ├── sync_protocol.cpp
│   └── sink_interface.cpp
├── tests/
│   ├── CMakeLists.txt
│   └── test_field_engine.cpp           # 20 unit, semilattice property, WAL fail-stop, audit & regression test groups
├── benchmarks/
│   ├── CMakeLists.txt
│   ├── field_engine_node.cpp           # Standalone OS process node (UDP/TCP peer mesh + TCP sink service, WAL fail-stop)
│   └── bench_field_engine.cpp          # Bench 1–4 driver (4a–4d, terminal outcome controls)
└── results/
    └── benchmarks.md                   # Sanitized runtime benchmark and verification report
```

## Cross-Platform & Zero-Dependency Build

Target platforms (C++20 standard library + POSIX APIs only; no OpenSSL or Boost):

- `macOS ARM64 (Apple Clang)` with `F_FULLFSYNC`
- `Linux x86_64 (GCC 11.4)` with `fdatasync`

### Option 1: CMake

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
./build/benchmarks/field_engine_bench --bench all

# Enable AddressSanitizer and UndefinedBehaviorSanitizer
cmake -S . -B build-san -DCMAKE_BUILD_TYPE=Debug -DFIELD_ENGINE_SANITIZERS=ON
cmake --build build-san -j
ctest --test-dir build-san --output-on-failure
```

### Option 2: Zero-Dependency Makefile

```bash
# Default clang++; on Linux switch explicitly with CXX=g++
make all && make header-check && make test && make asan-test && make bench
make CXX=g++ header-check && make CXX=g++ test
```

## Verification Status (Evidence Tier 4: Prototype Runtime Measurement)

See [results/benchmarks.md](results/benchmarks.md) for full raw metrics, commands, and test boundaries.

| Verification Item | Evidence Tier | Status | Key Measured Summary |
| --- | --- | --- | --- |
| Header check, unit/regression tests & `ASan`/`UBSan` | Tier 4 | **PASS** | 9/9 headers pass; 20/20 test groups pass in Release and `ASan`/`UBSan` on `macOS ARM64 (Apple Clang)`; 20/20 pass on `Linux x86_64 (GCC 11.4)` under strict compilation of all 9 modified files |
| Bench 1: `FieldSlab` codec, join, storage & hot-key coalescing | Tier 4 | **PASS** | `encode` 1,065,371.7 / `decode` 2,148,477.6 rec/s; `state_join` 2,199,816.6 rec/s; `SlabFile` 25,616.3 rec/s; coalescing 5,000 submissions, 4,950 superseded, 50 winners |
| Bench 2: Near/Far isolation, residual reabsorption & GC | Tier 4 | **PASS** | 11 Near segments unlinked, 1 Far segment untouched, 119,440 → 23,704 bytes, 95,736 bytes reclaimed, 40 live tasks recovered, 0 resurrected pruned buckets |
| Bench 3: Execute-vs-revoke race & permit conservation | Tier 4 | **PASS** | 2,000 tasks, 1,777 executed / 223 revoked, 174,111.8 ops/s, 100 entities verified, 0 dual outcomes, 0 duplicates, 200 stale attempts rejected, 16/16 permits conserved |
| Bench 4: 3-process real POSIX UDP fault cluster (4a–4d) | Tier 4 | **PASS** | 4a 180/180; 4b 144/144; 4c 120/120; 4d 108/108 at `c_max=1` and `c_max=2` (online GC watermark advances 9 and 10) |
| Terminal-outcome control (`audit/field-theory/run.py --terminal`) | Tier 4 | **PASS** | Baseline `judge_exit=0` with 0 mismatches; swapped-outcome negative control `judge_exit=1` detecting 2 mismatches |
| Live 2-process failover (UDP & TCP) | Tier 4 | **PASS** | UDP `SIGKILL` failover 56/56; TCP `SIGKILL` failover 56/56 and restart/reconnect 68/68 under `ASan`/`UBSan` with 0 sanitizer errors |
| Linux x86_64 (GCC 11.4) cross-platform check | Tier 4 | **PASS with disclosure** | Strict compile of all 9 modified sources + tests/node/bench exit 0; 20/20 tests pass; pre-existing untouched `src/state_field.cpp:433` warning disclosed in report |

## Explicit Non-Goals & Boundaries

- Makes no claim to replace any existing message middleware, cron/scheduling framework, time-series database, or strongly consistent coordination service.
- Claims no machine-checked refinement proof from the TLA+ formal specifications; statistics parity is not state-graph isomorphism.
- MVP v0.1 does not include a Web UI, multi-protocol proxy layer, local-timezone/DST cron parser, or dynamic scripting runtime.
- Makes no safety guarantee without a linearizable downstream sink or outside the bounded clock-skew assumption; no cross-replica write quorum masks local crash loss.
- In the reference `InMemoryLinearizableSink`, `settled_seq_` grows per distinct historical entity while the diagnostic outcome FIFO is strictly `O(1)`-evicted on GC (`max_diagnostic_outcomes`, `0 = disabled`).
