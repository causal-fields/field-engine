**English** | [简体中文](README.zh-CN.md)

# field-engine

`field-engine` is a zero-external-dependency C++20 prototype engine for decentralized causal task scheduling and conserved concurrency control.

> **Current stage: `v0.1.0-alpha` (Stage 3 C++20 core engine + Stage 4 single-host multi-process benchmarks and 3-host cross-architecture/WAN fault verification complete).**
> All core `.cpp` modules and 12 unit/property/concurrency/regression test suites pass 12/12 with zero compiler warnings on both macOS `arm64` (Apple Clang 21.0.0, Release / ASan+UBSan) and Linux `x86_64` (G++ 11.4.0, Release / ASan+UBSan). Single-host Bench 1–4 and 3-host heterogeneous cluster (macOS `arm64` + Linux `x86_64` + WAN macOS `arm64`) real POSIX UDP / `SIGKILL` fault verification all pass. See [results/benchmarks.md](results/benchmarks.md) for full measured records and boundary disclosures.

## Repository Rules & Architecture Documentation

- Engineering & documentation rules: [AGENTS.md](AGENTS.md) (documentation honesty boundaries, domain-agnostic principles, anti-drift/anti-regression constraints, 2-round hard-fix cap, and privacy redlines)
- Detailed architecture specification: [DESIGN.md](DESIGN.md) (unified `FieldSlab` frame format, dual storage backends, causal and time channels, fragmented UDP sync, and conserved permit field)
- Benchmark & multi-host verification report: [results/benchmarks.md](results/benchmarks.md) (Evidence Tier 3/4 measured data, cross-architecture 3-host fault-injection records, and limitation disclosures)

## Core Design Summary

- **Unified Immutable `FieldSlab` (v2)**: In-memory snapshots, append-only disk segments (`Near`/`Far` dual horizons), and peer UDP synchronization reuse the same endian-safe v2 binary frame format and monotone join operator $\sqcup$ (uniformly rejecting `BucketId == 0` for valid records end-to-end), with zero WAL dual-write, zero separate tombstone files, and zero background full compaction trees.
- **Dual Backends with Zero Algorithm Changes**: Supports `InMemoryBackend` (unbypassable cold-start observer guard and bounded sealed-segment eviction preserving the newest slabs) and `SlabFileBackend` (`.active` / `.slab` 32B `FSEL` authenticated seal footer + `O_EXCL` directory pre-scan preventing overwrites, strict-failure macOS `F_FULLFSYNC` / Linux `fdatasync`, write-failure rollback, directory-`fsync`-protected residual reabsorption `unlink`, torn-tail truncation permitted only on `.active` while `.slab` corruption and frame-boundary truncation hard-fail, and arbitrary-order $\sqcup$ crash recovery).
- **Causal State Field & Native Time Channels**: Keyed primarily by `(EntityId, SeqNo)` to uniformly carry immediate causal streams, bounded-clock-skew 1-based delayed buckets (`due_bucket`, $|\Delta t| < \Delta_{\text{seal}}$), and DST-free pure-UTC periodic slots (`sched:<job_id>:<utc_slot_ts>`). Avoids causal deadlock via strict join-semilattice operators and associative hot-key coalescing (60B `RevokeTombstoneRecord`, deterministic closure, watermark-equivalent projection under GC pruning, and ordered revocation of `SupersededByCoalesce` tombstones), blocks pruned-bucket resurrection via `confirmed_gc_watermark_` while cleaning up retired entity lease remnants, and explicitly separates in-field semilattice convergence from downstream linearizable sink arbitration (`fence_bucket` proactive per-bucket fencing, per-slot claiming, exception-safe RAII rollback, and in-flight execution protection on revocation/GC).
- **Decentralized Synchronization & Conserved Permits**: Endian-safe 88B UDP frames + zero-filled-coverage self-contained `HMAC-SHA256` + `boot_id` 1024-bit anti-replay window unified across UDP, reconnect, and unsettled-bound reports, MTU fragmentation with bounded reassembly table, unbypassable polymorphic `fsync`-before-send, mandatory `ColdStartObserver` with full atomic bootstrap promotion, Mass-1 ownership with `+2` hysteresis rebalancing, unconditional cross-generation `known_seq` merging, `Suspect -> TakingOver -> confirm_peer_fenced()` and `cluster_members`/`peer_sealed_bucket > 0` contiguous global GC watermark gating, plus cross-channel conserved concurrency permit pool `CMax` featuring `lease_id`-verified release, demand rejection for fenced peers, and `LocalPermitTurn` demand-decrement scheduling.

## Directory Layout

```text
field-engine/
├── AGENTS.md                           # Repository rules, anti-drift & anti-regression constraints
├── DESIGN.md                           # C++20 architecture specification & verification benchmark plan
├── README.md                           # This file (English)
├── README.zh-CN.md                     # Simplified Chinese README translation
├── CMakeLists.txt                      # CMake 3.16+ C++20 build configuration (supports ASan/UBSan)
├── Makefile                            # Zero-dependency minimal Makefile (g++ / clang++, isolated build dirs)
├── .gitignore
├── docs/
│   └── zh-CN/                          # Simplified Chinese documentation translations
│       ├── AGENTS.md
│       ├── DESIGN.md
│       └── results/
│           └── benchmarks.md
├── include/
│   └── field_engine/
│       ├── types.hpp                   # Core scalar types, node-disjoint ballot encoding & overflow checks, keys & status codes
│       ├── crypto_crc.hpp              # Self-contained C++20 CRC32C and HMAC-SHA256 interfaces
│       ├── field_slab.hpp              # Unified immutable FieldSlab binary header, 6 record types & join operator declarations
│       ├── storage_backend.hpp         # StorageBackend abstraction and InMemory/SlabFile backend declarations
│       ├── state_field.hpp             # Causal state field, associative hot-key coalescing, periodic slots, GC watermark & dual-path barrier
│       ├── permit_field.hpp            # Conserved permit field, totally ordered flux ledger, demand scheduling & deterministic single-takeover fencing
│       ├── sync_protocol.hpp           # 88B UDP+HMAC frames, 1024-bit anti-replay, fragmentation/reassembly & GC gating
│       └── sink_interface.hpp          # Linearizable sink interface with per-bucket fencing, per-slot claiming & revoke/GC in-flight protection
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
│   └── test_field_engine.cpp           # 12 unit, semilattice property, concurrency, EFBIG rollback, FSEL seal check & 3-node E2E regression tests
├── benchmarks/
│   ├── CMakeLists.txt
│   ├── field_engine_node.cpp           # Standalone OS process node (real POSIX UDP sync + shared TCP LinearizableSink service)
│   └── bench_field_engine.cpp          # Bench 1–4 throughput, horizon GC, concurrency race & local 3-process fault cluster driver
└── results/
    └── benchmarks.md                   # Sanitized benchmark report (single-host Bench 1–4 + 3-host cross-arch/WAN fault verification)
```

## Cross-Platform & Zero-Dependency Build

Target platforms and compilers (depends only on C++20 STL + POSIX API; no external libraries such as OpenSSL or Boost):

- macOS: `arm64`, Apple Clang 21+, `F_FULLFSYNC`
- Linux: `x86_64`, GCC 11.4+ / Clang, `fdatasync`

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

### Option 2: Zero-Dependency Makefile (for environments with only g++/clang++ and make)

```bash
# Default clang++ (macOS Apple Clang); on Linux, switch explicitly with CXX=g++
make all && make test && make asan-test && make bench
make CXX=g++ all && make CXX=g++ test && make CXX=g++ asan-test && make CXX=g++ bench
```

## Verification Status (Evidence Tier 3 / 4)

See [results/benchmarks.md](results/benchmarks.md) for full raw metrics, reproduction commands, and test boundaries.

| Verification Item | Evidence Tier | Status | Key Measured Summary |
| --- | --- | --- | --- |
| Unit tests, property tests & `ASan`/`UBSan` | Tier 3 | **PASS (12/12)** | macOS `arm64` (Apple Clang 21.0.0) & Linux `x86_64` (G++ 11.4.0) Release / ASan+UBSan all pass, zero warnings |
| Bench 1: Unified `FieldSlab` storage & hot-key coalescing | Tier 4 | **PASS** | `InMemory` 2.96M / 2.00M rec/s; `SlabFile` (with flush) 25.5k / 32.9k rec/s; hot-key coalescing 5,000 -> 50 winners, 4,950 revoked |
| Bench 2: Near/Far isolation, residual reabsorption & GC | Tier 4 | **PASS** | `unlink` 11 Near segments, 1 Far segment intact, 80.2% disk space reclaimed, 40 live tasks recovered, 0 pruned-bucket resurrections |
| Bench 3: Concurrent execution vs. revocation race & fencing | Tier 4 | **PASS** | 2,000 tasks at 677k / 516k ops/s; 0 dual outcomes, 0 duplicate executions, 200 stale generations all rejected, 16/16 permits conserved |
| Bench 4: Single-host 3-process real UDP fault cluster | Tier 4 | **PASS** | Steady state (180/180), `SIGKILL` disk recovery (144/144), in-memory observer + 15% packet loss (120/120) all pass; mandatory post-shutdown terminal audit & exact `SETTLED_KEYS` match, zero safety violations |
| 3-host cross-architecture / WAN heterogeneous fault cluster (3H-A/B/C) | Tier 4 | **PASS** | macOS `arm64` + Linux `x86_64` + WAN macOS `arm64` (`--mtu 1200` fragmentation/reassembly): 3H-A (180/180), 3H-B Linux `SIGKILL` disk recovery (144/144, 10 slabs recovered, 5 crash replays idempotently rejected), 3H-C WAN in-memory observer + 10% packet loss (120/120, 2 premature writes blocked, 27 ms full 7-component verified bootstrap); exact post-shutdown terminal `STATS` + `SETTLED_KEYS` match across all scenarios, 0 dual outcomes / 0 duplicate executions / 0 HMAC failures / 16/16 permits conserved |

## Explicit Non-Goals

- Makes no claim to replace any existing message middleware, cron/scheduling framework, time-series database, or strongly consistent coordination service.
- v0.1 does not include a Web UI, multi-protocol proxy layer, local-timezone/DST cron parser, or dynamic scripting runtime.
- Makes no out-of-bounds safety guarantees when a linearizable downstream sink is absent or when the bounded clock-skew assumption is violated.
