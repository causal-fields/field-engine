**English** | [简体中文](../docs/zh-CN/results/benchmarks.md)

# field-engine Runtime Benchmark & Verification Report (Sealed Stage 2.4)

> **Evidence Tier Declaration (per [AGENTS.md](../AGENTS.md) Section 3)**
>
> - **Tiers 1–3 (math derivation; bounded `TLC2` verification; `TLC2 -simulate` sampling)**: belong to the companion formal-specification repository `causal-queue-field`. No machine-checked refinement proof links those TLA+ models to this C++20 prototype; where bounded statistics are compared, agreement is statistics parity only, not state-graph isomorphism or edge-by-edge equivalence.
> - **Tier 4 (Prototype runtime measurement)**: every test count, exit code, benchmark metric, latency percentile, and failover result in this report was transcribed from recorded runs of the sealed Stage 2.4 tree. No value is pre-filled or estimated. Results reflect single-host loopback prototype behavior at controlled workload scales only; they **must not be extrapolated into geo-distributed production SLAs and constitute no replacement claim for any commercial or open-source middleware**.

---

## 1. Test Environments & Build Configuration

All binaries depend only on the C++20 standard library and standard POSIX APIs. Release builds use `-std=c++20 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -pthread`; sanitizer builds use `-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer` with the same warning flags.

| Environment | Compiler / Durability Primitive | Role in This Report |
| --- | --- | --- |
| `macOS ARM64 (Apple Clang)` | Apple Clang / `F_FULLFSYNC` | Primary runtime platform: header check, Release tests, `ASan`/`UBSan` tests, Bench 1–4, terminal-outcome audit control, live 2-process UDP/TCP failover |
| `Linux x86_64 (GCC 11.4)` | GCC 11.4 / `fdatasync` | Cross-platform check: header syntax check, strict compilation of all 9 modified sources plus tests/node/benchmark, full test suite, CLI validation |

### 1.1 Build & Test Checks (Tier 4)

| Check | Environment | Result |
| --- | --- | --- |
| Header syntax check (all 9 headers) | `macOS ARM64 (Apple Clang)` | **PASS** (exit 0) |
| Release unit/regression suite (`make test`) | `macOS ARM64 (Apple Clang)` | **PASS** — 20 passed, 0 failed (exit 0) |
| `ASan`/`UBSan` unit/regression suite (`make asan-test`) | `macOS ARM64 (Apple Clang)` | **PASS** — 20 passed, 0 failed (exit 0) |
| `ASan`/`UBSan` node & benchmark build | `macOS ARM64 (Apple Clang)` | **PASS** (exit 0) |
| Header syntax check (all 9 headers) | `Linux x86_64 (GCC 11.4)` | **PASS** (exit 0) |
| Strict compilation of full library sources (including all 9 modified files) + tests/node/benchmark (full `-Werror`) | `Linux x86_64 (GCC 11.4)` | **PASS** (exit 0; one pre-existing untouched-file warning disclosed in Section 4.3) |
| Full test suite | `Linux x86_64 (GCC 11.4)` | **PASS** — 20 passed, 0 failed (exit 0) |
| Built node CLI validation | `Linux x86_64 (GCC 11.4)` | **PASS** — invalid `--mtu 70000` exit 2; invalid `--transport` exit 2 |
| Unmodified `make CXX=g++ test` / benchmark build | `Linux x86_64 (GCC 11.4)` | **FAIL (exit 2)** on pre-existing untouched `src/state_field.cpp:433` `-Wmaybe-uninitialized`; disclosed in Section 4.3 |

---

## 2. Single-Host Benchmarks (Bench 1–4, Tier 4)

Bench 1–4 ran on `macOS ARM64 (Apple Clang)` via `make bench` (`build/make-cpp-release/field_engine_bench --bench all`).

### 2.1 Bench 1: Unified `FieldSlab` Codec, State Join, Dual Backends & Hot-Key Coalescing Throughput

| Metric | Measured Value |
| --- | --- |
| `encode_crc32c` throughput (rec/s) | 1,065,371.7 |
| `decode_crc32c` throughput (rec/s) | 2,148,477.6 |
| Average encoded size per record (bytes/rec) | 122.6 |
| `StateField::join_slab` throughput (rec/s) | 2,199,816.6 |
| `InMemoryBackend` write throughput (rec/s) | 1,866,208.4 |
| `InMemoryBackend` per-slab latency `p50` / `p99` (us) | 53.2 / 62.1 |
| `SlabFileBackend` durable throughput (rec/s, full flush) | 25,616.3 |
| `SlabFileBackend` `append` latency `p50` / `p99` (us) | 165.9 / 199.8 |
| `SlabFileBackend` sync-flush latency `p50` / `p99` (us) | 3,821.6 / 5,030.5 |
| Active-window hot-key coalescing submitted / superseded-settled / winning executed | 5,000 / 4,950 / 50 |
| Hot-key coalescing submit throughput (rec/s) | 621,008.7 |
| Status | **PASS** |

### 2.2 Bench 2: Near / Far Horizon Isolation, Residual Reabsorption & GC Gate

| Metric | Measured Value |
| --- | --- |
| Reclaimed & `unlink`ed Near segments | 11 |
| Unaffected Far segments | 1 |
| Disk usage before / after reclamation (bytes) | 119,440 / 23,704 |
| Reclaimed bytes | 95,736 |
| Live tasks recovered after restart | 40 |
| Resurrected pruned buckets (`resurrected_pruned`) | 0 |
| Status | **PASS** |

### 2.3 Bench 3: Concurrent Execute-vs-Revoke Race, Fencing & Permit Conservation

| Metric | Measured Value |
| --- | --- |
| Total tasks / verified entities | 2,000 / 100 |
| Terminal distribution (`executed` / `revoked`) | 1,777 / 223 |
| Concurrent arbitration throughput (ops/s) | 174,111.8 |
| Dual-outcome violations (`dual_outcome_violations`) | 0 |
| Duplicate executions (`duplicate_executions`) | 0 |
| Stale generation attempts / accepted | 200 / 0 |
| Causal order violations (`causal_order_violations`) | 0 |
| Concurrency permits conserved (`permits_conserved`) | 16 / 16 |
| Status | **PASS** |

### 2.4 Bench 4: Local Multi-Process Real POSIX UDP 3-Node Fault Cluster

All sub-scenarios enforce post-shutdown sink audit queries (`STATS`, `SETTLED_KEYS`, `SETTLED_OUTCOMES`, `SINK_ACTIVITY`) and independent per-key expected-outcome verification (`outcome_verifier.hpp`). Every sub-scenario reports `BENCH_4_RESULT=PASS` and `OVERALL_BENCH_STATUS=PASS` (`CHECK4_EXIT=0`).

| Sub-Scenario | Measured Fields |
| --- | --- |
| **4a Steady-state convergence & fragmentation** | `unique_settled=180/180`, `unique_executed=142`, `unique_revoked=38`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `converge_ms=1597`, `frag_tx_slabs=9`, `frag_rx_frames=60`, `dual_violations=0`, `auth_fail=0`, `a1_keys=180/180`, `outcome_mismatches=0`, `max_concurrent_active=1` (**PASS**) |
| **4b `SIGKILL` crash & disk recovery** | `unique_settled=144/144`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `recovered_slabs=5`, `recovery_converge_ms=1926`, `dual_violations=0`, `a1_keys=144/144`, `outcome_mismatches=0`, `max_concurrent_active=1` (**PASS**) |
| **4c In-memory node `SIGKILL` + cold-start observer + 15% simulated packet loss** | `unique_settled=120/120`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `observer_writes_blocked=5`, `full_snap_verified=1`, `rec_req=3`, `rec_snap=1`, `observer_bootstrap_ms=347`, `udp_dropped_sim=57`, `converge_ms=2073`, `dual_violations=0`, `a1_keys=120/120`, `outcome_mismatches=0`, `max_concurrent_active=1` (**PASS**) |
| **4d Permit hysteresis + compact sync (`c1`)** | `unique_settled=108/108`, `local_exec=[33,27,30]`, `hb_tx=44`, `flux_tx=7`, `pull_tx=29`, `pull_resp=58`, `gc_wm=7194151098`, `gc_adv=9`, `max_active=1/1`, `converge_ms=1888` (**PASS**) |
| **4d Permit hysteresis + compact sync (`c2`)** | `unique_settled=108/108`, `local_exec=[35,30,25]`, `hb_tx=42`, `flux_tx=9`, `pull_tx=27`, `pull_resp=93`, `gc_wm=7194151109`, `gc_adv=10`, `max_active=1/2`, `converge_ms=1662` (**PASS**) |

---

## 3. Terminal-Outcome Contract Control (`python3 audit/field-theory/run.py --terminal`, Tier 4)

The terminal control verifies that the independent per-key outcome audit accepts correct outcomes and rejects swapped outcomes. The wrapper script exits 0 when the experiment completes; `judge_exit` is the acceptance signal.

| Run | `judge_exit` | 4a Events / Keys / Executed / Revoked | `outcome_mismatches` | Notes |
| --- | --- | --- | --- | --- |
| Baseline (unmodified outcomes) | **0** | 180 / 180 / 142 / 38 | **0** | `OVERALL_BENCH_STATUS=PASS` (`CHECK5_EXIT=0`) |
| Negative swap control | **1** | 180 / 180 / 142 / 38 | **2** | Detected `(1000001,1)` expected `R` actual `E` and `(1000001,2)` expected `E` actual `R`; `OVERALL_BENCH_STATUS=FAIL`; both mismatches reported as expected (`CHECK5_EXIT=0`) |

---

## 4. Live Failover & Cross-Platform Checks (Tier 4)

### 4.1 Live 2-Process UDP `SIGKILL` Failover (`macOS ARM64 (Apple Clang)`)

- Node 2 `SIGKILL` injected: `CHECK6_N2_SIGKILLED=True`.
- Sink audit: `unique_settled=56/56`, `exact_match=True`, `dup=0`, `dual=0`, `executed=43`, `revoked=13`.
- Exit codes: surviving node `0`, sink `0`; `CHECK6_EXIT=0`.

### 4.2 Live 2-Process TCP `SIGKILL` Failover + Restart/Reconnect under `ASan`/`UBSan` (`macOS ARM64 (Apple Clang)`)

- CLI validation: `--mtu 70000` exits `2` with `Invalid --mtu value (must be in [216, 65536]): 70000` on both TCP and UDP; `--transport bogus` exits `2` with `Invalid --transport value (expected 'udp' or 'tcp'): bogus`.
- Node 2 `SIGKILL` injected: `CHECK7_N2_SIGKILLED=True`.
- Phase 1 failover: `unique_settled=56/56`, `exact_match=True`, `dup=0`, `dual=0`.
- Phase 2 restart/reconnect: `unique_settled=68/68`, `exact_match=True`, `dup=0`, `dual=0`, `executed=52`, `revoked=16`.
- Surviving node stats (emitted field names retain `udp_*`): `peers_fenced=1`, `udp_tx_frames=24`, `udp_rx_frames=24`, `udp_tx_fragmented_slabs=2`.
- Restarted cold-observer stats: `started_as_cold_observer=1`, `observer_bootstrap_completed=1`, `observer_full_snapshot_verified=1`, `observer_unguarded_writes=0`, `recovery_sync_snap_rx=1`, `observer_bootstrap_ms=116`.
- Exit codes: `n1_rc=0`, `n2b_rc=0`, `sink_rc=0`; `ASAN_UBSAN_ERRORS=0`; `CHECK7_EXIT=0`.

### 4.3 Linux `x86_64` (`GCC 11.4`) Cross-Platform Check

- Header syntax check: exit `0` (9/9 headers).
- Strict compilation of full library sources (including all 9 modified files) with full warning flags, plus tests, node, and benchmark compile+link: exit `0` (`CHECK8_STRICT_9FILES_EXIT=0`).
- Full test suite: 20 passed, 0 failed (exit `0`).
- Built node CLI checks: `--mtu 70000` exit `2`; invalid `--transport` exit `2`.
- **Pre-existing untouched-file warning disclosure**: an unmodified `make CXX=g++ test` and benchmark build fail (exit `2`) because untouched `src/state_field.cpp:433` in `StateField::submit_revoke` triggers GCC 11.4 `-Wmaybe-uninitialized` on `std::optional<long int>` handling, treated as an error by `-Werror`. The same warning is emitted as a warning during strict compilation of that untouched file while all 9 modified sources compile cleanly and the strict build exits `0`. This pre-existing warning was not modified in Stage 2.4.

---

## 5. Reproducible Commands

Run from the repository root. All generated files stay under local build/run directories.

```bash
make clean && make header-check
make test
make asan-test
make bench
python3 audit/field-theory/run.py --terminal

# Cross-platform checks on Linux x86_64 (GCC 11.4)
make CXX=g++ clean && make CXX=g++ header-check
make CXX=g++ test
```

Example 2-process loopback failover setup (use a local scratch directory such as `run/`; omit `--bootstrap-initial` when restarting a cold observer):

```bash
# Sink service
./build/make-cpp-release/field_engine_node --mode sink --bind 127.0.0.1:19840 \
  --control-file run/sink.ready --stats-out run/sink.stats --duration-sec 30

# Node 1 (UDP default; add --transport tcp to exercise TCP framing)
./build/make-cpp-release/field_engine_node --mode node --node-id 1 \
  --bind 127.0.0.1:19841 --peer 2:127.0.0.1:19842 \
  --sink 127.0.0.1:19840 --storage run/n1 \
  --tasks 30 --entities 6 --revoke-pct 20 --duration-sec 20 \
  --bootstrap-initial --stats-out run/n1.stats

# Node 2
./build/make-cpp-release/field_engine_node --mode node --node-id 2 \
  --bind 127.0.0.1:19842 --peer 1:127.0.0.1:19841 \
  --sink 127.0.0.1:19840 --storage run/n2 \
  --tasks 30 --entities 6 --revoke-pct 20 --duration-sec 20 \
  --bootstrap-initial --stats-out run/n2.stats
```

---

## 6. Known Measured Boundaries & Limitation Disclosures

1. **Runtime platform scope**: Bench 1–4, the terminal-outcome control, and live failover checks were executed on `macOS ARM64 (Apple Clang)`. The `Linux x86_64 (GCC 11.4)` check covers syntax check, strict compilation, tests, and CLI validation only; no Linux throughput or live-failover figures are claimed.
2. **Shared sink form**: `--mode sink` is a single-process TCP RPC wrapper around `InMemoryLinearizableSink` for validating per-bucket fencing, per-slot claiming, and mutually exclusive terminal outcomes. It is not a highly available persistent consensus database.
3. **Controlled workload scale**: Bench 4 and 4d use 108–180 task workloads over loopback. No multi-host WAN verification, multi-hour soak, real hardware power loss, or clock jump exceeding `clock_skew_seal_ms` (250 ms) is covered in this report.
4. **Durability and loss model**: `fsync`-before-send ordering is protocol-enforced, so durable throughput is bounded by storage flush latency (Bench 1 `SlabFileBackend`: append `p50` 165.9 us, sync-flush `p50` 3,821.6 us). Bench 4c and 4d simulate packet loss (`15%`) and verify recovery; no storage-layer cross-replica write quorum exists, and unreplicated loss before peer propagation remains an explicit physical boundary.
5. **Pre-existing toolchain warning**: `src/state_field.cpp:433` emits a GCC 11.4 `-Wmaybe-uninitialized` warning on untouched code and breaks the unmodified `-Werror` Linux test/benchmark build; this is disclosed in Section 4.3 rather than silently worked around.
6. **No formal refinement claim**: these runtime measurements verify the C++20 prototype only and do not constitute a refinement proof from the TLA+ specifications.
