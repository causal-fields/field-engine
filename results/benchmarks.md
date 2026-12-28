**English** | [简体中文](../docs/zh-CN/results/benchmarks.md)

# field-engine Benchmark & Multi-Host Cross-Architecture Verification Report

> **Evidence Tier Declaration (per [AGENTS.md](../AGENTS.md) Section 3)**
>
> - **Evidence Tier 3 (Unit Tests & Sanitizer Verification)**: All 12 unit, join-semilattice property, concurrency race, and regression test suites (`field_engine_tests`) pass in both `Release` (`-O2 -Werror`) and `ASan+UBSan` (`-O1 -g -fsanitize=address,undefined`) builds.
> - **Evidence Tier 4 (Prototype Single-Host Multi-Process & 3-Host Heterogeneous Cluster Measurements)**: All throughput, latency percentile, disk persistence, and real `SIGKILL` crash-recovery figures in this report come from real executable runs on target hardware. They reflect prototype behavior at controlled workload scales only, **must not be extrapolated into geo-distributed production SLAs, and constitute no replacement claim for any commercial or open-source middleware**.

---

## 1. Test Environment & Build Configuration

All binaries depend solely on the C++20 standard library and standard POSIX APIs, compiled uniformly with `-std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -pthread` (zero warnings).

| Host Label | OS & Architecture | Compiler & Version | CPU Cores | Durability Sync Primitive | Network Topology & Measured RTT Baseline |
| --- | --- | --- | --- | --- | --- |
| `Host-1` | macOS `arm64` | Apple Clang 21.0.0 | 10-core | `F_FULLFSYNC` | Same LAN to `Host-2`: avg 5.36 ms (4.53–6.07 ms) |
| `Host-2` | Linux `x86_64` | G++ 11.4.0 | 6-core | `fdatasync` | Same LAN to `Host-1`: avg 5.36 ms (4.53–6.07 ms) |
| `Host-3` | macOS `arm64` | Reused `Host-1` binary | — | `F_FULLFSYNC` | Cross-WAN overlay network (1280 B interface MTU); to `Host-1` avg 29.55 ms (23.02–39.01 ms), to `Host-2` avg 16.79 ms (15.05–18.75 ms) |

### Evidence Tier 3: Unit Test & Sanitizer Summary

| Target Host | Build System & Mode | Test Result |
| --- | --- | --- |
| `Host-1` (`macOS arm64`, Apple Clang 21.0.0) | CMake + Make Release (`-O2`/`-O3 -Werror`) | **12 / 12 PASS** (0 warnings) |
| `Host-1` (`macOS arm64`, Apple Clang 21.0.0) | CMake + Make `ASan + UBSan` (`-O1 -g`) | **12 / 12 PASS** (0 warnings / 0 OOB / 0 UB; Bench 1–4 `--scale small` all pass) |
| `Host-2` (`Linux x86_64`, G++ 11.4.0) | Make Release (`-O2 -Werror`) | **12 / 12 PASS** (0 warnings) |
| `Host-2` (`Linux x86_64`, G++ 11.4.0) | Make `ASan + UBSan` (`-O1 -g`) | **12 / 12 PASS** (0 warnings / 0 OOB / 0 UB; Bench 1–4 `--scale small` all pass) |

---

## 2. Single-Host Benchmarks (Bench 1–4, Evidence Tier 4)

Execution commands:

```bash
# Host-1 (macOS arm64)
cmake -S . -B build/cmake-release -DCMAKE_BUILD_TYPE=Release && cmake --build build/cmake-release -j
ctest --test-dir build/cmake-release --output-on-failure
./build/cmake-release/benchmarks/field_engine_bench --bench all
make all && make test && make asan-test

# Host-2 (Linux x86_64)
make CXX=g++ all && make CXX=g++ test && make CXX=g++ asan-test
./build/make-gpp-release/field_engine_bench --bench all
```

### 2.1 Bench 1: Unified `FieldSlab` Codec, State Join, Dual Backends & Hot-Key Coalescing Throughput

| Metric | `Host-1` (`macOS arm64`, Apple Clang) | `Host-2` (`Linux x86_64`, G++ 11.4) |
| --- | --- | --- |
| `encode_crc32c` throughput (rec/s) | 1,778,891.3 | 1,952,818.8 |
| `decode_crc32c` throughput (rec/s) | 2,410,691.4 | 2,806,611.3 |
| Average encoded size per record (bytes/rec) | 122.6 | 122.6 |
| `StateField::join_slab` throughput (rec/s) | 1,035,406.6 | 504,747.2 |
| `InMemoryBackend` write throughput (rec/s) | 2,961,335.8 | 1,995,677.3 |
| `InMemoryBackend` per-slab latency `p50` / `p99` (us) | 34.1 / 38.8 | 51.8 / 55.8 |
| `SlabFileBackend` durable throughput (rec/s, full flush) | 25,488.1 | 32,905.6 |
| `SlabFileBackend` `append` latency `p50` / `p99` (us) | 82.1 / 215.0 | 59.6 / 92.2 |
| `SlabFileBackend` sync flush latency `p50` / `p99` (us) | 3,864.1 / 5,737.4 (`F_FULLFSYNC`) | 2,613.4 / 3,356.1 (`fdatasync`) |
| Active-window hot-key coalescing submitted / superseded-revoked / winning executed | 5,000 / 4,950 / 50 | 5,000 / 4,950 / 50 |
| Hot-key coalescing submit throughput (rec/s) | 56,929.4 | 45,064.6 |
| Status | **PASS** | **PASS** |

### 2.2 Bench 2: Near / Far Horizon Isolation, Residual Reabsorption & Contiguous GC Gate

| Metric | `Host-1` (`macOS arm64`) | `Host-2` (`Linux x86_64`) |
| --- | --- | --- |
| Reclaimed & `unlink`ed Near segments | 11 | 11 |
| Unaffected Far segments | 1 | 1 |
| Disk usage before / after reclamation (bytes) | 119,440 / 23,704 | 119,440 / 23,704 |
| Actual space reclaimed (bytes) | 95,736 (80.2%) | 95,736 (80.2%) |
| Live tasks recovered after restart | 40 | 40 |
| Resurrected pruned buckets (`resurrected_pruned`) | 0 | 0 |
| Status | **PASS** | **PASS** |

### 2.3 Bench 3: Multi-Threaded Concurrent Execution vs. Revocation Race, Per-Bucket Fencing & Conserved Permits

| Metric | `Host-1` (`macOS arm64`) | `Host-2` (`Linux x86_64`) |
| --- | --- | --- |
| Total tasks / verified entities | 2,000 / 100 | 2,000 / 100 |
| Terminal distribution (`executed` / `revoked`) | 1,833 / 167 | 1,485 / 515 |
| Concurrent arbitration throughput (ops/s) | 676,971.8 | 516,497.4 |
| Dual-outcome violations (`dual_outcome_violations`) | 0 | 0 |
| Duplicate executions (`duplicate_executions`) | 0 | 0 |
| Stale generation attempts / accepted (`stale_gen`) | 200 / 0 | 200 / 0 |
| Causal order violations (`causal_order_violations`) | 0 | 0 |
| Concurrency permits conserved (`permits_conserved`) | 16 / 16 | 16 / 16 |
| Status | **PASS** | **PASS** |

### 2.4 Bench 4: Single-Host Multi-Process Real POSIX UDP 3-Node Fault Cluster (`127.0.0.1`, `--mtu 1200`)

All sub-scenarios enforce post-graceful-shutdown terminal `STATS` and `SETTLED_KEYS` queries against the standalone sink (rejecting fallback to pre-shutdown statistics), verify `unique_settled`, `duplicate_execution_successes == 0`, `duplicate_revoke_successes == 0`, and `dual_outcome_violations == 0` over the `(EntityId, SeqNo)` audit table, and confirm exact set equality between settled keys and expected workload keys (`keys_exact=1`).

| Sub-Scenario | `Host-1` (`macOS arm64`) | `Host-2` (`Linux x86_64`) |
| --- | --- | --- |
| **4a Steady-state convergence & fragment reassembly** | `unique_settled=180/180` (`142 exec / 38 rev`), `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `converge_ms=1612`, `frag_tx_slabs=26`, `frag_rx_frames=552`, `dual_violations=0`, `auth_fail=0` (**PASS**) | `unique_settled=180/180` (`142 exec / 38 rev`), `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `converge_ms=1410`, `frag_tx_slabs=24`, `frag_rx_frames=564`, `dual_violations=0`, `auth_fail=0` (**PASS**) |
| **4b `SIGKILL` crash & disk recovery** | `unique_settled=144/144`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `recovered_slabs=4`, `recovery_converge_ms=1969`, `dual_violations=0` (**PASS**) | `unique_settled=144/144`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `recovered_slabs=3`, `recovery_converge_ms=1912`, `dual_violations=0` (**PASS**) |
| **4c In-memory node `SIGKILL` + cold-start observer + 15% packet loss** | `unique_settled=120/120`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `observer_writes_blocked=7`, `unguarded_writes=0`, `full_snap_verified=1`, `partial_skipped=6`, `observer_bootstrap_ms=639`, `udp_dropped_sim=68`, `converge_ms=2269`, `dual_violations=0` (**PASS**) | `unique_settled=120/120`, `dup_exec=0`, `dup_rev=0`, `keys_exact=1`, `observer_writes_blocked=5`, `unguarded_writes=0`, `full_snap_verified=1`, `partial_skipped=0`, `observer_bootstrap_ms=340`, `udp_dropped_sim=78`, `converge_ms=3169`, `dual_violations=0` (**PASS**) |

---

## 3. Real 3-Host Cross-Architecture / Cross-WAN Heterogeneous Cluster Verification (Evidence Tier 4)

Three separate physical hosts communicate over real UDP (`--mtu 1200`, actively triggering multi-fragment `FieldSlab` fragmentation and reassembly inside the 1280 B overlay network MTU) and share a single-process TCP `LinearizableSink` arbitration service hosted on `Host-1`, forming a 3-node cross-architecture heterogeneous cluster (macOS `arm64` + Linux `x86_64` + WAN macOS `arm64`). Every scenario enforces post-shutdown terminal `STATS` + `SETTLED_KEYS` independent audit queries verifying zero duplicate executions/revocations and exact full-key matching on `(EntityId, SeqNo)`. A cold-start observer exits observer mode only after receiving a complete 7-component snapshot marked as a full state snapshot and cross-verifying the sink GC watermark. Fence takeover strictly executes the 5-step sequence ("build handoff -> sink per-bucket fence -> sink per-slot claim -> `FenceNotice` persist & flush -> local absorb/confirm & broadcast"), with incomplete takeovers persisted in `pending_fence_takeovers_` until all five steps converge.

### 3.1 Summary Results

| Scenario | Fault & Network Conditions | Independent Unique Settled (Exec / Revoke / Exact Key Match) | Convergence / Recovery Time | Fragmented Slabs / Reassembled Frames | Crash-Recovery / Observer-Guard Observations | Safety Invariants (Dual / Dup Exec / Dup Rev / HMAC Fail / Permits) | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **3H-A Cross-arch WAN steady-state convergence** | All nodes `SlabFileBackend`, `--mtu 1200`, 60 tasks/node (20% revoke) | **180 / 180** (`142` / `38` / `keys_exact=1`) | 4,729 ms | 46 slabs / 564 frames (166 reassemblies) | All 3 nodes converged to `unsettled=0`, `active_cursors=18`; `fence_takeover_retries=0` | `0` / `0` / `0` / `0` / `16/16` | **PASS** |
| **3H-B Cross-arch `SIGKILL` crash & disk recovery** | In-flight real `SIGKILL` to `Host-2` (Linux `x86_64`), restarted 1.0 s later against original disk directory (without `--bootstrap-initial`) | **144 / 144** (`120` / `24` / `keys_exact=1`) | 3,071 ms (restart to full convergence) | 46 slabs / 540 frames (125 reassemblies) | `Host-2`: `recovered_from_disk=1`, `recovered_slabs=10`; completed 42 executions & 7 revocations post-restart; 5 crash-replay duplicates idempotently rejected (`dup_rejected=5`) | `0` / `0` / `0` / `0` / `16/16` | **PASS** |
| **3H-C Cross-WAN `InMemoryBackend` `SIGKILL` + cold-start observer + 10% simulated loss** | `Host-1`/`Host-2` persistent, `Host-3` in-memory; in-flight `SIGKILL` to `Host-3`, restarted without `--bootstrap-initial` under cluster-wide 10% simulated UDP packet loss | **120 / 120** (`100` / `20` / `keys_exact=1`) | 3,720 ms (restart to full convergence) | 52 slabs / 391 frames (118 reassemblies) | `Host-3`: `started_as_cold_observer=1`, `observer_writes_blocked=2` (real `ObserverColdStart` rejections), `observer_unguarded_writes=0`, `observer_full_snapshot_verified=1`, `observer_bootstrap_ms=27`; cluster-wide simulated drops `udp_dropped_sim=54` frames | `0` / `0` / `0` / `0` / `16/16` | **PASS** |

### 3.2 Per-Node Breakdown

#### Scenario 3H-A (`sink`: `unique_settled=180`, `unique_executed=142`, `unique_revoked=38`, `dup_rejected=0`, `stale_gen_rejected=0`, `duplicate_execution_successes=0`, `duplicate_revoke_successes=0`, `dual_outcome_violations=0`, `keys_exact=1`, `rpc_total=540`)

| Node | Injected Tasks / Revokes | Local Exec / Revoke | Unsettled Tasks / Revokes | Active Cursors | UDP TX Frames / Frag Slabs | UDP RX Frames / Frag Frames / Reassembled Slabs | `peers_fenced` / Retries | Permits Conserved |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | 60 / 13 | 55 / 15 | 0 / 0 | 18 | 362 / 19 | 171 / 151 / 40 | 1 / 0 | 16 / 16 |
| Node 2 (`Host-2`) | 60 / 13 | 87 / 23 | 0 / 0 | 18 | 330 / 19 | 167 / 139 / 45 | 1 / 0 | 16 / 16 |
| Node 3 (`Host-3`) | 60 / 12 | 0 / 0 | 0 / 0 | 18 | 48 / 8 | 322 / 274 / 81 | 0 / 0 | 16 / 16 |

> **Disclosure on cross-WAN latency and fencing behavior**: In 3H-A, `Host-3` experienced both `F_FULLFSYNC` persistence barriers and cross-WAN RTT to the Sink for synchronous RPC round-trips, causing `Host-1` and `Host-2` under the default `fence_timeout_ms=3000` threshold to trigger one deterministic 5-step atomic per-bucket/per-slot fence handoff (`peers_fenced=1`, `fence_takeover_retries=0` each). All 180 tasks were seamlessly settled by the takeover nodes (`55+87+0=142` executions, `15+23+0=38` revocations), with exact `SETTLED_KEYS` 180/180 match, zero lost tasks, zero duplicate executions, and zero dual-outcome violations.

#### Scenario 3H-B (`sink`: `unique_settled=144`, `unique_executed=120`, `unique_revoked=24`, `dup_rejected=5`, `stale_gen_rejected=0`, `duplicate_execution_successes=0`, `duplicate_revoke_successes=0`, `dual_outcome_violations=0`, `keys_exact=1`, `rpc_total=590`)

| Node | Disk Recovery State | Local Exec / Revoke | Unsettled Tasks / Revokes | Active Cursors | UDP TX Frames / Frag Slabs | UDP RX Frames / Frag Frames / Reassembled Slabs | `peers_fenced` / Retries | Permits Conserved |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | Continuously online | 40 / 8 | 0 / 0 | 18 | 432 / 24 | 157 / 146 / 31 | 1 / 0 | 16 / 16 |
| Node 2 (`Host-2`, restarted instance) | `recovered_from_disk=1`, `recovered_slabs=10` | 42 / 7 | 0 / 0 | 18 | 124 / 12 | 82 / 73 / 27 | 0 / 0 | 16 / 16 |
| Node 3 (`Host-3`) | Continuously online | 33 / 7 | 0 / 0 | 18 | 82 / 10 | 348 / 321 / 67 | 0 / 0 | 16 / 16 |

> Note: Prior to crashing, Node 2 had completed 5 executions and 2 revocations at the sink; combined with post-restart local totals across the 3 nodes (executions `40+42+33=115`, revocations `8+7+7=22`), the sums match the sink's deduplicated totals (`120` executions / `24` revocations) exactly. Five duplicate submissions from crash-recovery replay were safely rejected by the sink (`dup_rejected=5`), and independent audit confirmed `duplicate_execution_successes=0`, `duplicate_revoke_successes=0`, and exact `SETTLED_KEYS` 144/144 equality.

#### Scenario 3H-C (`sink`: `unique_settled=120`, `unique_executed=100`, `unique_revoked=20`, `dup_rejected=0`, `stale_gen_rejected=0`, `duplicate_execution_successes=0`, `duplicate_revoke_successes=0`, `dual_outcome_violations=0`, `keys_exact=1`, `rpc_total=467`)

| Node | Observer Guard State | Simulated Dropped Frames | Local Exec / Revoke | Unsettled Tasks / Revokes | Active Cursors | UDP TX Frames / Frag Slabs | UDP RX Frames / Frag Frames / Reassembled Slabs | Permits Conserved |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Node 1 (`Host-1`) | Continuously online | 16 | 34 / 6 | 0 / 0 | 16 | 264 / 20 | 148 / 127 / 41 | 16 / 16 |
| Node 2 (`Host-2`) | Continuously online | 21 | 34 / 6 | 0 / 0 | 16 | 218 / 21 | 153 / 131 / 38 | 16 / 16 |
| Node 3 (`Host-3`, observer restart instance) | `started_as_cold_observer=1`, `writes_blocked=2`, `unguarded=0`, `partial_skipped=0`, `full_snap_verified=1`, `bootstrap_ms=27` | 17 | 32 / 7 | 0 / 0 | 16 | 100 / 11 | 154 / 133 / 39 | 16 / 16 |

> Note: Prior to crashing, Node 3 had completed 1 revocation at the sink; combined with post-restart local totals (`6+6+7=19`), the sum equals the sink's `20` total revocations, and executions (`34+34+32=100`) match strictly. Under cluster-wide 10% simulated packet loss (54 frames dropped total) over the cross-WAN link, the cold-start observer guard strictly intercepted 2 premature write attempts via the real `prepare_durable_outbound` interface (`observer_unguarded_writes=0`), exiting observer mode only after receiving the complete 7-component full state snapshot and verifying the sink GC watermark in 27 ms, then safely injecting and settling 24 additional tasks (`SETTLED_KEYS` 120/120 exact match).

---

## 4. Reproducible Generic Command Examples

The following examples use RFC 5737 documentation IP addresses (`198.51.100.11` / `198.51.100.12` / `198.51.100.13`) to illustrate 3-host startup; for single-host local reproduction, substitute `127.0.0.1` or run `field_engine_bench --bench 4`.

```bash
# 1. Start the shared LinearizableSink TCP arbitration service on Host-1
./field_engine_node --mode sink --bind 198.51.100.11:19840 \
  --control-file /tmp/fe-run/sink.ready --stats-out /tmp/fe-run/sink.stats --duration-sec 45

# 2. Start Node 1 on Host-1
./field_engine_node --mode node --node-id 1 --bind 198.51.100.11:19841 \
  --peer 2:198.51.100.12:19842 --peer 3:198.51.100.13:19843 \
  --sink 198.51.100.11:19840 --storage /tmp/fe-run/n1 --mtu 1200 \
  --tasks 60 --entities 6 --revoke-pct 20 --duration-sec 35 \
  --bootstrap-initial --stats-out /tmp/fe-run/n1.stats

# 3. Start Node 2 on Host-2
./field_engine_node --mode node --node-id 2 --bind 198.51.100.12:19842 \
  --peer 1:198.51.100.11:19841 --peer 3:198.51.100.13:19843 \
  --sink 198.51.100.11:19840 --storage /tmp/fe-run/n2 --mtu 1200 \
  --tasks 60 --entities 6 --revoke-pct 20 --duration-sec 35 \
  --bootstrap-initial --stats-out /tmp/fe-run/n2.stats

# 4. Start Node 3 on Host-3 (for cold-start observer restart, switch to --in-memory and omit --bootstrap-initial)
./field_engine_node --mode node --node-id 3 --bind 198.51.100.13:19843 \
  --peer 1:198.51.100.11:19841 --peer 2:198.51.100.12:19842 \
  --sink 198.51.100.11:19840 --storage /tmp/fe-run/n3 --mtu 1200 \
  --tasks 60 --entities 6 --revoke-pct 20 --duration-sec 35 \
  --bootstrap-initial --stats-out /tmp/fe-run/n3.stats
```

---

## 5. Known Measured Boundaries & Limitation Disclosures

1. **Linearizable downstream sink implementation**: The shared sink used in this verification round (`--mode sink`) is a single-process TCP RPC wrapper around `InMemoryLinearizableSink` intended to explicitly validate protocol-level per-bucket fencing, per-slot claiming, and mutually exclusive terminal semantics—not a highly available persistent consensus database.
2. **Hardware flush latency dominance**: `fsync`-before-send durability ordering is protocol-enforced. Under macOS `F_FULLFSYNC` (p50 ≈ 3.86 ms) and Linux `fdatasync` (p50 ≈ 2.61 ms), per-slab durable throughput is bounded by the storage medium's real flush latency (25.5k rec/s and 32.9k rec/s in Bench 1 at 100 records/slab, respectively).
3. **Controlled workload scale & time horizon**: Multi-process and 3-host scenarios focus on complete fault/recovery/observer closure across 120–180 tasks and do not yet cover long-running (multi-hour) sustained stress tests, real hardware power loss, or large clock jumps exceeding `clock_skew_seal_ms` (250 ms).
4. **Coupling between clock/WAN latency and fencing thresholds**: Under the default `fence_timeout_ms=3000` and `clock_skew_seal_ms=250`, a high-RTT WAN node simultaneously experiencing disk flush stalls may trigger a conservative fence takeover (as observed in 3H-A). Cross-WAN deployments should size heartbeat and fencing timeout windows according to link RTT and disk `fsync` tail latency.
