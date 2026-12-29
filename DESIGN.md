**English** | [简体中文](docs/zh-CN/DESIGN.md)

# field-engine Architecture Specification (Sealed Stage 2.4 Prototype)

> Status: sealed Stage 2.4 C++20 prototype. Measured runtime records are in [results/benchmarks.md](results/benchmarks.md); engineering rules are in [AGENTS.md](AGENTS.md). Companion formal specifications live in [causal-queue-field](https://github.com/causal-fields/causal-queue-field) and quota experiments in [conservation-field](https://github.com/causal-fields/conservation-field). There is **no machine-checked refinement proof** between those formal models and this C++20 implementation; matching statistics are statistics parity only, not state-graph isomorphism or edge-by-edge equivalence.

## 1. System Positioning & Core Design Principles

`field-engine` is a C++20 prototype for decentralized causal task scheduling and conserved concurrency control. It models immediate causal streams, bounded-clock-skew delayed buckets, deterministic UTC periodic slots, and cross-channel conserved concurrency permits as monotonically mergeable field state, while explicitly separating in-field semilattice convergence from downstream linearizable sink arbitration.

### Core Engineering Constraints

1. **Cross-platform, zero external dependencies**: C++20 standard library plus standard POSIX file/socket APIs only; `macOS ARM64 (Apple Clang)` with `F_FULLFSYNC` and `Linux x86_64 (GCC 11.4)` with `fdatasync`; self-contained `CRC32C` and `HMAC-SHA256`; `CMakeLists.txt` and a dependency-free `Makefile` (`CXX=g++` / `clang++`).
2. **Single immutable state primitive**: In-memory snapshots, append-only disk segments, and peer transport share one `FieldSlab` frame format, with all absorption through the monotone join-semilattice operator $\sqcup$.
3. **Strictly totally ordered node-disjoint ballots**: `EpochGen` and `SlotGen` encode `(round << 16) | owner_node_id` with `1 <= owner_node_id <= 0xFFFF`; `kInvalidNodeId = 0` is a reserved sentinel rejected by configuration and sink layers, so two distinct nodes never tie in the same round.
4. **Explicit boundaries and honest layering**: In-field semilattice convergence is distinct from mutually exclusive terminal outcomes, which require a linearizable sink enforcing per-bucket fencing, per-slot claiming, and in-flight protection.

---

## 2. Core Primitive: Unified Immutable `FieldSlab`

### 2.1 Binary Frame Layout

Each `FieldSlab` is an immutable, self-contained TLV record block protected by dual `CRC32C` checksums. Magic bytes are literal `{'F','S','L','B'}`; multi-byte integers use canonical little-endian order:

```text
+-------------------------------------------------------------------+
| FieldSlabHeader (fixed 64 bytes, standard-layout, zero padding)   |
|  [0..3]   uint8_t  magic[4]       = {'F','S','L','B'}             |
|  [4..5]   uint16_t version        = 2                             |
|  [6..7]   uint16_t flags          = bit flags                     |
|  [8..11]  uint32_t origin_node_id = originating node ID           |
|  [12]     uint8_t  lane_id        = HorizonLane (0=Near, 1=Far)   |
|  [13..15] uint8_t  reserved0[3]   = {0, 0, 0}                     |
|  [16..23] uint64_t slab_seq       = per-node monotonic slab seq   |
|  [24..31] uint64_t min_due_bucket = earliest due bucket in slab   |
|  [32..39] uint64_t max_due_bucket = latest due bucket in slab     |
|  [40..43] uint32_t record_count   = number of records             |
|  [44..47] uint32_t payload_bytes  = packed TLV payload byte len   |
|  [48..51] uint32_t header_crc32c  = CRC32C of 64B hdr w/ [48..51]=0|
|  [52..55] uint32_t payload_crc32c = CRC32C of packed TLV payload  |
|  [56..63] int64_t  created_utc_ms = UTC ms creation timestamp     |
+-------------------------------------------------------------------+
| Packed TLV Record Array (length = payload_bytes)                  |
|  Each record: uint8_t record_type | uint32_t body_len | body_bytes|
+-------------------------------------------------------------------+
```

### 2.2 Six Fixed-Semantic Record Types

| `SlabRecordType` | Semantics | Core Fields | Monotone Join Operator $\sqcup$ Merge Rule |
| --- | --- | --- | --- |
| `Task (1)` | Causal / delayed / periodic task intent | `entity_id`, `seq`, `task_id`, `coalescing_key`, `due_bucket`, `channel`, `coalesce_version`, `payload` | 3D `StepBucketKey (entity_id, seq, due_bucket)`; `task_id` is a secondary index. Non-permanent entries take the unique $\max$ under the strict total order `(coalesce_version, task_id, due_bucket, coalescing_key, is_superseded, channel, payload)` after monotone closure. When `coalescing_key != 0`, projects a bucket-scoped `CoalesceWatermarkRecord`; never eagerly mutates tasks during `join`. Superseded tasks become eligible for lazy settlement (Section 3.2). |
| `RevokeTombstone (2)` | Monotone revocation tombstone (fixed 60B body) | `entity_id`, `target_seq`, `target_task_id`, `target_due_bucket`, `revoked_at_utc_ms`, `reason`, `superseded_coalesce_version`, `superseded_coalescing_key` | Permanent revocations (`ExplicitCancel` / `Unspecified`) strictly dominate non-permanent entries on the same `(entity_id, target_seq)` with zero field leakage; permanent revokes merge component-wise by $\max$ (`ExplicitCancel` dominates `Unspecified`, `superseded_*` cleared). `SupersededByCoalesce` enforces `revoked_at_utc_ms = 0` and closes under the same total order as `Task`, preserving commutativity, associativity, and idempotency of `join_slabs`. Decode checks `record_count <= payload_bytes / kTlvPrefixBytes`. |
| `EntityCursor (3)` | Entity settled cursor & closure state (33B on wire) | `entity_id`, `settled_seq`, `closed`, `closed_at_utc_ms`, `retire_after_utc_ms` | `settled_seq` takes $\max$, `closed` takes logical OR, timestamps take $\max$. Entity-scoped (`+infinity` bucket); never stripped by bucket GC; retired only on TTL expiry after closure. `record_settlement` and `close_entity` return the updated record for persistence and replication. |
| `OwnershipLease (4)` | Partition ownership lease & takeover vector | `bucket_id`, `owner_node_id`, `epoch_gen`, `known_seq_vector` | Ownership takes $\max(\text{epoch\_gen})$; `known_seq_vector` takes per-entity $\max$ **unconditionally across all generations** (a higher-generation lease never discards a higher `known_seq`). |
| `PermitFlux (5)` | Conserved permit monotone flux ledger | `from_node_id`, `to_node_id`, `slot_id`, `slot_gen`, `slot_handoff_seq`, `local_permit_turn` | Per-slot lexicographical $\max$ by `(slot_gen, slot_handoff_seq)`, where `slot_gen = (round << 16) | to_node_id`. |
| `CoalesceWatermark (6)` | Bucket-scoped hot-key coalescing watermark (48B on wire) | `entity_id`, `coalescing_key`, `max_coalesce_version`, `max_seq`, `max_task_id`, `witness_due_bucket` | Indexed in 3D `CoalesceBucketKey (entity_id, coalescing_key, witness_due_bucket)`; merged by lexicographical $\max$ on `(max_coalesce_version, max_task_id, max_seq)` (ties merge `witness_due_bucket` by $\max$). Bucket GC annihilates records with `witness_due_bucket <= W`, so bucket projection $P_W$ commutes with join. |

### 2.3 Dual Storage Backend Switching (Zero Algorithm Changes)

Upper layers (`StateField`, `PermitField`, `SyncCoordinator`) program only against `StorageBackend` (`append_slab`, `flush_and_sync`, `list_sealed_segments`, `scan_segment`, `scan_slabs_readonly`, `recover`, `reabsorb_and_unlink`, `requires_cold_start_observer_guard`):

1. **`InMemoryBackend` (pure in-memory mode)** — organizes recent slabs into in-memory segments for multi-node replication. `requires_cold_start_observer_guard()` is unconditionally `true`; no configuration bypass exists. A cold-restarted node must absorb all 7 verified components (`unsettled_tasks`, `unsettled_revokes`, `active_coalesce_watermarks`, `known_seq_vector`, `active_cursors`, `bucket_leases`, `permit_flux_ledger`) and monotonically restore `local_epoch_gen_` and `confirmed_gc_watermark_` before becoming `ActiveParticipant`. New empty clusters use the isolated `bootstrap_initial_cluster()` path.
2. **`SlabFileBackend` (dual-horizon append-only segments)** — two coarse lanes, `Near` and `Far`, consisting only of append-only segment files.
   - **Group-commit durability**: single-batch `fcntl(fd, F_FULLFSYNC)` on macOS and `fdatasync(fd)` on Linux; explicit `flush_and_sync()` is the pre-transmission barrier.
   - **Active vs. sealed segments (`.active` / `.slab`), 32B `FSEL` footer & rollback**: active files use `.active`; sealing appends a 32B authenticated footer (`magic="FSEL"`, `version=1`, `expected_slab_count`, `expected_data_bytes`, `reserved=0`, `footer_crc32c`), then `sync_file_fd` -> verify `.slab` absent (`ENOENT`) -> atomic `rename` -> `sync_dir_fd`. Opening a directory pre-scans segments to advance `next_segment_id_` and creates new `.active` files with `O_CREAT|O_EXCL`. Any `write_all_fd` failure rolls back with `ftruncate` + `lseek` + `sync_file_fd` and marks the lane dirty/errored until recovery. On macOS, `F_FULLFSYNC` failure returns an error without silent fallback.
   - **Torn tail vs. mid-segment corruption**: a torn-tail frame is tolerated **only** at the tail of an unsealed `.active` segment and is truncated to the last valid slab boundary. Any sealed `.slab` defect (0-byte file, frame-boundary truncation, count/length mismatch, CRC failure) or mid-segment magic/length/CRC error returns hard `StatusCode::Corruption`; silent skipping is prohibited.
   - **Arbitrary-order recovery & reclamation**: `recover(on_slab)` replays every checksum-valid slab in any order through $\sqcup$. Segment reclamation via `reabsorb_and_unlink` runs: write residual slab if present -> `flush_and_sync()` -> `fsync(parent_dir_fd)` -> `unlink(old_segment)` -> `fsync(parent_dir_fd)` (`unlink` is `ENOENT`-idempotent; unsealed segments rejected).
   - **Local WAL fail-stop boundary**: a local WAL append/fsync failure is not masked by quorum coordination; the node process fail-stops with a non-zero exit code (Section 4.4).

---

## 3. State Field & Scheduling Semantics

### 3.1 Three Native Time Channels (Pure UTC)

1. **Immediate causal stream (`ChannelKind::Immediate`)**: enters the current active `Near` bucket (`due_bucket`) and advances along `(entity_id, seq)` (`seq >= 1`, initial `settled_seq = 0`).
2. **Bounded-clock-skew delayed buckets (`ChannelKind::Delayed`)**: each delayed bucket is eligible only after the local UTC clock passes `bucket_end_utc_ms + clock_skew_seal_ms`, relying on the cluster bound $|\Delta t| < \Delta_{\text{seal}}$ so same-bucket revocations are not missed.
3. **Deterministic UTC monotonic periodic slots (`ChannelKind::PeriodicUtc`)**: DST-free pure-UTC millisecond strides only; slot identity maps deterministically from `sched:<job_id>:<utc_slot_ts>` to `task_id` and `due_bucket`. No local-timezone/DST wall-clock parsing and no arbitrary year-range presets.

### 3.2 Lazy Hot-Key Coalescing (L1–L3), Split Scopes & Causal Deadlock Prevention

- `StateField` and `SinkInterface` use `(EntityId, SeqNo)` as the primary key (`TaskId` is a secondary index). Same-`(entity_id, seq)` concurrent writes break ties deterministically by the non-permanent total order above.
- Hot-key dominance is never materialized by destructive mutation during `join`. Instead, the 3D bucket-scoped `CoalesceWatermarkRecord` carries `{entity_id, coalescing_key, max_coalesce_version, max_seq, max_task_id, witness_due_bucket}`:
  - **Rule L1**: a strictly higher active same-seq coalesce watermark blocks settlement of a stale lower-version entry for `(entity_id, seq)` until the winning payload arrives.
  - **Rule L2**: a pending task lazily superseded by an active cross-seq watermark witness is emitted as a `SupersededByCoalesce` revoke pre-seal; explicit `SupersededByCoalesce` revokes and pending tasks settle through `SinkInterface::try_revoke`.
  - **Rule L3**: an explicit `SupersededByCoalesce` revoke is gated by an active cross-seq watermark witness or target-bucket sealing; permanent revocations remain seal-gated.
- Lazily derived supersession tombstones use deterministic `revoked_at_utc_ms = 0`, settle in causal order `seq - 1 -> seq` via the dual-path predecessor barrier, and preserve `settled_seq` progress; deleting older records instead would cause order divergence or causal cursor deadlock.
- Bucket watermark records are pruned at `witness_due_bucket <= W`; `CoalesceWatermarkRecord` retention is bounded by the 3D coordinate, keeping projection $P_W$ associative with join.

### 3.3 Honest Layering: Semilattice Propagation vs. Linearizable Sink Arbitration

- **Field layer (join-semilattice)**: task intents, revocation tombstones, entity cursors, ownership leases, permit flux, and coalescing watermarks converge monotonically under out-of-order, retried, idempotent $\sqcup$.
- **Sink layer (linearizable mutual exclusion)**: mutually exclusive `Executed` vs. `Revoked` outcomes cannot be achieved by a coordination-free semilattice alone and require `SinkInterface` conditional atomic transitions keyed by `(EntityId, SeqNo)`:
  - **Valid node ID gate**: all sink entry points enforce `is_valid_ballot_node_id(owner_node_id)` (`1..0xFFFF`) and reject `kInvalidNodeId = 0`.
  - **Per-bucket fencing**: `sink_bucket_gen[bucket_id]` (reclaimed at `bucket_id <= sink_gc_watermark`) enforces `ballot_owner(owner_gen) == owner_node_id`, `owner_gen >= sink_bucket_gen[bucket_id]`, and `bucket_id > sink_gc_watermark`. `fence_bucket` monotonically installs higher generations before takeover confirmation; single-bucket failover never rejects unrelated active buckets.
  - **Per-slot atomic claiming & execution guard**: `try_claim_slot(slot_id, slot_gen, owner)` returns `InFlightConflict` only for that single slot's in-flight execution/lease (no global drain). `try_execute` checks slot owner/gen, ballot owner, bucket fence, predecessor settlement, and pending state; split `begin_execute` / `complete_execute` / `abort_execute` bind an exact non-zero execution ticket so a fenced bucket cannot settle an in-flight execution.
  - **In-flight protection on revocation**: `try_revoke` atomically verifies predecessor settlement, target not in `sink_active`, target still `Pending`, bucket fence, and bucket maturity (except `SupersededByCoalesce`, which the sink admits pre-maturity by lazy-coalesce contract).
  - **Bounded diagnostics & cursor closure**: core safety depends solely on `O(1)` sequential `settled_seq` per unclosed entity and monotonic bucket fencing; outcome records are a bounded diagnostic ring (`max_diagnostic_outcomes`, default 65,536). Local `EntityCursor` advances only on confirmed sink outcomes, and `record_settlement`/`close_entity` return `EntityCursorRecord` for persistence and replication.

### 3.4 Dual-Path Causal Predecessor Barrier

For each `entity_id`, 1-based `seq` must satisfy: execution may trigger only when `settled_seq == seq - 1`; revocation settlement is likewise prohibited from skipping an unsettled `seq - 1`, even when a `RevokeTombstone` (explicit or `SupersededByCoalesce`) has arrived.

### 3.5 Bucket-Scoped `pi_W` GC & Bounded Entity Cursors

- `confirmed_gc_watermark_` uniformly annihilates bucket-scoped records with `bucket <= W` (tasks, revokes, coalesce watermarks by `witness_due_bucket`, assigned leases) and blocks resurrection of late records.
- Entity cursors are entity-scoped (`+infinity`) and never stripped by bucket GC. They retire in `prune_settled_buckets` only after `closed = true`, `retire_after_utc_ms` elapsed, no unsettled steps, and `settled_seq >= known_seq`. Resident cursor memory is bounded by **$O(|E_{\text{active}}|)$** (never claimed as unconditional $O(1)$).
- Recovery pruning must never use an unrelated peer's local watermark to prune local unsettled records; only the linearizable sink's confirmed watermark governs local bucket reclamation.

---

## 4. Decentralized Sync, Transport & Symmetric Permits

### 4.1 Transport-Agnostic Authenticated Framing (`--transport udp|tcp`)

- Every peer message uses the fixed 88-byte `UdpFrameHeader` (`standard-layout`; `sizeof` and `offsetof` asserted): magic `{'F','E','U','1'}`, version `1`, `kind` (`Heartbeat`, `ProbePing`, `ProbeAck`, `SlabChunk`, `OwnershipHandoff`, `FenceNotice`, `PermitFluxTransfer`, `SlabPullReq`, `RecoverySyncReq`, `RecoverySyncSnap`), `flags`, `sender_node_id`, `payload_bytes`, `sender_boot_id`, `packet_seq`, `sender_epoch_gen`, `slab_id`, `frag_idx`, `frag_count`, `total_payload_len`, and `hmac_sha256[32]`.
- HMAC-SHA256 covers the canonically serialized 88-byte header with `[56..87]` zero-filled followed by the `payload_bytes` fragment payload, verified in constant time. `ReplayWindowState` is updated only after HMAC verification: a higher `sender_boot_id` resets the 1024-bit sliding bitmap, a lower one is rejected as `ReplayDetected`, and equal `sender_boot_id` uses the 1024-packet bitmap.
- Default transport is UDP (`--transport udp`), with MTU fragmentation (default fragment payload $\le 1112$ bytes; datagram $\le 1200$ bytes) and a bounded `FragmentReassemblyTable` (entry, byte, and timeout caps; only HMAC- and replay-verified fragments buffered; full `FieldSlab` dual `CRC32C` checked after reassembly). TCP (`--transport tcp`) carries the same authenticated frame bytes with length-prefixed framing over a symmetric non-blocking peer mesh; transport choice does not alter authentication, replay, slab, or recovery semantics.

### 4.2 Compact Heartbeats, Relay Gossip & On-Demand Pull

- **`FrontierHeartbeat`**: 84-byte payload (172-byte authenticated frame) carrying `report_seq`, `sealed_bucket`, `min_unsettled_bucket`, `latest_local_slab_seq`, `confirmed_gc_watermark`, `permit_demand_turn`, `wanted_permits`, `flags` (`HasUnsettled`, `ActiveParticipant`), `state_digest`, and one round-robin advertised-origin tuple (`advertised_origin_id`, `advertised_origin_boot_id`, `advertised_contiguous_seq`). Non-`Alive` origins are prioritized so surviving peers can relay dead-origin tails.
- **Relay gossip**: a relayed `SlabChunk` (origin != sender) is stamped with `kUdpFrameFlagRelayedOriginBootId` and accepted only while the origin is non-`Alive` and its boot ID does not conflict (`should_accept_relayed_slab_seq`). A live restarted origin repairs directly; direct contact supersedes any mismatched relayed or unverified disk boot.
- **`SlabPullReq`**: 32-byte payload (120-byte authenticated frame) requesting an origin's slabs in `[from_slab_seq, to_slab_seq]` up to `max_slabs`. `OriginBootTable` tracks direct, relayed, and unverified-disk boot authority together with per-lane verified WAL floors (`VerifiedBootWalFloor`, `select_verified_wal_pull_slabs`) so disk fallback never exposes pre-rotation slabs.

### 4.3 Streaming Recovery Sync & Cold-Start Observer

- `RecoverySyncReq` is a 24-byte payload (112-byte authenticated frame) broadcast by a `ColdStartObserver`; `RecoverySyncSnap` responses carry a read-only assembled state snapshot, framed without writing duplicates to the responder's storage via `prepare_read_only_slab_frames`.
- **Chunked streaming snapshots**: when a snapshot exceeds the single-slab fragmentation/reassembly budget, `prepare_chunked_recovery_frames` emits bounded `SlabChunk` prefix slabs marked `kSlabFlagRecoveryPrefixChunk` (with `kSlabFlagFullStateSnapshot`, `kSlabFlagChunkedSnapshot`, `kSlabFlagExtendedChunkCount` as applicable) followed by a final compact `RecoverySyncSnap` containing all `PermitFluxRecord`s. Receivers reassemble bounds and verify full `FieldSlab` checksums before use.
- **Persist-before-apply**: inbound snapshots and unseen deltas are appended and `flush_and_sync()`ed before joining in-memory state or advancing `contiguous_rx_slab_seq`; local WAL failure fail-stops immediately. `complete_observer_bootstrap` validates, stages joins, persists the snapshot, and only then absorbs permits/state and promotes to `ActiveParticipant`; partial assemblies are discarded and retried.
- **Disk recovery**: `restore_recovered_state` rejects empty local durable state, restores leases and local generation, syncs `confirmed_gc_watermark`, and refuses (`ObserverColdStart`) if GC pruning would sever a surviving entity's causal predecessor chain.

### 4.4 Unbypassable `fsync`-before-send & Local WAL Fail-Stop Boundary

`SyncProtocolConfig` has no switch to skip local persistence. `prepare_durable_outbound` unconditionally executes `storage.append_slab(slab)` -> `storage.flush_and_sync()` -> MTU-bounded, authenticated framing (no bypass switch; `appended_out` distinguishes append failure from sync-only failure). In the node runtime, any local WAL append or `flush_and_sync` failure (initial submission, outbound WAL, inbound snapshot/delta, observer bootstrap, or shutdown) triggers fail-stop and a non-zero exit instead of broadcasting or continuing with unpersisted state. Surviving peers detect the peer timeout and fence/take over symmetrically. No storage-layer cross-replica write quorum exists; loss of a locally written slab before propagation is an explicit physical boundary.

### 4.5 Mass-1 Ownership & Online GC Watermark

- **Mass-1 ownership & handoff**: under the highest `epoch_gen` ballot each active bucket has one logical owner; `StateField` and `SyncCoordinator` keep `bucket_leases_` aligned via `absorb_slab_leases` and `lease_for`. During failover, concurrent local takeover claims may briefly overlap in peer state until the linearizable sink arbitrates per-bucket `epoch_gen` fencing (and per-slot `try_claim_slot`).
- **Suspect/TakingOver/Fenced**: heartbeat timeout marks a peer `Suspect` and starts probes; probe timeout transitions to `TakingOver` (withholding GC advancement); only after sink fencing completes does `confirm_peer_fenced(peer_id)` mark it `Fenced`. Rejoin with a strictly newer `boot_id` re-admits the peer.
- **Online leaderless contiguous GC**: every node periodically computes a contiguous watermark across its own sealed bucket and all non-fenced peers' reports (never skipping an unsettled bucket or an unreported member). `can_exclude_fenced_peer_from_gc` excludes a `Fenced` peer only when live progress was observed for it and no replication gap is known (`contiguous_rx_seq >= highest_observed_seq` with no pending out-of-order sequences); `Alive` peers must report `ActiveParticipant` and show no gap, and the candidate is bounded by `min_unsettled_bucket - 1`. After the sink accepts `advance_gc_watermark`, the node prunes local state and advances `confirmed_gc_watermark_`.

### 4.6 Conserved Permit Field: Symmetric Dispersion & Leaderless Fencing

- **Conserved pool & deterministic partition**: immediate streams, delayed buckets, and UTC periodic slots share `CMax` permits. `initial_member_nodes` sorts/deduplicates members and assigns `[0, CMax)` via `slot_id % members.size()`, conserving `CMax` from startup.
- **Total-order flux & demand turns**: transfers carry `slot_gen = (round << 16) | to_node_id` and a per-slot strictly increasing `slot_handoff_seq` incremented before durable flush; semilattice merge takes lexicographic $\max$ of `(slot_gen, slot_handoff_seq)`. `LocalPermitTurn` orders demand; receivers ignore stale turns and deduplicate already-served turns, including across provider restarts via a seeded turn floor.
- **Hysteresis & symmetric two-tier dispersion**: `min_work_quantum_before_yield = 2` requires local execution work before a contended slot yields; surplus transfers occur when `local_idle_confirmed > local_ready_work`. A rotating `yield_cursor_` selects among local slots (preferring the highest `executions_since_claim`). Peer target selection uses pure local state in `slots_` and `transfer_peer_cursor_`: if any unfenced peer with `wanted_permits > 0` holds `0` locally observed owned slots in `slots_`, it is prioritized strictly by cyclic order from `transfer_peer_cursor_`; under contention (`!has_surplus`), all positive-demand peers are likewise selected strictly cyclically; only when `has_surplus` and every positive-demand peer already holds at least one locally observed slot is remaining surplus allocated by largest `wanted_permits` (tie-broken cyclically). `transfer_idle_slots_to_demands_durable` applies a batch atomically: rollback on append failure, and memory-aligned/no-broadcast behavior on sync-only failure.
- **Symmetric leaderless fencing**: `fence_failed_node` lets any alive peer propose strictly higher node-disjoint ballots and `slot_handoff_seq` for all slots owned by a failed peer; concurrent proposals are arbitrated solely by monotonic ballots and sink atomic `try_claim_slot` (no leader, no deterministic single taker). `mark_peer_fenced` purges demand state; `confirm_slot_claim` opens a claimed slot for local acquisition; `release_slot` always requires the full `PermitSlotLease` including `lease_id`.

---

## 5. Core Components & Interfaces

| Subsystem | Headers | Core Responsibilities |
| --- | --- | --- |
| Slab, crypto & verification | `types.hpp`, `crypto_crc.hpp`, `field_slab.hpp`, `outcome_verifier.hpp` | Node-disjoint ballots, endian-safe v2 6-record `FieldSlab`, self-contained `CRC32C`/`HMAC-SHA256`, independent per-key expected-outcome verifier (`A1` positive/negative controls) |
| Storage backends | `storage_backend.hpp` | Non-bypassable observer-guarded `InMemoryBackend`; `SlabFileBackend` (`Near`/`Far`, 32B `FSEL`, `O_EXCL`, `F_FULLFSYNC`/`fdatasync`, rollback, torn-tail vs. hard corruption, residual reabsorption `unlink`) |
| Causal & time state field | `state_field.hpp` | 3D task/revoke coordinates, lazy coalescing L1–L3 with bucket-scoped witnesses, dual-path barrier, cross-generation `known_seq` max, snapshot export, `pi_W` enforcement, TTL cursor retirement |
| Decentralized sync | `sync_protocol.hpp` | Transport-agnostic authenticated framing, replay windows, fragmentation/reassembly, compact `FrontierHeartbeat`/`SlabPullReq`/`RecoverySyncReq`, relay boot authority + WAL pull floors, chunked read-only recovery, persist-before-visible observer bootstrap, Mass-1 ownership, GC aggregation |
| Conserved permits & sink | `permit_field.hpp`, `sink_interface.hpp` | Deterministic partition, total-order flux, work-quantum hysteresis + cyclic dispersion, durable batch transfer, symmetric leaderless fence takeover; sink valid-node-ID check, `fence_bucket`, `try_claim_slot`, ticket-bound execute/reclaim, `advance_gc_watermark` |

---

## 6. Applicability Boundaries & Known Limitations

1. **Formal-verification boundary**: Tier 1 derivation is algebraic analysis; Tiers 2–3 (`TLC2` bounded exhaustive checking and `TLC2 -simulate`) live in the companion `causal-queue-field` repository with their own finite bounds and single-switch negative controls. There is **no machine-checked refinement proof** from those TLA+ models to this C++20 prototype; matching state-space statistics must not be claimed as strict state-graph isomorphism or edge-by-edge equivalence.
2. **Runtime measurement scope**: Tier 4 measurements come from single-host loopback runs on `macOS ARM64 (Apple Clang)` plus cross-platform compile/test checks on `Linux x86_64 (GCC 11.4)`. They do not establish cross-host WAN behavior, production SLAs, multi-hour soak stability, real hardware power-loss behavior, or resilience to clock jumps exceeding `clock_skew_seal_ms`.
3. **Linearizable downstream sink requirement**: mutually exclusive terminal outcomes require a linearizable sink enforcing per-bucket fencing, per-slot claiming, and in-flight protection (including arbitrating any transient local takeover-claim overlap window). The shipped `--mode sink` is a single-process TCP wrapper around `InMemoryLinearizableSink` for protocol validation, not a highly available persistent consensus store. In this reference sink, `settled_seq_` is retained per distinct historical entity, whereas the diagnostic `outcomes_` / FIFO ring is strictly `O(1)`-evicted on GC and bounded by `max_diagnostic_outcomes` (`0 = disabled`).
4. **Offline self-healing & local durability physical boundary**: temporary peer offline windows, packet loss, and TCP backpressure self-heal via monotonic `FieldSlab` absorption and pull/relay recovery without any cross-replica write quorum; local WAL fail-stop protects surviving peers from acting on unpersisted state. Only a single node crashing or losing local disk after appending locally and before peer propagation loses that unreplicated data; that physical boundary is disclosed, not hidden.
5. **State-cardinality costs & safe entity forgetting**: entity cursors and active-entity `known_seq` carriers remain entity-scoped $O(|E_{\text{active}}|)$ (orphan unassigned carriers for retired or unknown entities are rejected and swept); `CoalesceWatermarkRecord` witnesses are **bucket-scoped** $O(|K_{\text{active\_groups}}| \cdot |B_{\text{unpruned\_touched}}|)$ and reclaimed by `pi_W` once `confirmed_gc_watermark` passes `witness_due_bucket`. Safe entity forgetting (`close_entity` + TTL grace) relies on the contract that closed entity forks are never reused and subsequent mutations open a new entity/fork generation, combined with local horizon rejection; `close_entity` is a library-level primitive and the multi-process demo runner (`field_engine_node`) keeps `closed = false`. Core causal safety relies on `O(1)` sequential `settled_seq` per unclosed entity and monotonic bucket fencing; outcome history is a bounded diagnostic ring.
6. **Time & fault assumptions**: pure-UTC monotonic timestamps, bounded clock skew $|\Delta t| < \Delta_{\text{seal}}$ (default 250 ms), single-node fault budget, and no Byzantine nodes. No local-timezone/DST parsing, no arbitrary year-range presets.
7. **Explicit non-goals**: not a general-purpose message queue, log bus, distributed SQL/time-series database, geo-replicated strongly consistent store, or replacement for any existing middleware; no Web UI, protocol proxy, or scripting plugin runtime; no exactly-once external side-effect claim without a linearizable downstream sink.
