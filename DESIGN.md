**English** | [简体中文](docs/zh-CN/DESIGN.md)

# field-engine Architecture Specification (MVP v0.1)

> Current status: **MVP v0.1 core kernel & Red-Team Closure Hard-Fix Round 2 (`v0.1.0-alpha`, Stage 3 Hard-Fix Round 2)**. All core C++20 `.cpp` modules and 11 unit/property/concurrency/3-node E2E regression test suites have been verified in Release and `ASan`/`UBSan` modes on macOS `arm64` (Apple clang 21) and Linux `x86_64` (GCC 11.4) (11/11 pass, zero warnings). Multi-process fault benchmarks Bench 1–4 have not yet been implemented or executed in this specification snapshot, and no pre-filled benchmark numbers are included here.

## 1. System Positioning & Core Design Principles

`field-engine` is a C++20 prototype engine for decentralized causal task scheduling and conserved concurrency control. It uniformly models immediate causal streams, bounded-clock-skew delayed buckets, deterministic UTC periodic slots, and cross-channel conserved concurrency permits as monotonically mergeable field state (Field State), targeting engineering experiments that require minimal dependencies, clear crash-recovery paths, and an explicit boundary between "in-field convergence" and "mutually exclusive sink arbitration."

### Core Engineering Constraints

1. **Cross-platform with zero external dependencies**: All core code depends solely on the C++20 standard library and standard POSIX socket/file APIs, natively supporting both macOS (Apple clang 21, `arm64`, `F_FULLFSYNC`) and Linux (GCC 11.4+, `x86_64`, `fdatasync`). `CRC32C` and `HMAC-SHA256` use minimal self-contained C++20 implementations without OpenSSL, Boost, or any third-party library. Both `CMakeLists.txt` and a zero-dependency `Makefile` (supporting `make CXX=g++` / `clang++`) are provided.
2. **Single immutable state primitive**: In-memory snapshots, append-only disk segment files, and peer network synchronization share the exact same `FieldSlab` binary frame format, with all state absorption performed through the monotone join-semilattice operator $\sqcup$.
3. **Strictly totally ordered node-disjoint ballots**: `EpochGen` and `SlotGen` are uniformly encoded as `(round << 16) | owner_node_id`, with valid node IDs strictly restricted to `1 <= owner_node_id <= 0xFFFF` (`kInvalidNodeId = 0` is strictly reserved as the unclaimed/unassigned sentinel, eliminating any collision with an empty sink slot `{owner_node_id = 0, slot_gen = 0}` and ensuring every valid node generates a strictly non-zero ballot even at `round = 0`). Both configuration and sink layers must reject `kInvalidNodeId`. No two distinct valid nodes can ever produce equal generations in the same round, eliminating same-generation tie ambiguity.
4. **Explicit boundaries & honest layering**: Explicitly distinguishes in-field join-semilattice convergence (eventually consistent, out-of-order idempotent, commutative, associative) from downstream linearizable sink arbitration (per-bucket fencing, per-slot claiming, in-flight protection, and mutually exclusive terminal outcomes) without hiding preconditions.

---

## 2. Core Primitive: Unified Immutable `FieldSlab`

### 2.1 Binary Frame Layout

Each `FieldSlab` is an immutable, self-contained binary record block protected by dual-layer `CRC32C` checksums. Its magic uses the endian-independent literal byte sequence `{'F','S','L','B'}`, and all multi-byte integers are serialized in canonical little-endian order:

```text
+-------------------------------------------------------------------+
| FieldSlabHeader (fixed 64 bytes, standard-layout, zero padding)   |
|  [0..3]   uint8_t  magic[4]       = {'F','S','L','B'} (fixed)     |
|  [4..5]   uint16_t version        = 2 (v2: 60B tombstone & checks)|
|  [6..7]   uint16_t flags          = bit flags (reserved 0)        |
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
| `Task (1)` | Causal / delayed / periodic task intent | `entity_id`, `seq`, `task_id`, `coalescing_key`, `due_bucket`, `channel`, `coalesce_version`, `payload` | Primary key `(entity_id, seq)` (`task_id` is a one-to-many secondary index). Non-permanent entries first pass through monotone idempotent closure $\Phi_{\text{WM}}$, then take the unique $\max$ under strict total order `(coalesce_version, task_id, due_bucket, coalescing_key, is_superseded, channel, payload)`. When `coalescing_key != 0`, projects a `CoalesceWatermarkRecord`; superseded older sequence numbers deterministically convert into `RevokeTombstone(SupersededByCoalesce, revoked_at_utc_ms = 0)` retaining original `superseded_coalesce_version` / `superseded_coalescing_key`. |
| `RevokeTombstone (2)` | Monotone revocation tombstone (fixed 60B body) | `entity_id`, `target_seq`, `target_task_id`, `target_due_bucket`, `revoked_at_utc_ms`, `reason`, `superseded_coalesce_version`, `superseded_coalescing_key` | Permanent revocations (`ExplicitCancel` / `Unspecified`) strictly dominate non-permanent entries on the same `(entity_id, target_seq)` with zero field leakage; permanent revocations merge field-wise by $\max$ (`ExplicitCancel` dominates `Unspecified` and zeroes `superseded_*`). `SupersededByCoalesce` enforces `revoked_at_utc_ms = 0` and merges under the same total-order semilattice closure with `Task`, guaranteeing strict commutativity, associativity, and idempotency of `join_slabs`. Decode checks `record_count <= payload_bytes / kTlvPrefixBytes` to prevent malicious-header OOM. |
| `EntityCursor (3)` | Entity settled cursor & closure state | `entity_id`, `settled_seq`, `closed`, `closed_at_utc_ms`, `retire_after_utc_ms` | `settled_seq` takes $\max$, `closed` takes logical OR, `retire_after_utc_ms` takes $\max$. `record_settlement` and `close_entity` return the updated `EntityCursorRecord` for persistence and replication. |
| `OwnershipLease (4)` | Partition ownership lease & takeover vector | `bucket_id`, `owner_node_id`, `epoch_gen`, `known_seq_vector` | Ownership is decided by strictly totally ordered ballot `max(epoch_gen)` (`1 <= owner_node_id <= 0xFFFF`). `known_seq_vector` takes per-entity $\max$ **unconditionally across all generations** (a higher-generation lease never discards a higher `known_seq` from an older lease). |
| `PermitFlux (5)` | Conserved permit monotone flux ledger | `from_node_id`, `to_node_id`, `slot_id`, `slot_gen`, `slot_handoff_seq`, `local_permit_turn` | Per-slot lexicographical $\max$ by strictly totally ordered `(slot_gen, slot_handoff_seq)`. |
| `CoalesceWatermark (6)` | Per-entity hot-key coalescing monotone watermark | `entity_id`, `coalescing_key`, `max_coalesce_version`, `max_seq`, `max_task_id` | Keyed by `(entity_id, coalescing_key)`, taking lexicographical $\max$ by `(max_coalesce_version, max_seq, max_task_id)`. On direct absorption, supersedes lower-version pending `(entity_id, seq)` in the same group and emits a `SupersededByCoalesce` tombstone with `revoked_at_utc_ms = 0`, preserving strict associativity across crash recovery, GC reabsorption, and slab merging. |

### 2.3 Dual Storage Backend Switching (Zero Algorithm Changes)

Upper layers (`StateField`, `PermitField`, and `SyncCoordinator`) program solely against the abstract `StorageBackend` interface (`append_slab`, `flush_and_sync`, `list_sealed_segments`, `scan_segment`, `recover`, `reabsorb_and_unlink`, and `requires_cold_start_observer_guard`), supporting seamless switching between two backends:

1. **`InMemoryBackend` (Pure In-Memory Mode)**
   - Organizes recent `FieldSlab` instances into in-memory segments, pairable with peer replication for multi-node in-memory redundancy.
   - **Unbypassable Cold-Start Observer Guard**: No configuration toggle can bypass cold-start protection; `InMemoryBackend::requires_cold_start_observer_guard()` unconditionally returns `true`. A cold-restarting node is forced into `ColdStartObserver` state and must absorb **all 7 state components** verified by the cluster and sink via `complete_observer_bootstrap()` under $\sqcup$ before transitioning to `ActiveParticipant`:
     1. `unsettled_tasks` (all unsettled pending tasks);
     2. `unsettled_revokes` (all unsettled revocation tombstones);
     3. `active_coalesce_watermarks` (all active `CoalesceWatermarkRecord` entries);
     4. `known_seq_vector` (per-entity maximum known sequence vector);
     5. `active_cursors` (active and closing entity cursors);
     6. `bucket_leases` (bucket ownership lease table, injected simultaneously into `StateField` and `SyncCoordinator::bucket_leases_`);
     7. `permit_flux_ledger` (per-slot conserved permit flux ledger).
   - Monotonically restores `local_epoch_gen_` and `confirmed_gc_watermark_` at the same time. Initializing a brand-new empty cluster requires an explicit call to `bootstrap_initial_cluster()`, strictly isolated from the cold-restart rejoin path.

2. **`SlabFileBackend` (Dual-Horizon Append-Only Segment Mode)**
   - Partitions storage into exactly **2 coarse-grained horizon lanes**: `Near` (recent active buckets) and `Far` (far-future delayed buckets). Each lane consists exclusively of append-only segment files, internally tracking `active_segment_bytes_`, sealed segments `sealed_segments_`, and local durability flag `has_durable_state_`.
   - **Group-commit persistence**: Cross-platform single-batch flush abstraction—`fcntl(fd, F_FULLFSYNC)` on macOS, `fdatasync(fd)` on Linux—plus explicit `flush_and_sync()` as the durability barrier prior to network transmission.
   - **Active vs. sealed segment separation (`.active` / `.slab`), 32B `FSEL` seal footer & write rollback**: Active append segments are named `.active`. On seal rotation, a 32-byte authenticated seal footer `FSEL` (`magic="FSEL"`, `version=1`, `expected_slab_count`, `expected_data_bytes`, `reserved=0`, `footer_crc32c`) is appended, followed by `sync_file_fd` -> verify target `.slab` does not exist (`ENOENT`) -> atomic `rename` -> `sync_dir_fd`. Opening an existing directory pre-scans existing segments to advance `next_segment_id_` even before `recover()` is called, and creates new `.active` files with `O_CREAT|O_EXCL` to prevent overwriting existing data. Any `write_all_fd` failure (e.g., `EFBIG`/`ENOSPC`) immediately rolls back via `ftruncate(pre_write_bytes)` + `lseek` + `sync_file_fd` and marks the lane dirty/errored until recovery. On macOS with `use_full_fsync` enabled, `F_FULLFSYNC` failure returns an error directly without silent fallback. An empty slab with 0 records does not clear `requires_cold_start_observer_guard()`.
   - **Strict distinction between torn-tail frame and mid-segment corruption**:
     - **Torn-Tail Frame**: Permitted **only** at the tail of an unsealed `.active` segment file where an incomplete frame header/body has no valid bytes following it. During recovery, the file is truncated back to the last valid slab boundary before further appends are allowed, recording `torn_tail_bytes_truncated`.
     - **Mid-Segment Corruption**: Any sealed `.slab` segment (including 0-byte files, frame-boundary truncation missing the `FSEL` footer, slab-count/byte-length mismatch, or CRC mismatch) or any mid-segment magic error, out-of-bounds length, or `header_crc32c`/`payload_crc32c` failure must immediately return hard error `StatusCode::Corruption`; **silent skipping is strictly prohibited**.
   - **Arbitrary-order crash recovery & coordinator state injection path**:
     1. Call `SlabFileBackend::recover(on_slab)` to scan all validated complete `FieldSlab`s and replay-absorb them in any order via $\sqcup$ into `StateField::join_slab` and `PermitField::absorb_flux` (no redo/undo replay log needed);
     2. Query the linearizable sink for the authoritative `sink_confirmed_gc_watermark`;
     3. After construction, `SyncCoordinator` is **always** in `ColdStartObserver` state (never opened early even if `start_as_observer == false`). The disk-restart recovery path calls `SyncCoordinator::restore_recovered_state(state, permits, sink_confirmed_gc_watermark)`, strictly verifies non-empty local durable state (neither `sink_confirmed_gc_watermark > 0` nor default-initialized permit slots can bypass this), synchronously executes `state.enforce_gc_watermark(sink_confirmed_gc_watermark)` to prune old buckets, and injects leases and local generation before transitioning to `ActiveParticipant`.
   - **Crash-safe reabsorption & whole-file reclamation**: Upper layers inspect old segments via `list_sealed_segments()`, `scan_segment(segment_id)`, and `StateField::export_snapshot_slab(...)` to assemble an optional residual `FieldSlab` (preserving unsettled tasks, unsettled revokes, `CoalesceWatermarkRecord`, active cursors, bucket leases, and standalone `known_seq` carriers unbound to `kInvalidNodeId`), then invoke `reabsorb_and_unlink(segment_id, std::optional<FieldSlab>)` strictly in the following order (rejects unsealed segments; `unlink` is idempotent on `ENOENT`):
     1. If a residual slab exists, encode and append it to the new/active segment;
     2. Unconditionally run `flush_and_sync()` (macOS `F_FULLFSYNC` / Linux `fdatasync`) and `fsync(parent_dir_fd)`;
     3. Call `unlink(old_segment)` to remove the old segment file;
     4. Run `fsync(parent_dir_fd)` again to persist the directory entry deletion.

---

## 3. State Field & Scheduling Semantics

### 3.1 Three Native Time Channels (Pure-UTC Monotonic Semantics)

1. **Immediate Causal Stream (`ChannelKind::Immediate`)**: Enters the current active `Near` bucket (`due_bucket`) directly and advances along the `(entity_id, seq)` causal chain (`seq >= 1`, initial `settled_seq = 0`).
2. **Bounded-Clock-Skew Delayed Buckets (`ChannelKind::Delayed`)**: Explicitly relies on the cluster bounded clock-skew assumption $|\Delta t| < \Delta_{\text{seal}}$. Each delayed bucket becomes eligible to fire only after the local UTC clock passes the seal boundary `bucket_end_utc_ms + clock_skew_seal_ms`, preventing premature firing from missing same-bucket revocation tombstones due to inter-node clock skew.
3. **Deterministic UTC Monotonic Periodic Slots (`ChannelKind::PeriodicUtc`)**:
   - Supports only DST-free pure-UTC integer millisecond strides; slot idempotency identifiers deterministically map from the fixed format `sched:<job_id>:<utc_slot_ts>` to `task_id` and its corresponding `due_bucket`.
   - Strictly forbids reliance on local timezone rules or DST-jumping local wall clocks; introduces no arbitrary year ranges or hardcoded fixed-day presets in the protocol layer.

### 3.2 Associative Hot-Key Coalescing & Causal Deadlock Prevention

- Both `StateField` and `SinkInterface` use `(EntityId, SeqNo)` as the primary key (`TaskId` is a secondary index only). Concurrent writes on the same `(entity_id, seq)` break ties deterministically by lexicographical $\max$ on `(coalesce_version, task_id)`.
- For entities with hot-key coalescing enabled (`coalescing_key != 0`), the monotone watermark is carried inside `FieldSlab` as a first-class record `CoalesceWatermarkRecord` (`SlabRecordType::CoalesceWatermark = 6`) containing `{entity_id, coalescing_key, max_coalesce_version, max_seq, max_task_id}`:
  - Absorbing a `TaskRecord` with `coalescing_key != 0` automatically projects/updates its `CoalesceWatermarkRecord`. Directly absorbing a `CoalesceWatermarkRecord` takes lexicographical $\max$ by `(max_coalesce_version, max_seq, max_task_id)` and supersedes lower-version pending `(entity_id, old_seq)` records in the same group.
  - Every superseded older task deterministically transforms into `RevokeTombstoneRecord{reason = RevokeReason::SupersededByCoalesce, target_due_bucket = old_task.due_bucket, revoked_at_utc_ms = 0}` (forcing `revoked_at_utc_ms = 0` ensures independent merges on different nodes yield byte-identical join results).
  - **Why strict associativity $(A \sqcup B) \sqcup C = A \sqcup (B \sqcup C)$ holds**: Suppose slab $A$ holds lower-version task $T_1$ (`cv=1`), slab $B$ holds same-group higher-version task $T_2$ (`cv=2`), and slab $C$ holds an explicit `RevokeTombstone` for $T_2$. Without carrying `CoalesceWatermarkRecord` inside slabs, $(A \sqcup B) \sqcup C$ would first supersede $T_1$ with $T_2$ and then revoke $T_2$ (both revoked), whereas $A \sqcup (B \sqcup C)$ would revoke $T_2$ during $B \sqcup C$ and lose the `cv=2` watermark, leaving $T_1$ alive and violating associativity. Because `FieldSlab` explicitly carries and retains `CoalesceWatermarkRecord(cv=2)` (explicit revocation of $T_2$ never erases the watermark) and auto-supersede tombstones fix `revoked_at_utc_ms = 0`, $B \sqcup C$ retains the `cv=2` watermark intact, so $A \sqcup (B \sqcup C)$ and $(A \sqcup B) \sqcup C$ produce identical terminal states for every parenthesization.
  - Auto-superseded tombstones settle in causal order `seq - 1 -> seq` via `SinkInterface::try_revoke` under the dual-path causal predecessor barrier, advancing `settled_seq` and **eliminating causal cursor deadlocks that would occur if superseded records were directly deleted**.
  - Active `CoalesceWatermarkRecord` entries retire together with `EntityCursorRecord` once the entity is closed, all its tasks are settled, and the retention window has elapsed; they are exported by `StateField::export_snapshot_slab` and `active_coalesce_watermarks()` so crash recovery, GC residual reabsorption, and cold-start observer snapshots never lose coalescing watermarks.

### 3.3 Honest Layering: Semilattice Propagation vs. Linearizable Sink Arbitration

- **Field layer responsibility (join-semilattice)**: Task intents, revocation tombstones, entity cursors, ownership leases, permit flux, and hot-key coalescing watermarks converge monotonically across nodes under out-of-order, retried, idempotent $\sqcup$ operations.
- **Sink layer responsibility (linearizable mutual-exclusion arbitration)**: Mutually exclusive terminal outcomes between `Executed` and `Revoked` **cannot be achieved by a coordination-free join-semilattice alone** and require a downstream `SinkInterface` performing conditional atomic state transitions keyed by `(EntityId, SeqNo)`:
  - **Valid node ID gate**: All sink entry points (`try_claim_slot`, `try_execute`, `try_revoke`) enforce `is_valid_ballot_node_id(owner_node_id)` (`1 <= owner_node_id <= 0xFFFF`) and strictly reject `kInvalidNodeId = 0`, guaranteeing zero collision with the sink's unclaimed empty-slot sentinel `{owner_node_id = 0, slot_gen = 0}`.
  - **Per-bucket ownership fencing**: The sink tracks `sink_bucket_gen[bucket_id]` per bucket (reclaimed once `bucket_id <= sink_gc_watermark`), returns per-bucket `observed_bucket_gen`, and enforces `ballot_owner(owner_gen) == owner_node_id && owner_gen >= sink_bucket_gen[bucket_id]` alongside `bucket_id > sink_gc_watermark`. Takeover or rebalancing of one bucket never rejects normal executions in unrelated active buckets on peers.
  - **Per-slot atomic claiming & execution guard**: The sink atomically tracks `(owner_node_id, slot_gen, in_flight_task)` per permit slot. A new owner/taker must first call `try_claim_slot(slot_id, new_slot_gen, new_owner)`, returning `InFlightConflict` to wait only if that single slot currently has an in-flight execution/lease (never a global stop-the-world drain). `try_execute` strictly verifies that caller `owner_node_id` matches both the claimed slot's `owner_node_id` and `ballot_owner(permit_slot_gen)`, and that `permit_slot_gen == slot.slot_gen`.
  - **In-flight protection on revocation**: `try_revoke` must atomically verify:
    1. Predecessor is settled (`sink_settled_seq[entity_id] >= target_seq - 1`);
    2. Target `(entity_id, target_seq)` is **not in the active in-flight execution set** ($`m \notin \text{sink\_active}`$);
    3. Target is still in `Pending` state;
    4. `fence.bucket_id == revoke.target_due_bucket > sink_gc_watermark` and `owner_gen >= sink_bucket_gen[bucket_id]`.
  - **Cursor persistence closure**: Local `EntityCursor` may advance only upon confirmed `SinkInterface::try_execute` / `try_revoke` outcomes. `StateField::record_settlement` and `close_entity` return the updated `EntityCursorRecord`, which callers wrap in a `FieldSlab` for persistence and replication, preventing cursor regression and deadlock across buckets or crash recovery.

### 3.4 Dual-Path Causal Predecessor Barrier

Sequence numbers `seq` (1-based) under the same `entity_id` must strictly obey the causal predecessor barrier:

- **Execution path**: `seq` may trigger downstream execution only when `settled_seq(entity_id) == seq - 1`.
- **Revocation settlement path**: Even if a `RevokeTombstone` (explicit cancel or `SupersededByCoalesce`) has arrived for `seq`, advancing the entity cursor past an unsettled predecessor `seq - 1` is **likewise prohibited**, preventing out-of-order revocations from silently skipping an in-flight predecessor task.

### 3.5 Bounded Active Entity Cursor Lifecycle

Memory consumption of the entity cursor table scales strictly with the number of active entities at space complexity **$`O(|E_{\text{active}}|)`$** (never claimed as unconditional $`O(1)`$). Once upper layers explicitly close an entity (persisting and replicating `EntityCursor::closed = true`), its protection period `retire_after_utc_ms` has elapsed, and no unsettled records remain in active buckets for that entity, both the entity cursor entry and its associated `CoalesceWatermarkRecord` entries can be safely retired, keeping resident memory bounded by the active set.

---

## 4. Decentralized Multi-Node Sync & Ownership Handoff

### 4.1 Endian-Safe UDP Frames, Fragmentation/Reassembly & `sender_boot_id` Anti-Replay

- Every datagram carries a fixed 88-byte `UdpFrameHeader` (`standard-layout`, verified by `sizeof` and key field `offsetof` static assertions):

```text
+-------------------------------------------------------------------+
| UdpFrameHeader (fixed 88 bytes, zero implicit padding)            |
|  [0..3]   uint8_t  magic[4]          = {'F','E','U','1'}          |
|  [4..5]   uint16_t version           = 1                          |
|  [6]      uint8_t  kind              = UdpMessageKind             |
|  [7]      uint8_t  flags             = bit flags                  |
|  [8..11]  uint32_t sender_node_id    = sender node ID             |
|  [12..15] uint32_t payload_bytes     = fragment payload byte len  |
|  [16..23] uint64_t sender_boot_id    = monotonic restart boot ID  |
|  [24..31] uint64_t packet_seq        = monotonic seq within boot  |
|  [32..39] uint64_t sender_epoch_gen  = sender epoch ballot        |
|  [40..47] uint64_t slab_id           = unique slab transfer ID    |
|  [48..49] uint16_t frag_idx          = fragment index (0-based)   |
|  [50..51] uint16_t frag_count        = total fragments (>= 1)     |
|  [52..55] uint32_t total_payload_len = complete FieldSlab bytes   |
|  [56..87] uint8_t  hmac_sha256[32]   = self-contained HMAC-SHA256 |
+-------------------------------------------------------------------+
```

- **Exact HMAC coverage**: When computing and verifying `hmac_sha256`, bytes `[56..87]` (the `hmac_sha256` field itself) of the canonically serialized 88-byte header are zero-filled (`0x00 * 32`) and concatenated with the `payload_bytes` fragment payload as MAC input, verified via constant-time comparison.
- **`sender_boot_id` 1024-bit anti-replay window**: `ReplayWindowState` is updated only after `HMAC-SHA256` verification succeeds (also rejecting `local_boot_id == 0` and datagrams from a `Fenced` peer's stale boot generation):
  - If `sender_boot_id > peer_boot_id`: updates `peer_boot_id` and resets the 1024-bit sliding window, enabling safe peer restart/rejoin (promoting a `Fenced` peer back to `Alive` and clearing stale bounds);
  - If `sender_boot_id < peer_boot_id`: rejected as `ReplayDetected` (or `StaleGeneration` for same-boot packets from a `Fenced` peer);
  - If equal: applies a standard 1024-packet sliding bitmap (`uint64_t seen_words[16]`) to prevent replay while tolerating high concurrency and out-of-order fragment delivery.
- **MTU fragmentation & bounded reassembly table**: After a single `append_slab` + `flush_and_sync()`, `prepare_durable_outbound` splits the slab within safe MTU limits (default fragment payload $\le 1112$ bytes, total datagram $\le 1200$ bytes) into an authenticated datagram list `Result<std::vector<std::vector<uint8_t>>>`. The receiver's `FragmentReassemblyTable` enforces strict entry count, total byte, and timeout caps, caching only fragments that have already passed per-frame HMAC and anti-replay checks. Once all fragments arrive, `decode_slab()` verifies the complete `FieldSlab`'s dual `CRC32C` checksums before handing it to the state field.

### 4.2 Unbypassable Polymorphic `fsync`-before-send Persistence Redline

`SyncProtocolConfig` provides no switch to skip disk flushing. Any critical outbound state transmitted via `prepare_durable_outbound` (ownership handoff, permit transfer, fault fence takeover, or durable slab sync) unconditionally executes the polymorphic contract: **`storage.append_slab(slab)` -> `storage.flush_and_sync()` -> fragment, authenticate, and send**. Under `SlabFileBackend`, `F_FULLFSYNC`/`fdatasync` must complete before datagrams are returned; under `InMemoryBackend`, `flush_and_sync()` is a polymorphic no-op backed by the cold-start observer guard.

### 4.3 Mass-1 Ownership, `+2` Hysteresis Rebalancing & Lease Alignment

- Under the highest `epoch_gen` ballot, each active time bucket has exactly one logical owner carrying execution mass (Mass-1). Both `StateField` and `SyncCoordinator` maintain `bucket_leases_` tables and expose `lease_for(BucketId)`.
- During online operation, whenever a complete slab received via `receive_authenticated_slab_datagram` is absorbed by `StateField::join_slab`, `SyncCoordinator::absorb_slab_leases(slab)` is invoked synchronously to absorb inbound `OwnershipLeaseRecord` entries using the identical rule (`max(epoch_gen)` + unconditional cross-generation per-entity `max(known_seq_vector)`) and monotonically advance `local_epoch_gen_`, keeping `SyncCoordinator` and `StateField` lease views strictly aligned. The disk crash-recovery path injects recovered leases, local generation, and watermark via `SyncCoordinator::restore_recovered_state(state, sink_confirmed_gc_watermark)`.
- Load rebalancing triggers proactive handoff only when `source_load >= target_load + 2` (`kRebalanceHysteresisDelta = 2`), preventing ping-pong oscillation when two nodes differ in load by 1.

### 4.4 Suspect-Probe-Fence Takeover & Contiguous Global GC Watermark Gate

- **Failure detection & takeover (`Alive -> Suspect -> TakingOver -> Fenced`)**: Heartbeat timeout transitions a peer to `Suspect` and triggers direct/indirect verification probes (`ProbePing`/`ProbeAck`). Probe timeout transitions only to `TakingOver` (withholding GC advancement so the global watermark cannot advance before fencing is confirmed). Only after downstream sink per-bucket/per-slot fencing completes does an explicit `confirm_peer_fenced(peer_id)` transition the peer to `Fenced`. On takeover, after `can_advance_ballot()` verifies no overflow, affected active buckets (automatically skipping `bucket <= max(confirmed_gc_watermark_, state.confirmed_gc_watermark())`) receive strictly increasing ballots `next_ballot_above(cur.epoch_gen, local_node_id)` with each `OwnershipLeaseRecord` carrying the full active-entity `known_seq` vector.
- **Contiguous Global GC Gate**:
  - `StateField::min_unsettled_bucket()` returns the minimum `due_bucket` across all local unsettled tasks and unsettled revokes (`std::nullopt` when none remain). `bucket_for_utc_ms` uses 1-based numbering (`0..w-1 -> 1`; bucket $b$ covers $`[(b-1)w, bw)`$), eliminating any conflict between `bucket 0` and sentinels.
  - `SyncCoordinator::compute_contiguous_gc_watermark()` aggregates local state and `PeerUnsettledBoundReport{min_unsettled_bucket, peer_sealed_bucket}` from all non-`Fenced` members across static `cluster_members_` and dynamic `peers_`. It returns `std::nullopt` if the membership set is empty or any non-`Fenced` member has not reported, and is bounded above by the minimum of the local sealed bucket and all members' `peer_sealed_bucket`, forbidding skipping any unsettled bucket or crossing in-flight executions (`InMemoryLinearizableSink::advance_gc_watermark` likewise refuses to cross buckets containing in-flight executions and returns `StatusCode::InFlightConflict`).
- **Safe recovery pruning & GC floor**: When reconnecting or absorbing remote slabs, a node must **never** use an unrelated peer's local watermark to prune local unsettled records; local bucket reclamation follows only the linearizable sink's confirmed `sink_gc_watermark`. Once `confirmed_gc_watermark_` advances, `StateField` automatically rejects/ignores late tasks, revokes, and assigned bucket leases with `bucket <= confirmed_gc_watermark_` (while preserving standalone `kInvalidNodeId` `known_seq` carriers), preventing resurrection of pruned buckets. `prune_settled_buckets` also clears `known_seq_[eid]` upon entity retirement and enforces `max_active_entities` as a hard cap.

---

## 5. Shared Conserved Permit Field

### 5.1 Cross-Channel Conserved Pool & Deterministic Initial Partitioning

Immediate streams, delayed buckets, and UTC periodic slots share a single downstream concurrency permit pool whose total capacity is strictly conserved at `CMax`. `PermitFieldConfig::initial_member_nodes` sorts and deduplicates the initial member list and deterministically assigns `[0, CMax)` via `slot_id % members.size()` to a unique initial owner, guaranteeing strict conservation at `CMax` from startup (eliminating $N \times C_{\max}$ inflation).

### 5.2 Per-Slot Monotonic Handoff Sequence & Local Turn Stamp

- Inter-node permit transfers and takeovers synchronize via `PermitFluxRecord` carrying the strictly totally ordered ballot `slot_gen = (round << 16) | to_node_id` and per-slot globally monotonic `slot_handoff_seq` (strictly incremented by the current holder prior to `fsync`-before-send), merging by lexicographical $\max$ on `(slot_gen, slot_handoff_seq)`. This eliminates multi-peer cumulative-counter ambiguity while preserving out-of-order idempotency.
- Nodes attach a monotonically increasing `LocalPermitTurn` stamp when reporting permit demand; receivers act only on newer turns, preventing permit ping-pong livelock under fluctuating demand.

### 5.3 Per-Slot Generation Fencing & Deterministic Single Taker

- When node $f$ is declared failed via `Suspect-Probe-Fence`, `PermitField::select_takeover_owner(slot_id, alive_nodes)` deterministically selects a unique taker from the live ring for each slot owned by $f$, incrementing `slot_gen` and `slot_handoff_seq` solely for the reclaimed slots.
- The taker (and any recipient of a proactive handoff) must first call `SinkInterface::try_claim_slot(slot_id, new_slot_gen, new_owner)` to atomically claim the slot at the sink (waiting only if that single slot is in flight, **never triggering a global stop-the-world drain lock**; even under concurrent takeover triggers, atomic sink ballot verification prevents double permit issuance). Only after claim confirmation and `fsync`-before-send durable broadcast does `confirm_slot_claim()` open the slot for local execution acquisition.

---

## 6. MVP v0.1 Scope, Verification Benchmark Plan & Explicit Non-Goals

### 6.1 Four Core Subsystems of MVP v0.1

| Subsystem | Header Interfaces | Core Responsibilities |
| --- | --- | --- |
| Slab & Dual-Backend Storage | `types.hpp`, `crypto_crc.hpp`, `field_slab.hpp`, `storage_backend.hpp` | Node-disjoint ballot encoding (`1 <= owner_node_id <= 0xFFFF`, `kInvalidNodeId = 0` sentinel), endian-safe v2 6-record `FieldSlab` (including `CoalesceWatermarkRecord` and uniform `BucketId == 0` rejection), self-contained `CRC32C`/`HMAC-SHA256`, unbypassable observer-guarded `InMemoryBackend`, and `SlabFileBackend` (`Near`/`Far` dual segments + 32B `FSEL` authenticated seal footer + `O_EXCL` directory pre-scan + `F_FULLFSYNC`/`fdatasync` + directory `fsync` + torn-tail truncation / hard error on mid-segment and frame-boundary truncation corruption + residual reabsorption `unlink`) |
| Causal & Time State Field | `state_field.hpp` | `(EntityId, SeqNo)` primary index, immediate/delayed-bucket/UTC-periodic slots, slab-level associative hot-key coalescing (`CoalesceWatermarkRecord`, watermark-equivalent projection under GC pruning, and `SupersededByCoalesce` tombstones with `revoked_at_utc_ms = 0`), dual-path causal predecessor barrier, unconditional cross-generation `known_seq` merging, full state export (`unsettled_tasks`/`unsettled_revokes`/`active_coalesce_watermarks`/`export_snapshot_slab`), contiguous unsettled lower bound, synchronous `enforce_gc_watermark` pruning & retired entity lease cleanup |
| Decentralized Sync & Ownership | `sync_protocol.hpp` | Endian-safe 88B UDP frames, zero-filled HMAC authentication, `boot_id` anti-replay unified across UDP/reconnect/unsettled reports, MTU fragmentation & bounded reassembly table, unbypassable polymorphic `fsync`-before-send, atomic 7-component cold-start observer snapshot, disk crash-recovery injection (`restore_recovered_state` rejecting empty nodes and syncing GC watermark) & inbound slab lease alignment (`absorb_slab_leases`), Mass-1 ownership with `+2` hysteresis rebalancing, Suspect-Probe-Fence, and `peer_sealed_bucket > 0` contiguous global GC watermark gating |
| Conserved Permits & Sink Interface | `permit_field.hpp`, `sink_interface.hpp` | `initial_member_nodes` deterministic partitioning, `(slot_gen, slot_handoff_seq)` totally ordered flux, atomic `absorb_flux_batch`, `lease_id`-verified release, fenced-peer demand rejection & `LocalPermitTurn` decrement scheduling, deterministic live-ring single taker, sink valid-node-ID and `BucketId == 0` checks / `fence_bucket` proactive per-bucket fencing / per-slot claiming / exception-safe RAII rollback / in-flight revocation protection |

### 6.2 Four Multi-Process Fault-Verification Benchmarks (Status: Planned, Not Yet Executed in This Spec Snapshot)

> None of the 4 benchmarks below were implemented or executed at the time this specification snapshot was written; no measured data is pre-filled here.

1. **Bench 1 — `SIGKILL` Crash Recovery & `fsync`-before-send Consistency**: Inject random `SIGKILL` across multiple processes to verify `SlabFileBackend` torn-tail truncation vs. mid-segment corruption hard errors, directory-`fsync`-protected residual reabsorption `unlink`, arbitrary-order $\sqcup$ rebuild, and split-brain-free / double-execution-free `fsync`-before-send.
2. **Bench 2 — Network Partition & Single-Node Failure Per-Bucket / Per-Slot Fence Takeover**: Isolate a single node to trigger `Suspect-Probe-Fence`, verifying that only the dead node's slots are monotonically reclaimed via `try_claim_slot`, single-bucket takeover does not falsely reject unrelated active buckets, live nodes experience zero in-flight stalls, unconditional cross-generation `known_seq` merging holds, and contiguous global GC gating remains deadlock-free.
3. **Bench 3 — Conserved Permits & Associative Hot-Key Coalescing Under Hot-Key Bursts & Cross-Channel Congestion**: Apply mixed high-pressure writes across immediate streams, delayed buckets, and UTC periodic slots to verify downstream concurrency remains strictly $\le C_{\max}$, zero demand-oscillation livelock, automatic `SupersededByCoalesce` tombstone generation under out-of-order hot-key coalescing, and zero causal cursor deadlocks.
4. **Bench 4 — Bounded Clock-Skew Seal Boundary & In-Flight Execution/Revocation Race Arbitration**: Concurrently inject execution, explicit revocation, and coalescing-supersede revocation under $|\Delta t| < \Delta_{\text{seal}}$, verifying strict mutual exclusion between `Executed` and `Revoked`, in-flight execution protection on revocation ($`m \notin \text{sink\_active}`$), and zero out-of-order executions across the dual-path causal predecessor barrier.

### 6.3 Explicit Non-Goals

- Not positioned as a general-purpose message queue cluster, general log bus, distributed SQL/time-series database, or geo-replicated strongly consistent store.
- MVP v0.1 does not include a Web console, third-party protocol proxy layer, local-timezone/DST cron parser, or external scripting plugin runtime.
- Makes no end-to-end exactly-once external side-effect claims in environments lacking a downstream linearizable atomic conditional state transition capability.
- Makes no safety guarantees under unbounded clock drift exceeding $|\Delta t| < \Delta_{\text{seal}}$, simultaneous multi-node failures beyond budget, or Byzantine malicious nodes.
