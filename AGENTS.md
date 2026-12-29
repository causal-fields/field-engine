**English** | [简体中文](docs/zh-CN/AGENTS.md)

# Repository Engineering Rules & Constraints

This document governs all architectural designs, C++20 implementations, test scripts, multi-process benchmarks, and technical documentation within the `field-engine` repository.

## 1. Documentation Honesty & Claim Boundaries

- **No product-replacement claims**: Promotional comparisons, replacement claims, or sweeping extrapolations asserting that this engine "replaces any specific commercial/open-source message middleware, scheduling system, time-series database, or coordination service" are strictly prohibited. Documentation may only state the engine's actual data structures, protocol mechanisms, preconditions, measured scope, and known limitations.
- **Disciplined distributed-systems terminology**: Concept conflation is strictly prohibited, including but not limited to:
  - Never describe mutually exclusive terminal outcomes (`Executed` vs. `Revoked`), which require downstream linearizable arbitration, as "pure join-semilattice convergence";
  - Never abbreviate entity-cursor memory cost bounded by the active entity set ($`O(|E_{\text{active}}|)`$) as unconditional $O(1)$;
  - Never extrapolate single-host loopback or controlled multi-process benchmark results into geo-distributed production SLAs.
- **Explicit disclosure of preconditions and limitations**: All preconditions (linearizable downstream sink, bounded clock-skew window $|\Delta t| < \Delta_{\text{seal}}$, pure-UTC monotonic time base, storage durability and directory `fsync` ordering) and known degradation boundaries must be centrally and prominently documented in `DESIGN.md` and `README.md`.
- **Explicit marking of unexecuted items**: Any tests, Sanitizer checks, or multi-process benchmarks that have not yet been written or executed must be explicitly labeled as "planned / not yet executed". Pre-filling estimated numbers is strictly prohibited.

## 2. Domain-Agnostic Constraint

- All core code, protocol fields, header comments, test cases, and architecture documents must remain strictly domain-agnostic, consistently using generic distributed-systems terminology:
  - `entity_id`, `seq`, `task_id`, `coalescing_key`, `due_bucket`, `bucket_id`
  - `RevokeTombstone` (monotone revocation tombstone), `EntityCursor` (entity causal cursor), `FieldSlab` (immutable field slab)
  - `permit`, `permit_slot_id`, `slot_gen`, `slot_handoff_seq`, `LocalPermitTurn`
  - `utc_slot_ts`, `clock_skew_seal_ms`, `sender_boot_id`
  - `linearizable sink` (linearizable downstream arbitration sink)
- Tight coupling to specific vertical industries or transactional business workflows is strictly prohibited; all examples and benchmarks must be modeled using abstract entity causal sequences, discrete time-bucket scheduling, and conserved concurrency permits.

## 3. Evidence Tiers and Verify-Before-Write

- Strictly distinguish the following four verification tiers; never mix them or claim a higher tier than was achieved:
  1. Mathematical derivation and algebraic property analysis;
  2. Bounded exhaustive formal verification (e.g., bounded model checking with the official `TLC2`, such as the companion formal specifications in `causal-queue-field`);
  3. Bounded-depth sampling simulation (e.g., `TLC2 -simulate`);
  4. Prototype runtime measurement (C++20 unit/Sanitizer tests, single-host loopback, and multi-process real-fault benchmarks).
- Every state count, trace count, exit code, benchmark metric, test pass count, Sanitizer status, and digest hash must come from measurement records actually written to disk. Do not report results before verifying them, and do not fill in data by speculation.
- When two checkers agree on state-space statistics (total states, distinct states, and maximum depth all match), this must be stated truthfully as agreement of statistics. It **must not be claimed as strict state-graph isomorphism or edge-by-edge equivalence** unless a state-by-state/edge-by-edge graph isomorphism proof has actually been completed.
- When citing bounded model-checking results from companion formal specifications, state their finite bounds and preconditions explicitly; never claim a machine-checked refinement proof from those formal models to the C++20 prototype in this repository.

## 4. Anti-Drift & Anti-Regression Hard Constraints

### 4.1 Unified Immutable State Primitive (Unified `FieldSlab`)

- In-memory snapshots, append-only disk segment files, and peer network synchronization (transport-agnostic authenticated framing over UDP or TCP) must share the exact same immutable binary `FieldSlab` frame format, and all state absorption and crash recovery must execute through the same idempotent, commutative, associative monotone join operator $\sqcup$.
- **Architectural regression is strictly prohibited**: Never degenerate into fragmented state machines consisting of a separate WAL + separate cold time-bucket archiver + separate tombstone storage files + background full LSM/B-Tree compaction trees.
- Storage backends (`InMemoryBackend` and `SlabFileBackend`) must be interchangeable with zero changes to core algorithms. During recovery, torn-tail frames on active segments (truncated back to the last valid slab boundary) must be strictly distinguished from mid-segment checksum/length corruption (must return hard error `StatusCode::Corruption`; silent skipping is strictly prohibited).

### 4.2 No Centralization & No Global Stop-The-World Locks

- Never silently introduce a centralized master scheduler, global distributed lock table, single global generation lock, or cluster-wide Stop-The-World (STW) drain lock.
- Downstream sinks must enforce **per-bucket ownership fencing** (`sink_bucket_gen[bucket_id]`) and **per-slot atomic claiming** (`try_claim_slot(slot_id, new_slot_gen, new_owner)`), waiting only on in-flight execution/leases of the single affected slot; never trade correctness or availability for implementation convenience by globally draining or freezing in-flight tasks on live nodes.

### 4.3 Core Field Semantics Must Not Be Silently Weakened

Subsequent implementations and refactors must fully preserve the following native field semantics and must never silently strip them for local convenience:

- **Node-disjoint strictly totally ordered ballots**: `EpochGen` and `SlotGen` are uniformly encoded as `(round << 16) | owner_node_id`, completely eliminating same-generation ties.
- **Associative active-window hot-key coalescing**: Keyed primarily by `(EntityId, SeqNo)`, using bucket-scoped monotone `CoalesceWatermarkRecord` witnesses (`witness_due_bucket`) to derive superseded older sequence numbers lazily at read/projection time (L1–L3) and settle them in order through the sink as `SupersededByCoalesce`; eagerly mutating tasks into revocations during `join` or directly deleting older records (which causes order divergence or causal cursor deadlock) is strictly prohibited.
- **Monotone revocation & in-flight protection**: `RevokeTombstone` carries `target_due_bucket` and propagates inside `FieldSlab`; sink `try_revoke` must atomically verify that the predecessor is settled, the target is not executing in flight ($`m \notin \text{sink\_active}`$), the target is still pending, and per-bucket fencing holds.
- **Dual-path causal predecessor barrier & cursor export**: Both the execution path and the revocation-settlement path must verify that `seq - 1` is settled before advancing the entity cursor, and both cursor advancement and entity closure must return an `EntityCursorRecord` for durable persistence and replication.
- **Cross-channel conserved concurrency permits**: `initial_member_nodes` deterministically partitions `[0, CMax)`, preserving conservation and preventing livelock via `(slot_gen, slot_handoff_seq)` totally ordered flux, `LocalPermitTurn`, work-quantum hysteresis with cyclic dispersion, and symmetric leaderless fence takeover with downstream atomic per-slot claiming.
- **Unbypassable `fsync`-before-send persistence ordering**: Before transmitting ownership handoff, permit transfer, or fence takeover state over the network, state must unconditionally be persisted and synced via `StorageBackend::flush_and_sync()`. Segment reclamation must strictly follow: write new segment -> segment `fsync` -> directory `fsync` -> `unlink` old segment -> directory `fsync`. A local WAL append/fsync failure must fail-stop (exit non-zero) rather than continue with unpersisted state; no cross-replica write quorum may mask that physical boundary.
- **Unconditional cross-generation `known_seq` merging, contiguous global GC & safe recovery pruning**: Merging `OwnershipLeaseRecord` must take the unconditional per-entity $\max$ of `known_seq` across all generations; the global GC watermark may only advance contiguously across all non-fenced peers; recovery pruning must never use an unrelated peer's local watermark to prune local unsettled records.
- **Unbypassable cold-start observer protection**: A node cold-restarting without local durable state must enter observer mode first and absorb verified `known_seq`, active cursors, bucket leases, and the permit flux ledger before participating in writes; bootstrapping a brand-new empty cluster must go through the explicit `bootstrap_initial_cluster()` path.

### 4.4 Pure-UTC Monotonic Time & Bounded Clock-Skew Sealing

- All native delayed buckets (`due_bucket`) and periodic slots (`sched:<job_id>:<utc_slot_ts>`) must uniformly use DST-free pure-UTC integer millisecond timestamps (`int64_t`); dependence on local timezones or DST-jumping wall-clock parsing is strictly prohibited.
- Delayed-bucket triggering must strictly enforce the bounded clock-skew seal boundary (`bucket_end_utc_ms + clock_skew_seal_ms`); do not introduce out-of-scope arbitrary year ranges or hardcoded fixed-day presets in the protocol layer.

### 4.5 Hard-Fix Round Cap (Anti-Drift / Anti-Degradation)

- Consecutive hard-fix passes for the same defect, stage, or adversarial verification round must **not exceed 2 rounds**.
- If a clean, minimal-scope closure cannot be achieved within 2 hard-fix rounds, stop stacking patches immediately, faithfully record the minimal reproducible counterexample, root-cause hypothesis, or blocker, and freeze the current state; stacking ad-hoc patches across multiple rounds that degrade core invariants or architecture is strictly prohibited.

### 4.6 Zero External Dependencies & Cross-Platform Constraint

- The core engine is strictly restricted to the C++20 standard library and standard POSIX file/socket APIs, supporting both macOS (Apple clang 21, `arm64`, `F_FULLFSYNC`) and Linux (GCC 11.4+, `x86_64`, `fdatasync`).
- `CRC32C` and `HMAC-SHA256` use self-contained C++20 implementations; introducing OpenSSL, Boost, or other heavy third-party runtime dependencies is prohibited.

### 4.7 MVP v0.1 Scope Lock

- MVP v0.1 is strictly scoped to **4 core subsystems** (`field_slab` + `storage_backend`, `state_field`, `sync_protocol`, `permit_field` + `sink_interface`) and **4 multi-process fault-verification benchmarks**.
- Expanding v0.1 scope to introduce a Web UI, external protocol proxy layer, general SQL/time-series query engine, or dynamic script-plugin runtime is strictly prohibited.

## 5. Privacy & Release Security Redlines

- Before committing any code, build scripts, test logs, or documentation, run a full scan confirming zero matches for: personal local absolute paths, private email addresses or real names, internal company/project/host aliases, private IP addresses, any keys/tokens/credentials, and non-public private tool or platform names.
- All specifications and build instructions in the repository must remain 100% toolchain-agnostic, referencing only standard public tools (`cmake`, `make`, `clang++`, `g++`, `git`).

## 6. Pure Field-Theory Anti-Degeneration Redlines

Fixes, refactors, and extensions must never mask physical boundaries behind disguised coordination layers or weaken pure field-theory algebraic invariants. The following five classes of design are strictly prohibited:

1. **No leader election or deterministic single-takeover-owner selection**: Recovery and failure takeover must remain leaderless and symmetric, arbitrated exclusively by monotonic per-bucket sink fencing (`sink_bucket_gen[bucket_id]`), atomic per-slot claiming, and single-outcome idempotency; never introduce leader election, live-ring single-takeover-owner selection, or an implicit master coordinator.
2. **No storage-layer cross-replica write/persistence quorum gates**: Never insert cross-replica write quorum blocking gates on the local persistence or publication path; unreplicated single-node crash loss before gossip propagation is an explicit physical boundary and must be disclosed honestly rather than masked by quorum coordination.
3. **No unwired or unit-test-only protocol mechanisms**: Never retain dead write-token leases, unexercised write-generation fences, or unused wire protocol versions; every bounded-memory or lifecycle claim must be exercised and verified in multi-process runtime tests.
4. **No mixing entity-scoped monotonic state into bucket-scoped horizon projection (`pi_W`) or destructive join mutation**: Never force entity-scoped cursor state into bucket-scoped GC horizon projection (`pi_W`) via resident exception tables or Pareto skylines; never eagerly mutate tasks into revocation tombstones during `join`; never maintain $O(N^2)$ derived side-tables to paper over state divergence.
5. **No hiding physical boundaries behind coordinator patches or unbounded outcome history**: State-cardinality costs and physical fault boundaries must be disclosed directly rather than hidden behind unbounded history retention or implicit global coordinators. Core causal safety and single-outcome arbitration must rely solely on `O(1)` sequential `settled_seq` per unclosed entity and monotonic bucket fencing; outcome records are strictly bounded diagnostics and must never become an unbounded safety dependency.
