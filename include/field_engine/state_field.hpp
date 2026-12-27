#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

// Pure UTC monotonic periodic schedule definition (explicit DST-free UTC integer steps).
// Slot identity maps reproducibly to "sched:<job_id>:<utc_slot_ts>".
struct PeriodicScheduleSpec {
    std::string job_id{};
    EntityId entity_id{0};
    CoalescingKey coalescing_key{0};
    int64_t interval_ms{0};
    std::vector<uint8_t> payload{};
};

struct StateFieldConfig {
    int64_t bucket_width_ms{1000LL};
    int64_t clock_skew_seal_ms{kDefaultClockSkewSealMs};
    int64_t entity_cursor_retire_ttl_ms{3600000LL};  // 1 hour post-close retirement grace
    std::size_t max_active_entities{1000000U};
};

// Reproducible UTC periodic slot key builder: "sched:<job_id>:<utc_slot_ts>".
[[nodiscard]] std::string format_periodic_slot_key(const std::string& job_id, UtcMs utc_slot_ts);
[[nodiscard]] TaskId derive_periodic_task_id(const std::string& job_id, UtcMs utc_slot_ts) noexcept;

// Causal state field holding immediate streams, bounded-clock-skew delayed buckets,
// UTC monotonic periodic slots, associative hot-key coalescing, monotone revokes,
// bucket ownership leases, and O(|E_active|) bounded entity cursors.
//
// Primary indexing: (EntityId, SeqNo) with TaskId as secondary index.
// Same-(EntityId, SeqNo) ties break deterministically by (due_bucket, coalesce_version, task_id) max.
//
// Associative hot-key coalescing invariants:
//   - Absorbing a TaskRecord with coalescing_key != 0 projects/updates the corresponding
//     CoalesceWatermarkRecord for (entity_id, coalescing_key) via lexicographic max of
//     (max_coalesce_version, max_seq, max_task_id).
//   - Absorbing a CoalesceWatermarkRecord directly merges via lexicographic max of
//     (max_coalesce_version, max_seq, max_task_id) and supersedes any lower-version
//     pending (entity_id, seq) under the same (entity_id, coalescing_key).
//   - Every auto-generated RevokeTombstoneRecord with RevokeReason::SupersededByCoalesce
//     MUST set deterministic revoked_at_utc_ms = 0 so two nodes independently coalescing
//     produce byte-identical semilattice join results.
//   - Active CoalesceWatermarkRecord entries are retired together with EntityCursorRecord
//     closure once retire_after_utc_ms elapses and all tasks for that entity have settled.
class StateField {
public:
    explicit StateField(StateFieldConfig config = {});

    // Monotone semilattice absorption of a FieldSlab from RAM, Disk, or Peer.
    // - TaskRecord with coalescing_key != 0 projects/updates CoalesceWatermarkRecord;
    // - CoalesceWatermarkRecord merges via lexicographic max of
    //   (max_coalesce_version, max_seq, max_task_id) and supersedes lower pending tasks
    //   with deterministic SupersededByCoalesce tombstones (revoked_at_utc_ms = 0);
    // - OwnershipLeaseRecord merges known_seq_vector component-wise via max()
    //   UNCONDITIONALLY across ALL generations while ownership takes max(epoch_gen).
    [[nodiscard]] Status join_slab(const FieldSlab& slab);

    // Crash-recovery slab replay: absorbs slabs across lanes/segments in arbitrary order
    // while deferring max_active_entities capacity validation until finish_recovery_replay().
    [[nodiscard]] Status join_slab_for_recovery(const FieldSlab& slab);

    // Finalize crash-recovery replay: optionally retires expired closed cursors when
    // now_utc_ms > 0 and verifies final live (non-retirable) active entities <= max_active_entities.
    [[nodiscard]] Status finish_recovery_replay(UtcMs now_utc_ms = 0LL);

    // Submit a task into the state field (validates seq >= 1 and applies
    // associative hot-key coalescing by (entity_id, coalescing_key)).
    [[nodiscard]] Status submit_task(const TaskRecord& task, UtcMs now_utc_ms);

    // Record a monotone revoke tombstone suppressing matching pending (entity_id, target_seq).
    [[nodiscard]] Status submit_revoke(const RevokeTombstoneRecord& revoke);

    // Mark an entity closed so its cursor and associated CoalesceWatermarkRecord entries
    // can retire together after retire_after_utc_ms once all tasks for that entity settle.
    // Returns the updated EntityCursorRecord so callers persist and replicate it in a FieldSlab.
    [[nodiscard]] Result<EntityCursorRecord> close_entity(EntityId entity_id, UtcMs now_utc_ms);

    // Materialize a deterministic UTC periodic slot without local-timezone/DST rules.
    [[nodiscard]] Result<TaskRecord> materialize_periodic_slot(const PeriodicScheduleSpec& spec,
                                                               UtcMs slot_utc_ms,
                                                               SeqNo assigned_seq) const;

    // Collect ready tasks whose bucket has passed bucket_end + clock_skew_seal_ms,
    // are not revoked/superseded, and satisfy the causal predecessor barrier
    // (settled_seq == seq - 1).
    [[nodiscard]] std::vector<TaskRecord> collect_due_tasks(UtcMs now_utc_ms,
                                                            std::size_t max_items) const;

    // Collect pending revocations (explicit cancel or SupersededByCoalesce) whose
    // causal predecessor barrier (settled_seq == target_seq - 1) is satisfied,
    // eligible to settle through SinkInterface::try_revoke.
    [[nodiscard]] std::vector<RevokeTombstoneRecord> collect_settleable_revokes(
        UtcMs now_utc_ms,
        std::size_t max_items) const;

    // Causal predecessor barrier enforced symmetrically on BOTH execution AND revocation.
    [[nodiscard]] bool can_settle_execution(EntityId entity_id, SeqNo seq) const noexcept;
    [[nodiscard]] bool can_settle_revocation(EntityId entity_id, SeqNo seq) const noexcept;

    // Advance the entity cursor ONLY after linearizable SinkInterface confirms Executed
    // or Revoked. Returns the updated EntityCursorRecord for FieldSlab persistence/replication.
    [[nodiscard]] Result<EntityCursorRecord> record_settlement(EntityId entity_id,
                                                               SeqNo seq,
                                                               UtcMs now_utc_ms);

    // Safe recovery pruning: only prunes buckets strictly <= sink-confirmed GC watermark.
    // Never prunes unsettled local records using an unrelated peer's local watermark.
    [[nodiscard]] std::size_t prune_settled_buckets(BucketId sink_confirmed_gc_watermark,
                                                    UtcMs now_utc_ms);

    // Smallest due_bucket among all locally unsettled tasks and revokes, or std::nullopt
    // when no local records remain unsettled. Used by SyncCoordinator for contiguous
    // global GC watermark advancement.
    [[nodiscard]] std::optional<BucketId> min_unsettled_bucket() const noexcept;

    // Lookup current absorbed ownership lease for bucket_id.
    [[nodiscard]] std::optional<OwnershipLeaseRecord> lease_for(BucketId bucket_id) const;

    // Export all unsettled pending tasks, unsettled revokes, active coalesce watermarks,
    // absorbed bucket leases, active/closing cursors, and known_seq vectors for
    // GC residue re-absorption, persistence, fence handoffs, and observer bootstrap.
    [[nodiscard]] std::vector<TaskRecord> unsettled_tasks() const;
    [[nodiscard]] std::vector<RevokeTombstoneRecord> unsettled_revokes() const;
    [[nodiscard]] std::vector<CoalesceWatermarkRecord> active_coalesce_watermarks() const;
    [[nodiscard]] std::vector<OwnershipLeaseRecord> all_bucket_leases() const;
    [[nodiscard]] std::vector<EntityCursorRecord> active_cursors() const;
    [[nodiscard]] std::vector<EntityKnownSeq> known_seq_vector() const;

    // Export a self-contained FieldSlab snapshot carrying unsettled tasks, unsettled
    // revokes, active coalesce watermarks, active/closing entity cursors, and absorbed
    // bucket leases for GC residue re-absorption, disk snapshot compaction, and
    // observer bootstrap. Requires is_valid_ballot_node_id(origin_node_id).
    // When [min_bucket, max_bucket] bounds are supplied (min_bucket <= max_bucket),
    // filters bucket-scoped task/revoke/lease records to that range while retaining
    // required cursors and active coalesce watermarks for live entities.
    [[nodiscard]] Result<FieldSlab> export_snapshot_slab(
        NodeId origin_node_id,
        HorizonLane lane,
        SlabSeq slab_seq,
        UtcMs created_utc_ms,
        std::optional<BucketId> min_bucket = std::nullopt,
        std::optional<BucketId> max_bucket = std::nullopt) const;

    [[nodiscard]] std::size_t active_entity_count() const noexcept;
    [[nodiscard]] BucketId bucket_for_utc_ms(UtcMs utc_ms) const noexcept;
    [[nodiscard]] BucketId confirmed_gc_watermark() const noexcept;
    void set_confirmed_gc_watermark(BucketId sink_confirmed_gc_watermark) noexcept;
    // Sync confirmed_gc_watermark_ monotonically and discard any pending tasks, revokes,
    // or assigned bucket leases at or below the floor (preserving cursors, known_seq_,
    // and projected coalesce watermarks).
    void enforce_gc_watermark(BucketId sink_confirmed_gc_watermark);
    [[nodiscard]] std::vector<EntitySeqKey> lookup_task_id(TaskId task_id) const;

private:
    [[nodiscard]] Status join_slab_impl(const FieldSlab& slab, bool defer_capacity_check);

    StateFieldConfig config_{};
    BucketId confirmed_gc_watermark_{0U};
    std::unordered_map<EntityId, EntityCursorRecord> cursors_{};
    std::unordered_map<EntityId, SeqNo> known_seq_{};
    std::unordered_map<BucketId, OwnershipLeaseRecord> bucket_leases_{};
    std::unordered_map<EntitySeqKey, TaskRecord, EntitySeqKeyHash> pending_tasks_{};
    std::unordered_map<EntitySeqKey, RevokeTombstoneRecord, EntitySeqKeyHash> revokes_{};
    std::unordered_map<TaskId, std::unordered_set<EntitySeqKey, EntitySeqKeyHash>> task_id_index_{};
    std::unordered_map<CoalesceGroupKey, CoalesceWatermarkRecord, CoalesceGroupKeyHash>
        coalesce_watermarks_{};
};

}  // namespace field_engine
