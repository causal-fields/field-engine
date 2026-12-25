#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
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

// Monotone per-(entity_id, coalescing_key) watermark guaranteeing commutative,
// associative, idempotent hot-key coalescing without causal seq deadlocks.
// Whenever a higher (coalesce_version, task_id) supersedes an earlier (entity_id, seq),
// the superseded (entity_id, seq) is deterministically converted into a
// RevokeTombstoneRecord (RevokeReason::SupersededByCoalesce) and settled in
// seq-1 -> seq order through SinkInterface::try_revoke.
struct CoalesceWatermark {
    uint64_t max_coalesce_version{0};
    SeqNo max_seq{0};
    TaskId max_task_id{0};
};

// Reproducible UTC periodic slot key builder: "sched:<job_id>:<utc_slot_ts>".
[[nodiscard]] std::string format_periodic_slot_key(const std::string& job_id, UtcMs utc_slot_ts);
[[nodiscard]] TaskId derive_periodic_task_id(const std::string& job_id, UtcMs utc_slot_ts) noexcept;

// Causal state field holding immediate streams, bounded-clock-skew delayed buckets,
// UTC monotonic periodic slots, associative hot-key coalescing, monotone revokes,
// bucket ownership leases, and O(|E_active|) bounded entity cursors.
//
// Primary indexing: (EntityId, SeqNo) with TaskId as secondary index.
// Same-(EntityId, SeqNo) ties break deterministically by (coalesce_version, task_id) max.
class StateField {
public:
    explicit StateField(StateFieldConfig config = {});

    // Monotone semilattice absorption of a FieldSlab from RAM, Disk, or Peer.
    // OwnershipLeaseRecord merges known_seq_vector component-wise via max()
    // UNCONDITIONALLY across ALL generations while ownership takes max(epoch_gen).
    [[nodiscard]] Status join_slab(const FieldSlab& slab);

    // Submit a task into the state field (validates seq >= 1 and applies
    // associative hot-key coalescing by (entity_id, coalescing_key)).
    [[nodiscard]] Status submit_task(const TaskRecord& task, UtcMs now_utc_ms);

    // Record a monotone revoke tombstone suppressing matching pending (entity_id, target_seq).
    [[nodiscard]] Status submit_revoke(const RevokeTombstoneRecord& revoke);

    // Mark an entity closed so its cursor can retire after retire_after_utc_ms
    // once all in-flight tasks for that entity have settled.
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

    // Export all absorbed bucket leases, active/closing cursors, and known_seq vectors
    // for fence handoffs, persistence, and observer bootstrap.
    [[nodiscard]] std::vector<OwnershipLeaseRecord> all_bucket_leases() const;
    [[nodiscard]] std::vector<EntityCursorRecord> active_cursors() const;
    [[nodiscard]] std::vector<EntityKnownSeq> known_seq_vector() const;

    [[nodiscard]] std::size_t active_entity_count() const noexcept;
    [[nodiscard]] BucketId bucket_for_utc_ms(UtcMs utc_ms) const noexcept;

private:
    StateFieldConfig config_{};
    std::unordered_map<EntityId, EntityCursorRecord> cursors_{};
    std::unordered_map<EntityId, SeqNo> known_seq_{};
    std::unordered_map<BucketId, OwnershipLeaseRecord> bucket_leases_{};
    std::unordered_map<EntitySeqKey, TaskRecord, EntitySeqKeyHash> pending_tasks_{};
    std::unordered_map<EntitySeqKey, RevokeTombstoneRecord, EntitySeqKeyHash> revokes_{};
    std::unordered_map<TaskId, EntitySeqKey> task_id_index_{};
    std::unordered_map<CoalesceGroupKey, CoalesceWatermark, CoalesceGroupKeyHash>
        coalesce_watermarks_{};
};

}  // namespace field_engine
