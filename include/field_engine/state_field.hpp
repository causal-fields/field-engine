#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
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

// Pure Field-Theory causal state field holding immediate streams, bounded-clock-skew
// delayed buckets, UTC monotonic periodic slots, lazy hot-key coalescing watermarks,
// monotone revokes, bucket ownership leases, and entity-scoped cursors.
//
// Bucket-scoped records (tasks, revokes, coalesce watermarks, assigned bucket leases)
// annihilate uniformly at <= confirmed_gc_watermark. Entity cursors are entity-scoped
// (+infinity) and retire strictly on post-close TTL expiry in prune_settled_buckets.
class StateField {
public:
    explicit StateField(StateFieldConfig config = {});

    // Monotone semilattice absorption of a FieldSlab from RAM, Disk, or Peer.
    [[nodiscard]] Status join_slab(const FieldSlab& slab);

    // Crash-recovery slab replay: absorbs slabs across lanes/segments in arbitrary order
    // while deferring max_active_entities capacity validation until finish_recovery_replay().
    [[nodiscard]] Status join_slab_for_recovery(const FieldSlab& slab);

    // Finalize crash-recovery replay: optionally retires expired closed cursors when
    // now_utc_ms > 0 and verifies final live (non-retirable) active entities <= max_active_entities.
    [[nodiscard]] Status finish_recovery_replay(UtcMs now_utc_ms = 0LL);

    // Submit a task into the state field (validates seq >= 1, bucket seal, and Immutable Step
    // Contract: one (entity_id, seq) binds to one immutable (due_bucket, coalescing_key)).
    [[nodiscard]] Status submit_task(const TaskRecord& task, UtcMs now_utc_ms);

    // Record a monotone revoke tombstone suppressing matching pending (entity_id, target_seq).
    [[nodiscard]] Status submit_revoke(const RevokeTombstoneRecord& revoke,
                                       std::optional<UtcMs> now_utc_ms = std::nullopt);

    // Mark an entity closed so its cursor can retire after retire_after_utc_ms once all
    // steps for that entity settle. Returns the updated EntityCursorRecord for replication.
    [[nodiscard]] Result<EntityCursorRecord> close_entity(EntityId entity_id, UtcMs now_utc_ms);

    // Materialize a deterministic UTC periodic slot without local-timezone/DST rules.
    [[nodiscard]] Result<TaskRecord> materialize_periodic_slot(const PeriodicScheduleSpec& spec,
                                                               UtcMs slot_utc_ms,
                                                               SeqNo assigned_seq) const;

    // Collect ready tasks whose bucket has passed bucket_end + clock_skew_seal_ms,
    // are not revoked or lazily superseded, and satisfy settled_seq == seq - 1.
    [[nodiscard]] std::vector<TaskRecord> collect_due_tasks(UtcMs now_utc_ms,
                                                            std::size_t max_items) const;

    // Filter-before-truncate variant with optional fair entity rotation.
    [[nodiscard]] std::vector<TaskRecord> collect_due_tasks_filtered(
        UtcMs now_utc_ms,
        std::size_t max_items,
        const std::function<bool(const TaskRecord&)>& accept,
        std::optional<EntityId> rotate_after_entity) const;
    [[nodiscard]] std::vector<TaskRecord> collect_due_tasks_filtered(
        UtcMs now_utc_ms,
        std::size_t max_items,
        const std::function<bool(const TaskRecord&)>& accept,
        EntityId rotate_after_entity = 0ULL) const;

    // Collect pending revocations (explicit cancel, explicit SupersededByCoalesce, or
    // lazily superseded tasks) whose predecessor barrier (settled_seq == target_seq - 1)
    // is satisfied, eligible to settle through SinkInterface::try_revoke.
    [[nodiscard]] std::vector<RevokeTombstoneRecord> collect_settleable_revokes(
        UtcMs now_utc_ms,
        std::size_t max_items) const;

    // Filter-before-truncate variant with optional fair entity rotation.
    [[nodiscard]] std::vector<RevokeTombstoneRecord> collect_settleable_revokes_filtered(
        UtcMs now_utc_ms,
        std::size_t max_items,
        const std::function<bool(const RevokeTombstoneRecord&)>& accept,
        std::optional<EntityId> rotate_after_entity) const;
    [[nodiscard]] std::vector<RevokeTombstoneRecord> collect_settleable_revokes_filtered(
        UtcMs now_utc_ms,
        std::size_t max_items,
        const std::function<bool(const RevokeTombstoneRecord&)>& accept,
        EntityId rotate_after_entity = 0ULL) const;

    // Settlement eligibility predicates reflecting lazy coalesce Rules L1-L3.
    [[nodiscard]] bool can_settle_execution(EntityId entity_id, SeqNo seq) const noexcept;
    [[nodiscard]] bool can_settle_revocation(EntityId entity_id, SeqNo seq) const noexcept;
    [[nodiscard]] bool has_viable_settlement_path(EntityId entity_id, SeqNo seq) const noexcept;
    [[nodiscard]] bool has_surviving_settlement_winner_above(EntityId entity_id,
                                                             SeqNo seq,
                                                             BucketId gc_watermark) const noexcept;

    // Advance the entity cursor ONLY after linearizable SinkInterface confirms Executed
    // or Revoked. Returns the updated EntityCursorRecord for FieldSlab persistence/replication.
    [[nodiscard]] Result<EntityCursorRecord> record_settlement(EntityId entity_id,
                                                               SeqNo seq,
                                                               UtcMs now_utc_ms);

    // Safe recovery pruning: prunes settled leases <= W, all coalesce watermarks <= W,
    // and closed entity cursors whose retire_after_utc_ms has elapsed with no unsettled steps.
    [[nodiscard]] std::size_t prune_settled_buckets(BucketId sink_confirmed_gc_watermark,
                                                    UtcMs now_utc_ms);

    // Smallest due_bucket among all locally unsettled tasks and revokes, or std::nullopt.
    [[nodiscard]] std::optional<BucketId> min_unsettled_bucket() const noexcept;

    // Lookup current absorbed ownership lease for bucket_id.
    [[nodiscard]] std::optional<OwnershipLeaseRecord> lease_for(BucketId bucket_id) const;

    // Export unsettled tasks, unsettled revokes, active coalesce watermarks, absorbed
    // bucket leases, active/closing cursors, and derived known_seq vector.
    [[nodiscard]] std::vector<TaskRecord> unsettled_tasks() const;
    [[nodiscard]] std::vector<RevokeTombstoneRecord> unsettled_revokes() const;
    [[nodiscard]] std::vector<CoalesceWatermarkRecord> active_coalesce_watermarks() const;
    [[nodiscard]] std::vector<OwnershipLeaseRecord> all_bucket_leases() const;
    [[nodiscard]] std::vector<EntityCursorRecord> active_cursors() const;
    [[nodiscard]] std::vector<EntityKnownSeq> known_seq_vector() const;

    // Export a self-contained FieldSlab snapshot. Requires is_valid_ballot_node_id(origin_node_id).
    [[nodiscard]] Result<FieldSlab> export_snapshot_slab(
        NodeId origin_node_id,
        HorizonLane lane,
        SlabSeq slab_seq,
        UtcMs created_utc_ms,
        std::optional<BucketId> min_bucket = std::nullopt,
        std::optional<BucketId> max_bucket = std::nullopt) const;

    [[nodiscard]] std::size_t active_entity_count() const noexcept;
    [[nodiscard]] std::size_t coalesce_watermark_count() const noexcept;
    [[nodiscard]] std::size_t known_seq_count() const noexcept;
    [[nodiscard]] BucketId bucket_for_utc_ms(UtcMs utc_ms) const noexcept;
    [[nodiscard]] bool is_bucket_sealed(BucketId bucket, UtcMs now_utc_ms) const noexcept;
    [[nodiscard]] BucketId sealed_bucket_for_utc_ms(UtcMs now_utc_ms) const noexcept;
    [[nodiscard]] BucketId local_write_seal_bucket() const noexcept;
    void advance_local_write_seal_bucket(BucketId bucket) noexcept;
    [[nodiscard]] BucketId confirmed_gc_watermark() const noexcept;
    void set_confirmed_gc_watermark(BucketId sink_confirmed_gc_watermark) noexcept;
    // Sync confirmed_gc_watermark_ monotonically and uniformly annihilate all bucket-scoped
    // records (tasks, revokes, coalesce watermarks, assigned bucket leases) at or below W.
    // Entity cursors are entity-scoped (+infinity) and never stripped here.
    void enforce_gc_watermark(BucketId sink_confirmed_gc_watermark);
    [[nodiscard]] std::vector<EntitySeqKey> lookup_task_id(TaskId task_id) const;

private:
    [[nodiscard]] Status join_slab_impl(const FieldSlab& slab, bool defer_capacity_check);
    [[nodiscard]] bool has_step_conflict_in_other_bucket(
        EntityId entity_id,
        SeqNo seq,
        BucketId due_bucket,
        bool ignore_superseded_revokes = false) const noexcept;
    [[nodiscard]] bool has_step_coalescing_key_conflict(
        EntityId entity_id,
        SeqNo seq,
        CoalescingKey coalescing_key) const noexcept;
    [[nodiscard]] std::optional<NonPermanentEntryView> best_non_permanent_entry(
        EntityId entity_id,
        SeqNo seq) const noexcept;
    [[nodiscard]] std::optional<NonPermanentEntryView> undominated_non_permanent_winner(
        EntityId entity_id,
        SeqNo seq) const noexcept;
    [[nodiscard]] bool has_permanent_revoke_for_step(EntityId entity_id, SeqNo seq) const noexcept;
    [[nodiscard]] bool is_lazily_superseded_by_watermark(const TaskRecord& task) const noexcept;
    [[nodiscard]] bool has_coalesce_watermark_witness(
        const RevokeTombstoneRecord& revoke) const noexcept;
    [[nodiscard]] bool has_same_seq_watermark(EntityId entity_id, SeqNo seq) const noexcept;
    [[nodiscard]] bool has_higher_same_seq_watermark(EntityId entity_id,
                                                     SeqNo seq,
                                                     uint64_t entry_coalesce_version,
                                                     TaskId entry_task_id) const noexcept;
    void insert_pending_task(const StepBucketKey& key, TaskRecord task);
    void erase_pending_task(const StepBucketKey& key);
    void insert_revoke(const StepBucketKey& key, RevokeTombstoneRecord revoke);
    void erase_revoke(const StepBucketKey& key);
    void erase_step_all_buckets(EntityId entity_id, SeqNo seq);
    void insert_coalesce_watermark(const CoalesceWatermarkRecord& wm);
    void erase_coalesce_watermark_key(EntityId entity_id, CoalescingKey coalescing_key);
    [[nodiscard]] bool is_active_entity(EntityId entity_id) const noexcept;
    [[nodiscard]] std::size_t count_distinct_active_entities() const noexcept;
    [[nodiscard]] SeqNo effective_settled_seq(EntityId entity_id) const noexcept;
    [[nodiscard]] std::unordered_map<EntityId, SeqNo> derive_known_seq_map() const;

    StateFieldConfig config_{};
    BucketId confirmed_gc_watermark_{0U};
    BucketId local_write_seal_bucket_{0U};
    std::unordered_map<EntityId, EntityCursorRecord> cursors_{};
    std::unordered_map<EntityId, SeqNo> carrier_known_seq_{};
    std::unordered_map<BucketId, OwnershipLeaseRecord> bucket_leases_{};
    std::unordered_map<StepBucketKey, TaskRecord, StepBucketKeyHash> pending_tasks_{};
    std::unordered_map<StepBucketKey, RevokeTombstoneRecord, StepBucketKeyHash> revokes_{};
    std::unordered_map<EntitySeqKey, std::vector<BucketId>, EntitySeqKeyHash>
        task_buckets_by_step_{};
    std::unordered_map<EntitySeqKey, std::vector<BucketId>, EntitySeqKeyHash>
        revoke_buckets_by_step_{};
    std::unordered_map<EntityId, std::unordered_set<SeqNo>> active_steps_by_entity_{};
    std::unordered_map<TaskId, std::unordered_set<StepBucketKey, StepBucketKeyHash>>
        task_id_index_{};
    std::unordered_map<CoalesceGroupKey,
                       std::map<BucketId, CoalesceWatermarkRecord>,
                       CoalesceGroupKeyHash>
        coalesce_watermarks_{};
    std::unordered_map<EntityId, std::vector<CoalescingKey>> watermark_keys_by_entity_{};
};

}  // namespace field_engine
