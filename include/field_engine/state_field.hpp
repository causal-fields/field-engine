#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

// Pure UTC periodic schedule definition (explicit DST-free UTC integer steps).
// Slot identity maps reproducibly to "sched:<job_id>:<utc_slot_ts>".
struct PeriodicScheduleSpec {
    std::string job_id{};
    EntityId entity_id{0};
    CoalescingKey coalescing_key{0};
    int64_t interval_ms{0};
    DateRangeBound date_bound{};
    int64_t task_ttl_ms{0};  // Derives hard_deadline_utc_ms = slot_utc_ms + task_ttl_ms when > 0
    std::vector<uint8_t> payload{};
};

struct StateFieldConfig {
    int64_t bucket_width_ms{1000LL};
    int64_t clock_skew_seal_ms{kDefaultClockSkewSealMs};
    int64_t max_horizon_ms{kDefaultMaxHorizonMs};
    UtcMs min_valid_utc_ms{kDefaultMinValidUtcMs};
    UtcMs max_valid_utc_ms{kDefaultMaxValidUtcMs};
    int64_t entity_cursor_retire_ttl_ms{3600000LL};  // 1 hour post-close retirement grace
    std::size_t max_active_entities{1000000U};
};

// Reproducible UTC periodic slot key builder: "sched:<job_id>:<utc_slot_ts>".
[[nodiscard]] std::string format_periodic_slot_key(const std::string& job_id, UtcMs utc_slot_ts);
[[nodiscard]] TaskId derive_periodic_task_id(const std::string& job_id, UtcMs utc_slot_ts) noexcept;

// Causal state field holding immediate streams, bounded-clock-skew delayed buckets,
// UTC periodic slots, active-window hot-key coalescing, monotone revokes, and
// O(|E_active|) bounded entity cursors.
class StateField {
public:
    explicit StateField(StateFieldConfig config = {});

    // Monotone semilattice absorption of a FieldSlab from RAM, Disk, or Peer.
    [[nodiscard]] Status join_slab(const FieldSlab& slab);

    // Ingress validation against hard UTC time/date bounds & max_horizon_ms,
    // plus active-window hot-key coalescing by (entity_id, coalescing_key).
    [[nodiscard]] Status submit_task(const TaskRecord& task, UtcMs now_utc_ms);

    // Record a monotone revoke tombstone suppressing matching pending tasks.
    [[nodiscard]] Status submit_revoke(const RevokeTombstoneRecord& revoke);

    // Mark an entity closed so its cursor can retire after retire_after_utc_ms
    // once all in-flight tasks for that entity have settled.
    [[nodiscard]] Status close_entity(EntityId entity_id, UtcMs now_utc_ms);

    // Materialize a UTC periodic slot inside date_bound without local-timezone/DST rules.
    [[nodiscard]] Result<TaskRecord> materialize_periodic_slot(const PeriodicScheduleSpec& spec,
                                                               UtcMs slot_utc_ms,
                                                               SeqNo assigned_seq) const;

    // Collect ready tasks whose bucket has passed bucket_end + clock_skew_seal_ms,
    // are not revoked, have not crossed hard_deadline_utc_ms, and satisfy the
    // causal predecessor barrier (settled_seq == seq - 1).
    [[nodiscard]] std::vector<TaskRecord> collect_due_tasks(UtcMs now_utc_ms,
                                                            std::size_t max_items) const;

    // Collect tasks that have passed hard_deadline_utc_ms or carry a RevokeTombstone
    // and are eligible to settle revocation through the linearizable sink.
    [[nodiscard]] std::vector<RevokeTombstoneRecord> collect_settleable_revokes(
        UtcMs now_utc_ms,
        std::size_t max_items) const;

    // Causal predecessor barrier enforced symmetrically on BOTH execution AND revocation.
    [[nodiscard]] bool can_settle_execution(EntityId entity_id, SeqNo seq) const noexcept;
    [[nodiscard]] bool can_settle_revocation(EntityId entity_id, SeqNo seq) const noexcept;

    // Advance the entity cursor after linearizable sink confirms Executed or Revoked.
    [[nodiscard]] Status record_settlement(EntityId entity_id, SeqNo seq, UtcMs now_utc_ms);

    // Safe recovery pruning: only prunes buckets strictly <= sink-confirmed GC watermark.
    // Never prunes unsettled local records using an unrelated peer's local watermark.
    [[nodiscard]] std::size_t prune_settled_buckets(BucketId sink_confirmed_gc_watermark,
                                                    UtcMs now_utc_ms);

    // Full known_seq vector attached to fence handoffs to prevent cross-bucket GC deadlock.
    [[nodiscard]] std::vector<EntityKnownSeq> known_seq_vector() const;

    [[nodiscard]] std::size_t active_entity_count() const noexcept;
    [[nodiscard]] BucketId bucket_for_utc_ms(UtcMs utc_ms) const noexcept;

private:
    StateFieldConfig config_{};
    std::unordered_map<EntityId, EntityCursorRecord> cursors_{};
    std::unordered_map<EntityId, SeqNo> known_seq_{};
    std::unordered_map<TaskId, TaskRecord> pending_tasks_{};
    std::unordered_map<TaskId, RevokeTombstoneRecord> revokes_{};
};

}  // namespace field_engine
