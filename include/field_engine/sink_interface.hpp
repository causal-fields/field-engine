#pragma once

#include <functional>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <unordered_set>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

enum class TerminalOutcome : uint8_t {
    Pending = 0,
    Executed = 1,
    Revoked = 2,
};

// Fence token presented to the linearizable downstream sink on every terminal transition.
// Both owner_gen and permit_slot_gen encode strictly totally ordered node-disjoint ballots:
//   (round << 16) | owner_node_id, with 1 <= owner_node_id <= 0xFFFF (kInvalidNodeId = 0 rejected).
// The sink MUST enforce atomically:
//   0. is_valid_ballot_node_id(owner_node_id) (kInvalidNodeId = 0 is strictly rejected)
//   1. bucket_id > sink_gc_watermark
//   2. ballot_owner(owner_gen) == owner_node_id && owner_gen >= sink_bucket_gen[bucket_id]
//      (per-bucket fencing: single-bucket failover never rejects unrelated buckets)
//   3. On try_execute: ballot_owner(permit_slot_gen) == owner_node_id,
//      owner_node_id == slot.owner_node_id, permit_slot_gen == slot.slot_gen,
//      and slot is not busy with another in-flight task
//   4. Predecessor settled: sink_settled_seq[entity_id] >= seq - 1 (seq >= 1)
//   5. On try_revoke: target (entity_id, seq) is NOT currently in-flight (not in sink_active)
//      and is still Pending.
struct SinkFenceToken {
    NodeId owner_node_id{kInvalidNodeId};
    EpochGen owner_gen{0};
    BucketId bucket_id{0};
    SlotId permit_slot_id{0};
    SlotGen permit_slot_gen{0};
};

// Per-slot linearizable state tracked atomically by the downstream sink.
// Unclaimed slot sentinel is {owner_node_id = kInvalidNodeId (0), slot_gen = 0};
// because valid node IDs are in [1, 0xFFFF], any valid node's slot_gen is strictly non-zero
// and never collides with the unclaimed sentinel.
struct SinkSlotState {
    SlotId slot_id{0};
    NodeId owner_node_id{kInvalidNodeId};
    SlotGen slot_gen{0};
    std::optional<EntitySeqKey> in_flight_task{};
};

struct SinkSlotClaimResult {
    Status status{};
    NodeId observed_owner_node_id{kInvalidNodeId};
    SlotGen observed_slot_gen{0};
    bool slot_busy_in_flight{false};
};

struct SinkArbitrationResult {
    Status status{};
    TerminalOutcome terminal_outcome{TerminalOutcome::Pending};
    EpochGen observed_bucket_gen{0};
    BucketId observed_sink_gc_watermark{0};
    SlotGen observed_slot_gen{0};
    SeqNo observed_settled_seq{0};
};

// Linearizable downstream sink contract responsible for:
//   - Mutually exclusive terminal arbitration (Executed vs Revoked) indexed by (EntityId, SeqNo)
//   - Per-bucket ownership generation fencing (sink_bucket_gen[bucket_id], reclaimed <= gc_watermark)
//   - Per-slot atomic ownership/lease tracking and takeover confirmation (try_claim_slot)
//   - In-flight execution protection against concurrent revocation (m not in sink_active)
//   - Authoritative contiguous GC watermark tracking
class SinkInterface {
public:
    virtual ~SinkInterface() = default;

    // Atomically claim or take over ownership of a single permit slot at new_slot_gen.
    // Must enforce is_valid_ballot_node_id(new_owner) (1 <= new_owner <= 0xFFFF;
    // kInvalidNodeId = 0 rejected with StatusCode::InvalidArgument),
    // ballot_owner(new_slot_gen) == new_owner, and new_slot_gen > slot.slot_gen
    // (or idempotent repeat of the same owner and gen). If this specific slot currently
    // has an active in-flight execution/lease, returns StatusCode::InFlightConflict so the
    // caller waits ONLY for this affected slot — NEVER a global drain.
    [[nodiscard]] virtual SinkSlotClaimResult try_claim_slot(SlotId slot_id,
                                                             SlotGen new_slot_gen,
                                                             NodeId new_owner) = 0;

    // Conditionally transition a pending (entity_id, seq) task to Executed iff:
    //   - bucket_id == task.due_bucket && bucket_id > sink_gc_watermark
    //   - ballot_owner(owner_gen) == owner_node_id && owner_gen >= sink_bucket_gen[bucket_id]
    //   - owner_node_id matches both the slot's claimed owner and ballot_owner(permit_slot_gen)
    //   - permit_slot_gen == slot.slot_gen && slot has no other in_flight_task
    //   - predecessor settled (sink_settled_seq[entity_id] >= task.seq - 1, task.seq >= 1)
    //   - target (entity_id, seq) is still Pending
    [[nodiscard]] virtual SinkArbitrationResult try_execute(const TaskRecord& task,
                                                            const SinkFenceToken& fence,
                                                            UtcMs now_utc_ms) = 0;

    // Conditionally transition a pending (entity_id, target_seq) task to Revoked iff:
    //   - bucket_id == revoke.target_due_bucket && bucket_id > sink_gc_watermark
    //   - ballot_owner(owner_gen) == owner_node_id && owner_gen >= sink_bucket_gen[bucket_id]
    //   - predecessor settled (sink_settled_seq[entity_id] >= revoke.target_seq - 1, target_seq >= 1)
    //   - target (entity_id, target_seq) is NOT currently executing (not in sink_active)
    //   - target is still Pending
    [[nodiscard]] virtual SinkArbitrationResult try_revoke(const RevokeTombstoneRecord& revoke,
                                                           const SinkFenceToken& fence,
                                                           UtcMs now_utc_ms) = 0;

    // Monotonically install a higher bucket ownership generation fence in the sink
    // BEFORE confirming peer fencing or starting takeover execution, so any stale
    // owner is immediately fenced even on empty or idle buckets.
    [[nodiscard]] virtual Status fence_bucket(BucketId bucket_id,
                                              EpochGen new_owner_gen) = 0;

    // Monotonically advance the authoritative sink GC watermark, reclaiming
    // per-bucket generation entries for all bucket_id <= new_watermark.
    [[nodiscard]] virtual Status advance_gc_watermark(BucketId new_watermark,
                                                      EpochGen owner_gen) = 0;

    // Query per-bucket ownership generation, authoritative GC watermark, and per-slot state
    // for safe recovery pruning and Cold-Start Observer Guard bootstrap.
    [[nodiscard]] virtual Result<EpochGen> query_bucket_gen(BucketId bucket_id) const = 0;
    [[nodiscard]] virtual Result<BucketId> query_gc_watermark() const = 0;
    [[nodiscard]] virtual Result<SinkSlotState> query_slot_state(SlotId slot_id) const = 0;
};

// Thread-safe in-memory linearizable sink reference implementation enforcing:
//   - Valid node-disjoint ballot IDs (rejecting kInvalidNodeId = 0 and > 0xFFFF)
//   - Per-bucket fencing generations (reclaimed <= sink_gc_watermark)
//   - Per-slot atomic ownership claims with single-slot InFlightConflict isolation
//   - In-flight execution protection against concurrent revocation (m not in sink_active)
//   - Causal predecessor barrier (settled_seq >= seq - 1) and mutually exclusive terminal outcomes
class InMemoryLinearizableSink final : public SinkInterface {
public:
    using InFlightHook = std::function<void(const TaskRecord&, const SinkFenceToken&)>;

    InMemoryLinearizableSink() = default;
    ~InMemoryLinearizableSink() override = default;

    InMemoryLinearizableSink(const InMemoryLinearizableSink&) = delete;
    InMemoryLinearizableSink& operator=(const InMemoryLinearizableSink&) = delete;

    // Optional hook invoked while a task is registered in sink_active and on its slot,
    // with the internal mutex released, allowing concurrency and in-flight race tests.
    void set_in_flight_hook(InFlightHook hook);

    // Split in-flight execution helpers for deterministic single-threaded race verification.
    [[nodiscard]] SinkArbitrationResult begin_execute(const TaskRecord& task,
                                                      const SinkFenceToken& fence,
                                                      UtcMs now_utc_ms);
    [[nodiscard]] SinkArbitrationResult complete_execute(const TaskRecord& task,
                                                         const SinkFenceToken& fence);

    [[nodiscard]] SinkSlotClaimResult try_claim_slot(SlotId slot_id,
                                                     SlotGen new_slot_gen,
                                                     NodeId new_owner) override;
    [[nodiscard]] SinkArbitrationResult try_execute(const TaskRecord& task,
                                                    const SinkFenceToken& fence,
                                                    UtcMs now_utc_ms) override;
    [[nodiscard]] SinkArbitrationResult try_revoke(const RevokeTombstoneRecord& revoke,
                                                   const SinkFenceToken& fence,
                                                   UtcMs now_utc_ms) override;
    [[nodiscard]] Status fence_bucket(BucketId bucket_id,
                                      EpochGen new_owner_gen) override;
    [[nodiscard]] Status advance_gc_watermark(BucketId new_watermark,
                                              EpochGen owner_gen) override;
    [[nodiscard]] Result<EpochGen> query_bucket_gen(BucketId bucket_id) const override;
    [[nodiscard]] Result<BucketId> query_gc_watermark() const override;
    [[nodiscard]] Result<SinkSlotState> query_slot_state(SlotId slot_id) const override;

    [[nodiscard]] TerminalOutcome query_outcome(EntityId entity_id, SeqNo seq) const;
    [[nodiscard]] SeqNo query_settled_seq(EntityId entity_id) const;

private:
    void rollback_in_flight(const EntitySeqKey& key, SlotId slot_id) noexcept;

    mutable std::mutex mutex_{};
    BucketId sink_gc_watermark_{0U};
    std::unordered_map<BucketId, EpochGen> sink_bucket_gen_{};
    std::unordered_map<SlotId, SinkSlotState> slots_{};
    std::unordered_map<EntitySeqKey, TerminalOutcome, EntitySeqKeyHash> outcomes_{};
    std::unordered_set<EntitySeqKey, EntitySeqKeyHash> sink_active_{};
    std::unordered_map<EntitySeqKey, BucketId, EntitySeqKeyHash> active_task_bucket_{};
    std::unordered_map<BucketId, std::size_t> bucket_in_flight_count_{};
    std::unordered_map<EntityId, SeqNo> settled_seq_{};
    InFlightHook in_flight_hook_{};
};

}  // namespace field_engine
