#include "field_engine/sink_interface.hpp"

#include <algorithm>
#include <utility>

namespace field_engine {

void InMemoryLinearizableSink::set_in_flight_hook(InFlightHook hook) {
    std::lock_guard<std::mutex> lock(mutex_);
    in_flight_hook_ = std::move(hook);
}

SinkSlotClaimResult InMemoryLinearizableSink::try_claim_slot(SlotId slot_id,
                                                             SlotGen new_slot_gen,
                                                             NodeId new_owner) {
    std::lock_guard<std::mutex> lock(mutex_);
    SinkSlotState& slot = slots_[slot_id];
    slot.slot_id = slot_id;

    if (!is_valid_ballot_node_id(new_owner) || ballot_owner(new_slot_gen) != new_owner) {
        return SinkSlotClaimResult{Status::Error(StatusCode::InvalidArgument),
                                   slot.owner_node_id,
                                   slot.slot_gen,
                                   slot.in_flight_task.has_value()};
    }

    if (new_slot_gen < slot.slot_gen) {
        return SinkSlotClaimResult{Status::Error(StatusCode::StaleGeneration),
                                   slot.owner_node_id,
                                   slot.slot_gen,
                                   slot.in_flight_task.has_value()};
    }

    if (new_slot_gen == slot.slot_gen && slot.owner_node_id == new_owner) {
        return SinkSlotClaimResult{Status::Ok(),
                                   slot.owner_node_id,
                                   slot.slot_gen,
                                   slot.in_flight_task.has_value()};
    }

    // Only block/reject when THIS specific slot currently has an active in-flight task.
    // Never freezes or touches unrelated slots.
    if (slot.in_flight_task.has_value()) {
        return SinkSlotClaimResult{Status::Error(StatusCode::InFlightConflict),
                                   slot.owner_node_id,
                                   slot.slot_gen,
                                   true};
    }

    slot.owner_node_id = new_owner;
    slot.slot_gen = new_slot_gen;
    return SinkSlotClaimResult{Status::Ok(), slot.owner_node_id, slot.slot_gen, false};
}

SinkArbitrationResult InMemoryLinearizableSink::begin_execute(const TaskRecord& task,
                                                              const SinkFenceToken& fence,
                                                              UtcMs now_utc_ms) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto settled_it = settled_seq_.find(task.entity_id);
    const SeqNo cur_settled = (settled_it == settled_seq_.end()) ? 0ULL : settled_it->second;
    const auto bgen_it = sink_bucket_gen_.find(fence.bucket_id);
    EpochGen observed_bgen = (bgen_it == sink_bucket_gen_.end()) ? 0ULL : bgen_it->second;
    const auto slot_it = slots_.find(fence.permit_slot_id);
    const SlotGen cur_sgen = (slot_it == slots_.end()) ? 0ULL : slot_it->second.slot_gen;

    auto make_result = [&](StatusCode code, TerminalOutcome outcome) {
        return SinkArbitrationResult{Status::Error(code), outcome, observed_bgen,
                                     sink_gc_watermark_,  cur_sgen, cur_settled};
    };

    if (!is_valid_ballot_node_id(fence.owner_node_id) ||
        ballot_owner(fence.owner_gen) != fence.owner_node_id ||
        ballot_owner(fence.permit_slot_gen) != fence.owner_node_id ||
        task.seq == 0ULL ||
        fence.bucket_id == 0ULL ||
        fence.bucket_id != task.due_bucket) {
        return make_result(StatusCode::InvalidArgument, TerminalOutcome::Pending);
    }

    if (fence.bucket_id <= sink_gc_watermark_) {
        return make_result(StatusCode::BelowGcWatermark, TerminalOutcome::Pending);
    }

    if (fence.owner_gen < observed_bgen) {
        return make_result(StatusCode::StaleGeneration, TerminalOutcome::Pending);
    }

    if (slot_it == slots_.end() ||
        slot_it->second.owner_node_id != fence.owner_node_id ||
        slot_it->second.slot_gen != fence.permit_slot_gen) {
        return make_result(StatusCode::SlotClaimConflict, TerminalOutcome::Pending);
    }

    // Fence checks passed: monotonically install the higher bucket fence BEFORE any
    // early return so stale owners are immediately fenced even on conflicts or retries.
    observed_bgen = std::max(observed_bgen, fence.owner_gen);
    sink_bucket_gen_[fence.bucket_id] = observed_bgen;

    if (slot_it->second.in_flight_task.has_value()) {
        return make_result(StatusCode::InFlightConflict, TerminalOutcome::Pending);
    }

    const EntitySeqKey key{task.entity_id, task.seq};
    if (const auto out_it = outcomes_.find(key); out_it != outcomes_.end()) {
        if (out_it->second.record.outcome == TerminalOutcome::Executed) {
            return make_result(StatusCode::AlreadySettled, TerminalOutcome::Executed);
        }
        if (out_it->second.record.outcome == TerminalOutcome::Revoked) {
            return make_result(StatusCode::ConflictRevoked, TerminalOutcome::Revoked);
        }
    }

    if (task.seq <= cur_settled) {
        return make_result(StatusCode::AlreadySettled, TerminalOutcome::Pending);
    }

    if (sink_active_.find(key) != sink_active_.end()) {
        return make_result(StatusCode::InFlightConflict, TerminalOutcome::Pending);
    }

    if (!is_bucket_sealed_at(task.due_bucket, now_utc_ms, config_.bucket_width_ms,
                             config_.clock_skew_seal_ms)) {
        return make_result(StatusCode::BucketNotMature, TerminalOutcome::Pending);
    }

    if (cur_settled != task.seq - 1ULL) {
        return make_result(StatusCode::PredecessorUnsettled, TerminalOutcome::Pending);
    }

    // Tickets are strictly positive and monotonic; 0 is reserved as "no ticket".
    if (next_ticket_id_ == 0ULL) {
        next_ticket_id_ = 1ULL;
    }
    const uint64_t ticket = next_ticket_id_++;
    slot_it->second.in_flight_task = key;
    sink_active_[key] = ActiveExecutionEntry{fence.bucket_id,        fence.owner_node_id,
                                             fence.owner_gen,        fence.permit_slot_id,
                                             fence.permit_slot_gen,  ticket,
                                             now_utc_ms};
    ++bucket_in_flight_count_[fence.bucket_id];
    max_concurrent_active_ = std::max(max_concurrent_active_, sink_active_.size());

    SinkArbitrationResult res{Status::Ok(),
                              TerminalOutcome::Pending,
                              observed_bgen,
                              sink_gc_watermark_,
                              slot_it->second.slot_gen,
                              cur_settled};
    res.execution_ticket = ticket;
    return res;
}

void InMemoryLinearizableSink::release_active_locked(const EntitySeqKey& key) noexcept {
    const auto act_it = sink_active_.find(key);
    if (act_it == sink_active_.end()) {
        return;
    }
    const ActiveExecutionEntry active = act_it->second;
    sink_active_.erase(act_it);
    if (const auto cnt_it = bucket_in_flight_count_.find(active.bucket_id);
        cnt_it != bucket_in_flight_count_.end()) {
        if (cnt_it->second <= 1U) {
            bucket_in_flight_count_.erase(cnt_it);
        } else {
            --cnt_it->second;
        }
    }
    if (const auto slot_it = slots_.find(active.permit_slot_id);
        slot_it != slots_.end() && slot_it->second.slot_gen == active.permit_slot_gen &&
        slot_it->second.in_flight_task.has_value() && *slot_it->second.in_flight_task == key) {
        slot_it->second.in_flight_task.reset();
    }
}

SinkArbitrationResult InMemoryLinearizableSink::complete_execute(const TaskRecord& task,
                                                                 const SinkFenceToken& fence) {
    return complete_execute(task, fence, 0LL);
}

SinkArbitrationResult InMemoryLinearizableSink::complete_execute(const TaskRecord& task,
                                                                 const SinkFenceToken& fence,
                                                                 UtcMs now_utc_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    const EntitySeqKey key{task.entity_id, task.seq};
    const auto settled_it = settled_seq_.find(task.entity_id);
    const SeqNo cur_settled = (settled_it == settled_seq_.end()) ? 0ULL : settled_it->second;
    const auto bgen_it = sink_bucket_gen_.find(fence.bucket_id);
    const EpochGen observed_bgen = (bgen_it == sink_bucket_gen_.end()) ? 0ULL : bgen_it->second;
    const auto slot_it = slots_.find(fence.permit_slot_id);
    const SlotGen cur_sgen = (slot_it == slots_.end()) ? 0ULL : slot_it->second.slot_gen;

    auto make_result = [&](StatusCode code) {
        return SinkArbitrationResult{Status::Error(code), TerminalOutcome::Pending, observed_bgen,
                                     sink_gc_watermark_,  cur_sgen,                 cur_settled};
    };

    const auto act_it = sink_active_.find(key);
    if (act_it == sink_active_.end()) {
        return make_result(StatusCode::InvalidArgument);
    }
    const ActiveExecutionEntry active = act_it->second;
    // Identity mismatch (wrong slot, owner, bucket or ticket): the caller does not hold
    // this registration, so nothing is released and the real holder is unaffected.
    if (active.permit_slot_id != fence.permit_slot_id ||
        active.owner_node_id != fence.owner_node_id || active.bucket_id != fence.bucket_id ||
        active.bucket_id != task.due_bucket ||
        fence.execution_ticket == 0ULL || fence.execution_ticket != active.ticket_id) {
        return make_result(StatusCode::InvalidArgument);
    }

    const bool slot_matches = slot_it != slots_.end() &&
                              slot_it->second.slot_gen == active.permit_slot_gen &&
                              slot_it->second.in_flight_task.has_value() &&
                              *slot_it->second.in_flight_task == key;
    if (active.owner_gen < observed_bgen || fence.owner_gen < observed_bgen ||
        fence.owner_gen != active.owner_gen || fence.permit_slot_gen != active.permit_slot_gen ||
        !slot_matches) {
        release_active_locked(key);
        return make_result(StatusCode::StaleGeneration);
    }

    release_active_locked(key);
    record_outcome_locked(
        key, OutcomeRecord{TerminalOutcome::Executed, active.bucket_id,
                           std::max(active.begun_at_utc_ms, now_utc_ms),
                           next_settle_order_++, RevokeReason::Unspecified});
    SeqNo& settled = settled_seq_[task.entity_id];
    settled = std::max(settled, task.seq);

    SinkArbitrationResult res{Status::Ok(),
                              TerminalOutcome::Executed,
                              observed_bgen,
                              sink_gc_watermark_,
                              slot_it->second.slot_gen,
                              settled};
    res.execution_ticket = active.ticket_id;
    return res;
}

Status InMemoryLinearizableSink::abort_execute(const TaskRecord& task,
                                               const SinkFenceToken& fence) {
    std::lock_guard<std::mutex> lock(mutex_);
    const EntitySeqKey key{task.entity_id, task.seq};
    const auto act_it = sink_active_.find(key);
    if (act_it == sink_active_.end() ||
        act_it->second.permit_slot_id != fence.permit_slot_id ||
        act_it->second.owner_node_id != fence.owner_node_id ||
        fence.execution_ticket == 0ULL ||
        fence.execution_ticket != act_it->second.ticket_id) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    release_active_locked(key);
    return Status::Ok();
}

void InMemoryLinearizableSink::rollback_in_flight(const EntitySeqKey& key,
                                                  SlotId slot_id,
                                                  uint64_t ticket) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (const auto act_it = sink_active_.find(key);
        ticket != 0ULL && act_it != sink_active_.end() &&
        act_it->second.permit_slot_id == slot_id && act_it->second.ticket_id == ticket) {
        release_active_locked(key);
    }
}

SinkArbitrationResult InMemoryLinearizableSink::try_execute(const TaskRecord& task,
                                                            const SinkFenceToken& fence,
                                                            UtcMs now_utc_ms) {
    const SinkArbitrationResult begin_res = begin_execute(task, fence, now_utc_ms);
    if (!begin_res.status.ok()) {
        return begin_res;
    }

    struct InFlightRollbackGuard {
        InMemoryLinearizableSink* sink;
        EntitySeqKey key;
        SlotId slot_id;
        uint64_t ticket;
        bool active{true};
        ~InFlightRollbackGuard() noexcept {
            if (active) {
                sink->rollback_in_flight(key, slot_id, ticket);
            }
        }
    };
    InFlightRollbackGuard guard{this, EntitySeqKey{task.entity_id, task.seq}, fence.permit_slot_id,
                                begin_res.execution_ticket};

    SinkFenceToken ticketed = fence;
    ticketed.execution_ticket = begin_res.execution_ticket;

    InFlightHook hook_copy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        hook_copy = in_flight_hook_;
    }
    if (hook_copy) {
        hook_copy(task, ticketed);
    }

    guard.active = false;
    return complete_execute(task, ticketed, now_utc_ms);
}

SinkArbitrationResult InMemoryLinearizableSink::try_revoke(const RevokeTombstoneRecord& revoke,
                                                           const SinkFenceToken& fence,
                                                           UtcMs now_utc_ms) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto settled_it = settled_seq_.find(revoke.entity_id);
    const SeqNo cur_settled = (settled_it == settled_seq_.end()) ? 0ULL : settled_it->second;
    const auto bgen_it = sink_bucket_gen_.find(fence.bucket_id);
    EpochGen observed_bgen = (bgen_it == sink_bucket_gen_.end()) ? 0ULL : bgen_it->second;
    const auto slot_it = slots_.find(fence.permit_slot_id);
    const SlotGen cur_sgen = (slot_it == slots_.end()) ? 0ULL : slot_it->second.slot_gen;

    auto make_result = [&](StatusCode code, TerminalOutcome outcome) {
        return SinkArbitrationResult{Status::Error(code), outcome, observed_bgen,
                                     sink_gc_watermark_,  cur_sgen, cur_settled};
    };

    if (!is_valid_ballot_node_id(fence.owner_node_id) ||
        ballot_owner(fence.owner_gen) != fence.owner_node_id ||
        revoke.target_seq == 0ULL ||
        fence.bucket_id == 0ULL ||
        fence.bucket_id != revoke.target_due_bucket) {
        return make_result(StatusCode::InvalidArgument, TerminalOutcome::Pending);
    }

    if (fence.bucket_id <= sink_gc_watermark_) {
        return make_result(StatusCode::BelowGcWatermark, TerminalOutcome::Pending);
    }

    if (fence.owner_gen < observed_bgen) {
        return make_result(StatusCode::StaleGeneration, TerminalOutcome::Pending);
    }

    // Fence checks passed: monotonically install the higher bucket fence BEFORE any
    // early return so stale owners are immediately fenced even on conflicts or retries.
    observed_bgen = std::max(observed_bgen, fence.owner_gen);
    sink_bucket_gen_[fence.bucket_id] = observed_bgen;

    const EntitySeqKey key{revoke.entity_id, revoke.target_seq};

    // Enforce in-flight execution protection: target m must NOT be in sink_active.
    if (sink_active_.find(key) != sink_active_.end()) {
        return make_result(StatusCode::InFlightConflict, TerminalOutcome::Pending);
    }

    if (const auto out_it = outcomes_.find(key); out_it != outcomes_.end()) {
        if (out_it->second.record.outcome == TerminalOutcome::Executed) {
            return make_result(StatusCode::ConflictExecuted, TerminalOutcome::Executed);
        }
        if (out_it->second.record.outcome == TerminalOutcome::Revoked) {
            return make_result(StatusCode::AlreadySettled, TerminalOutcome::Revoked);
        }
    }

    if (revoke.target_seq <= cur_settled) {
        return make_result(StatusCode::AlreadySettled, TerminalOutcome::Pending);
    }

    if (revoke.reason != RevokeReason::SupersededByCoalesce &&
        !is_bucket_sealed_at(revoke.target_due_bucket, now_utc_ms, config_.bucket_width_ms,
                             config_.clock_skew_seal_ms)) {
        return make_result(StatusCode::BucketNotMature, TerminalOutcome::Pending);
    }

    if (cur_settled != revoke.target_seq - 1ULL) {
        return make_result(StatusCode::PredecessorUnsettled, TerminalOutcome::Pending);
    }

    record_outcome_locked(
        key, OutcomeRecord{TerminalOutcome::Revoked, revoke.target_due_bucket, now_utc_ms,
                           next_settle_order_++, revoke.reason});
    SeqNo& settled = settled_seq_[revoke.entity_id];
    settled = std::max(settled, revoke.target_seq);

    return SinkArbitrationResult{Status::Ok(),
                                 TerminalOutcome::Revoked,
                                 observed_bgen,
                                 sink_gc_watermark_,
                                 cur_sgen,
                                 settled};
}

Status InMemoryLinearizableSink::fence_bucket(BucketId bucket_id, EpochGen new_owner_gen) {
    if (bucket_id == 0ULL || !is_valid_ballot_node_id(ballot_owner(new_owner_gen))) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (bucket_id <= sink_gc_watermark_) {
        return Status::Error(StatusCode::BelowGcWatermark);
    }
    const auto it = sink_bucket_gen_.find(bucket_id);
    const EpochGen cur_gen = (it == sink_bucket_gen_.end()) ? 0ULL : it->second;
    if (new_owner_gen < cur_gen) {
        return Status::Error(StatusCode::StaleGeneration);
    }
    sink_bucket_gen_[bucket_id] = std::max(cur_gen, new_owner_gen);
    return Status::Ok();
}

void InMemoryLinearizableSink::record_outcome_locked(const EntitySeqKey& key,
                                                     const OutcomeRecord& record) {
    if (config_.max_diagnostic_outcomes == 0U) {
        return;
    }
    if (const auto existing = outcomes_.find(key); existing != outcomes_.end()) {
        existing->second.record = record;
        return;
    }
    outcome_fifo_.push_back(key);
    auto fifo_it = outcome_fifo_.end();
    --fifo_it;
    outcomes_.emplace(key, DiagnosticOutcomeEntry{record, fifo_it});
    while (outcomes_.size() > config_.max_diagnostic_outcomes && !outcome_fifo_.empty()) {
        const EntitySeqKey oldest = outcome_fifo_.front();
        outcome_fifo_.pop_front();
        outcomes_.erase(oldest);
    }
}

Status InMemoryLinearizableSink::advance_gc_watermark(BucketId new_watermark, EpochGen owner_gen) {
    if (!is_valid_ballot_node_id(ballot_owner(owner_gen))) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [bucket_id, count] : bucket_in_flight_count_) {
        if (count > 0U && bucket_id <= new_watermark) {
            return Status::Error(StatusCode::InFlightConflict);
        }
    }
    if (new_watermark > sink_gc_watermark_) {
        sink_gc_watermark_ = new_watermark;
        for (auto it = sink_bucket_gen_.begin(); it != sink_bucket_gen_.end();) {
            if (it->first <= sink_gc_watermark_) {
                it = sink_bucket_gen_.erase(it);
            } else {
                ++it;
            }
        }
        for (auto it = outcomes_.begin(); it != outcomes_.end();) {
            if (it->second.record.due_bucket <= sink_gc_watermark_) {
                outcome_fifo_.erase(it->second.fifo_it);
                it = outcomes_.erase(it);
            } else {
                ++it;
            }
        }
    }
    return Status::Ok();
}

Result<EpochGen> InMemoryLinearizableSink::query_bucket_gen(BucketId bucket_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (sink_gc_watermark_ > 0ULL && bucket_id <= sink_gc_watermark_) {
        return {0ULL, Status::Error(StatusCode::BelowGcWatermark)};
    }
    const auto it = sink_bucket_gen_.find(bucket_id);
    return {(it == sink_bucket_gen_.end()) ? 0ULL : it->second, Status::Ok()};
}

Result<BucketId> InMemoryLinearizableSink::query_gc_watermark() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return {sink_gc_watermark_, Status::Ok()};
}

Result<SinkSlotState> InMemoryLinearizableSink::query_slot_state(SlotId slot_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = slots_.find(slot_id);
    if (it == slots_.end()) {
        return {SinkSlotState{slot_id, kInvalidNodeId, 0ULL, std::nullopt}, Status::Ok()};
    }
    return {it->second, Status::Ok()};
}

TerminalOutcome InMemoryLinearizableSink::query_outcome(EntityId entity_id, SeqNo seq) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = outcomes_.find(EntitySeqKey{entity_id, seq});
    return (it == outcomes_.end()) ? TerminalOutcome::Pending : it->second.record.outcome;
}

std::optional<OutcomeRecord> InMemoryLinearizableSink::query_outcome_record(EntityId entity_id,
                                                                            SeqNo seq) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = outcomes_.find(EntitySeqKey{entity_id, seq});
    if (it == outcomes_.end()) {
        return std::nullopt;
    }
    return it->second.record;
}

std::vector<SettledOutcomeEntry> InMemoryLinearizableSink::settled_outcomes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<SettledOutcomeEntry> out;
    out.reserve(outcomes_.size());
    for (const auto& [key, entry] : outcomes_) {
        out.push_back(SettledOutcomeEntry{key, entry.record});
    }
    std::sort(out.begin(), out.end(), [](const SettledOutcomeEntry& a, const SettledOutcomeEntry& b) {
        return a.key.entity_id != b.key.entity_id ? a.key.entity_id < b.key.entity_id
                                                  : a.key.seq < b.key.seq;
    });
    return out;
}

std::size_t InMemoryLinearizableSink::active_execution_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return sink_active_.size();
}

std::size_t InMemoryLinearizableSink::max_concurrent_active() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return max_concurrent_active_;
}

SeqNo InMemoryLinearizableSink::query_settled_seq(EntityId entity_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = settled_seq_.find(entity_id);
    return (it == settled_seq_.end()) ? 0ULL : it->second;
}

std::size_t InMemoryLinearizableSink::settled_outcome_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return outcomes_.size();
}

std::size_t InMemoryLinearizableSink::diagnostic_outcome_fifo_size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return outcome_fifo_.size();
}

std::size_t InMemoryLinearizableSink::settled_seq_entity_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return settled_seq_.size();
}

}  // namespace field_engine
