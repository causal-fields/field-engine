#include "field_engine/permit_field.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <tuple>
#include <utility>
#include <vector>

namespace field_engine {

PermitField::PermitField(PermitFieldConfig config) : config_(std::move(config)) {
    slots_.resize(config_.c_max);
    for (SlotId i = 0U; i < config_.c_max; ++i) {
        slots_[i].slot_id = i;
    }

    if (!is_valid_ballot_node_id(config_.local_node_id) ||
        config_.initial_member_nodes.empty()) {
        return;
    }

    for (NodeId member : config_.initial_member_nodes) {
        if (!is_valid_ballot_node_id(member)) {
            return;
        }
    }

    std::vector<NodeId> sorted_members = config_.initial_member_nodes;
    std::sort(sorted_members.begin(), sorted_members.end());
    sorted_members.erase(std::unique(sorted_members.begin(), sorted_members.end()),
                         sorted_members.end());

    const std::size_t member_count = sorted_members.size();
    for (SlotId i = 0U; i < config_.c_max; ++i) {
        const NodeId owner = sorted_members[static_cast<std::size_t>(i) % member_count];
        slots_[i].owner_node_id = owner;
        slots_[i].last_from_node_id = owner;
        slots_[i].last_flux_turn = 0ULL;
        slots_[i].slot_gen = make_slot_gen(0ULL, owner);
        slots_[i].slot_handoff_seq = 0ULL;
        slots_[i].in_flight = false;
        slots_[i].active_lease_id = 0ULL;
        slots_[i].sink_claim_confirmed = false;
    }
}

Result<PermitSlotLease> PermitField::try_acquire_slot(UtcMs now_utc_ms) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(config_.local_node_id) || slots_.empty()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    const std::size_t n = slots_.size();
    const std::size_t start = acquire_cursor_ % n;
    for (std::size_t offset = 0U; offset < n; ++offset) {
        const std::size_t idx = (start + offset) % n;
        auto& slot = slots_[idx];
        if (slot.owner_node_id == config_.local_node_id && slot.sink_claim_confirmed &&
            !slot.in_flight) {
            const uint64_t lease_id = next_lease_id_++;
            slot.in_flight = true;
            slot.active_lease_id = lease_id;
            acquire_cursor_ = (idx + 1U) % n;
            return {PermitSlotLease{slot.slot_id, slot.slot_gen, slot.owner_node_id, now_utc_ms,
                                    lease_id},
                    Status::Ok()};
        }
    }
    return {{}, Status::Error(StatusCode::NoPermitAvailable)};
}

Status PermitField::release_slot(const PermitSlotLease& lease) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(config_.local_node_id) || lease.slot_id >= slots_.size() ||
        lease.lease_id == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    SlotState& slot = slots_[lease.slot_id];
    if (slot.slot_gen != lease.slot_gen || slot.active_lease_id != lease.lease_id) {
        return Status::Error(StatusCode::StaleGeneration);
    }
    if (!slot.in_flight) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    slot.in_flight = false;
    slot.active_lease_id = 0ULL;
    if (slot.executions_since_claim < std::numeric_limits<uint32_t>::max()) {
        ++slot.executions_since_claim;
    }
    return Status::Ok();
}

Status PermitField::confirm_slot_claim(SlotId slot_id, SlotGen slot_gen) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(config_.local_node_id) || slot_id >= slots_.size() ||
        ballot_owner(slot_gen) != config_.local_node_id) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    SlotState& slot = slots_[slot_id];
    if (slot.owner_node_id != config_.local_node_id || slot.slot_gen != slot_gen) {
        return Status::Error(StatusCode::StaleGeneration);
    }
    if (!slot.sink_claim_confirmed) {
        slot.executions_since_claim = 0U;
    }
    slot.sink_claim_confirmed = true;
    return Status::Ok();
}

Result<PermitFluxRecord> PermitField::transfer_slot(SlotId slot_id, NodeId target_node_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(config_.local_node_id) ||
        !is_valid_ballot_node_id(target_node_id) ||
        target_node_id == config_.local_node_id ||
        slot_id >= slots_.size()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (fenced_peers_.find(target_node_id) != fenced_peers_.end()) {
        return {{}, Status::Error(StatusCode::StaleGeneration)};
    }
    SlotState& slot = slots_[slot_id];
    if (slot.owner_node_id != config_.local_node_id) {
        return {{}, Status::Error(StatusCode::SlotClaimConflict)};
    }
    if (slot.in_flight) {
        return {{}, Status::Error(StatusCode::InFlightConflict)};
    }
    if (!can_advance_ballot(slot.slot_gen) ||
        slot.slot_handoff_seq == std::numeric_limits<uint64_t>::max()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    const SlotGen new_gen = next_ballot_above(slot.slot_gen, target_node_id);
    const uint64_t new_handoff = slot.slot_handoff_seq + 1ULL;
    slot.owner_node_id = target_node_id;
    slot.last_from_node_id = config_.local_node_id;
    slot.last_flux_turn = 0ULL;
    slot.slot_gen = new_gen;
    slot.slot_handoff_seq = new_handoff;
    slot.sink_claim_confirmed = false;
    slot.in_flight = false;
    slot.active_lease_id = 0ULL;
    slot.executions_since_claim = 0U;
    demand_cycle_dirty_ = true;
    if (const auto demand_it = peer_demands_.find(target_node_id);
        demand_it != peer_demands_.end() && demand_it->second.wanted_permits > 0U) {
        --demand_it->second.wanted_permits;
    }

    return {PermitFluxRecord{config_.local_node_id, target_node_id, slot_id, new_gen, new_handoff,
                             0ULL},
            Status::Ok()};
}

void PermitField::apply_flux_locked(const PermitFluxRecord& flux) {
    SlotState& slot = slots_[flux.slot_id];
    const auto cur_key = std::tie(slot.slot_gen, slot.slot_handoff_seq);
    const auto new_key = std::tie(flux.slot_gen, flux.slot_handoff_seq);
    if (cur_key < new_key) {
        slot.owner_node_id = flux.to_node_id;
        slot.last_from_node_id = flux.from_node_id;
        slot.last_flux_turn = flux.local_permit_turn;
        slot.slot_gen = flux.slot_gen;
        slot.slot_handoff_seq = flux.slot_handoff_seq;
        slot.sink_claim_confirmed = false;
        slot.in_flight = false;
        slot.active_lease_id = 0ULL;
        slot.executions_since_claim = 0U;
        if (flux.to_node_id == config_.local_node_id) {
            demand_cycle_dirty_ = true;
            local_demand_turn_ = std::max(local_demand_turn_, flux.local_permit_turn);
        } else if (flux.from_node_id == config_.local_node_id) {
            local_demand_turn_ = std::max(local_demand_turn_, flux.local_permit_turn);
        }
        if (flux.local_permit_turn > 0ULL) {
            auto& served = served_peer_turns_[flux.to_node_id];
            served = std::max(served, flux.local_permit_turn);
            if (const auto dit = peer_demands_.find(flux.to_node_id);
                dit != peer_demands_.end() && dit->second.local_permit_turn <= served) {
                dit->second.wanted_permits = 0U;
            }
        }
    }
}

Status PermitField::absorb_flux(const PermitFluxRecord& flux) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (flux.slot_id >= slots_.size() || !is_valid_ballot_node_id(flux.to_node_id) ||
        !is_valid_ballot_node_id(flux.from_node_id) ||
        ballot_owner(flux.slot_gen) != flux.to_node_id) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    apply_flux_locked(flux);
    return Status::Ok();
}

Status PermitField::absorb_flux_batch(std::span<const PermitFluxRecord> fluxes) {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& flux : fluxes) {
        if (flux.slot_id >= slots_.size() || !is_valid_ballot_node_id(flux.to_node_id) ||
            !is_valid_ballot_node_id(flux.from_node_id) ||
            ballot_owner(flux.slot_gen) != flux.to_node_id) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }
    for (const auto& flux : fluxes) {
        apply_flux_locked(flux);
    }
    return Status::Ok();
}

PermitDemand PermitField::build_local_demand(uint32_t local_ready_work) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return PermitDemand{};
    }
    uint32_t local_owned = 0U;
    for (const auto& slot : slots_) {
        if (slot.owner_node_id == config_.local_node_id) {
            ++local_owned;
        }
    }
    const uint32_t max_additional =
        (config_.c_max > local_owned) ? (config_.c_max - local_owned) : 0U;
    const uint32_t deficit =
        (local_ready_work > local_owned)
            ? std::min<uint32_t>(local_ready_work - local_owned, max_additional)
            : 0U;
    if (deficit > 0U &&
        (last_reported_deficit_ == 0U || deficit > last_reported_deficit_ ||
         demand_cycle_dirty_)) {
        ++local_demand_turn_;
        demand_cycle_dirty_ = false;
    }
    last_reported_deficit_ = deficit;
    return PermitDemand{config_.local_node_id, deficit, local_demand_turn_};
}

Status PermitField::update_demand(const PermitDemand& demand) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(demand.node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (fenced_peers_.find(demand.node_id) != fenced_peers_.end()) {
        return Status::Error(StatusCode::StaleGeneration);
    }
    PermitDemand adjusted = demand;
    if (const auto sit = served_peer_turns_.find(demand.node_id);
        sit != served_peer_turns_.end() && demand.local_permit_turn <= sit->second) {
        adjusted.wanted_permits = 0U;
    }
    auto [it, inserted] = peer_demands_.emplace(demand.node_id, adjusted);
    if (!inserted) {
        if (adjusted.local_permit_turn > it->second.local_permit_turn) {
            it->second = adjusted;
        } else if (adjusted.local_permit_turn == it->second.local_permit_turn &&
                   adjusted.wanted_permits < it->second.wanted_permits) {
            it->second.wanted_permits = adjusted.wanted_permits;
        }
    }
    return Status::Ok();
}

std::optional<PermitDemand> PermitField::peer_demand_for(NodeId peer_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = peer_demands_.find(peer_id);
    if (it == peer_demands_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::optional<NodeId> PermitField::select_demand_target_locked(bool has_surplus) const {
    std::unordered_map<NodeId, uint32_t> observed_owned;
    for (const auto& slot : slots_) {
        if (slot.owner_node_id != kInvalidNodeId) {
            ++observed_owned[slot.owner_node_id];
        }
    }

    auto cyclic_rank = [cursor = transfer_peer_cursor_](NodeId id) noexcept -> uint64_t {
        if (id > cursor) {
            return static_cast<uint64_t>(id - cursor);
        }
        return static_cast<uint64_t>(id) + 0x100000000ULL;
    };

    std::optional<NodeId> best_zero_owned;
    std::optional<NodeId> best_cyclic;
    std::optional<NodeId> best_by_demand;
    uint32_t best_wanted = 0U;

    for (const auto& [node_id, demand] : peer_demands_) {
        if (node_id == config_.local_node_id || demand.wanted_permits == 0U ||
            fenced_peers_.find(node_id) != fenced_peers_.end()) {
            continue;
        }
        const auto owned_it = observed_owned.find(node_id);
        const uint32_t owned_slots = (owned_it == observed_owned.end()) ? 0U : owned_it->second;
        if (owned_slots == 0U &&
            (!best_zero_owned.has_value() ||
             cyclic_rank(node_id) < cyclic_rank(*best_zero_owned))) {
            best_zero_owned = node_id;
        }
        if (!best_cyclic.has_value() || cyclic_rank(node_id) < cyclic_rank(*best_cyclic)) {
            best_cyclic = node_id;
        }
        if (!best_by_demand.has_value() || demand.wanted_permits > best_wanted ||
            (demand.wanted_permits == best_wanted &&
             cyclic_rank(node_id) < cyclic_rank(*best_by_demand))) {
            best_by_demand = node_id;
            best_wanted = demand.wanted_permits;
        }
    }

    if (best_zero_owned.has_value()) {
        return best_zero_owned;
    }
    if (!has_surplus) {
        return best_cyclic;
    }
    return best_by_demand;
}

std::optional<NodeId> PermitField::select_demand_transfer_target() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return select_demand_target_locked(true);
}

Result<PermitFluxRecord> PermitField::transfer_one_idle_slot_locked(uint32_t local_ready_work,
                                                                    bool* was_surplus_out) {
    if (!is_valid_ballot_node_id(config_.local_node_id) || slots_.empty()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    uint32_t local_idle_confirmed = 0U;
    for (const auto& slot : slots_) {
        if (slot.owner_node_id == config_.local_node_id && slot.sink_claim_confirmed &&
            !slot.in_flight) {
            ++local_idle_confirmed;
        }
    }
    if (local_idle_confirmed == 0U) {
        return {{}, Status::Error(StatusCode::NoPermitAvailable)};
    }
    const bool has_surplus = (local_idle_confirmed > local_ready_work);
    const auto best_node = select_demand_target_locked(has_surplus);
    if (!best_node.has_value()) {
        return {{}, Status::Error(StatusCode::NoPermitAvailable)};
    }
    if (was_surplus_out != nullptr) {
        *was_surplus_out = has_surplus;
    }

    const std::size_t n = slots_.size();
    const std::size_t start = yield_cursor_ % n;
    std::optional<std::size_t> best_idx;
    uint32_t best_exec = 0U;
    for (std::size_t offset = 0U; offset < n; ++offset) {
        const std::size_t idx = (start + offset) % n;
        const auto& slot = slots_[idx];
        if (slot.owner_node_id != config_.local_node_id || !slot.sink_claim_confirmed ||
            slot.in_flight) {
            continue;
        }
        if (!can_advance_ballot(slot.slot_gen) ||
            slot.slot_handoff_seq == std::numeric_limits<uint64_t>::max()) {
            continue;
        }
        if (!has_surplus &&
            slot.executions_since_claim < config_.min_work_quantum_before_yield) {
            continue;
        }
        if (!best_idx.has_value() || slot.executions_since_claim > best_exec) {
            best_idx = idx;
            best_exec = slot.executions_since_claim;
        }
    }
    if (!best_idx.has_value()) {
        return {{}, Status::Error(StatusCode::NoPermitAvailable)};
    }

    SlotState& slot = slots_[*best_idx];
    const NodeId target = *best_node;
    const auto demand_it = peer_demands_.find(target);
    const PermitTurn grant_turn =
        (demand_it != peer_demands_.end()) ? demand_it->second.local_permit_turn : 0ULL;
    const SlotGen new_gen = next_ballot_above(slot.slot_gen, target);
    const uint64_t new_handoff = slot.slot_handoff_seq + 1ULL;
    slot.owner_node_id = target;
    slot.last_from_node_id = config_.local_node_id;
    slot.last_flux_turn = grant_turn;
    slot.slot_gen = new_gen;
    slot.slot_handoff_seq = new_handoff;
    slot.sink_claim_confirmed = false;
    slot.in_flight = false;
    slot.active_lease_id = 0ULL;
    slot.executions_since_claim = 0U;
    yield_cursor_ = (*best_idx + 1U) % n;
    transfer_peer_cursor_ = target;
    demand_cycle_dirty_ = true;
    if (demand_it != peer_demands_.end()) {
        if (demand_it->second.wanted_permits > 0U) {
            --demand_it->second.wanted_permits;
        }
        if (grant_turn > 0ULL) {
            auto& served = served_peer_turns_[target];
            if (grant_turn > served) {
                served = grant_turn;
            }
        }
    }
    return {PermitFluxRecord{config_.local_node_id, target, slot.slot_id, new_gen, new_handoff,
                             grant_turn},
            Status::Ok()};
}

Result<PermitFluxRecord> PermitField::transfer_idle_slot_to_highest_demand(
    uint32_t local_ready_work) {
    std::lock_guard<std::mutex> lock(mutex_);
    return transfer_one_idle_slot_locked(local_ready_work);
}

Result<std::vector<PermitFluxRecord>> PermitField::transfer_idle_slots_to_demands_durable(
    uint32_t local_ready_work,
    const std::function<Status(std::span<const PermitFluxRecord>, bool& appended_out)>& persist_fn,
    bool* appended_on_error_out) {
    if (appended_on_error_out != nullptr) {
        *appended_on_error_out = false;
    }
    if (!persist_fn) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    std::lock_guard<std::mutex> lock(mutex_);
    const auto saved_slots = slots_;
    const auto saved_demands = peer_demands_;
    const auto saved_served = served_peer_turns_;
    const std::size_t saved_yield_cursor = yield_cursor_;
    const NodeId saved_peer_cursor = transfer_peer_cursor_;
    const bool saved_dirty = demand_cycle_dirty_;

    std::vector<PermitFluxRecord> transfers;
    for (std::size_t step = 0U; step < slots_.size(); ++step) {
        bool was_surplus = false;
        auto res = transfer_one_idle_slot_locked(local_ready_work, &was_surplus);
        if (!res.ok()) {
            break;
        }
        transfers.push_back(res.value);
        if (!was_surplus) {
            break;
        }
    }
    if (transfers.empty()) {
        return {std::move(transfers), Status::Ok()};
    }
    bool appended = false;
    const Status pst = persist_fn(transfers, appended);
    if (!pst.ok()) {
        if (!appended) {
            slots_ = saved_slots;
            peer_demands_ = saved_demands;
            served_peer_turns_ = saved_served;
            yield_cursor_ = saved_yield_cursor;
            transfer_peer_cursor_ = saved_peer_cursor;
            demand_cycle_dirty_ = saved_dirty;
            return {{}, pst};
        }
        // Storage append already succeeded (flush_and_sync failed): keep live memory aligned
        // with storage and signal caller to defer broadcast/GC until sync succeeds.
        if (appended_on_error_out != nullptr) {
            *appended_on_error_out = true;
        }
        return {std::move(transfers), pst};
    }
    return {std::move(transfers), Status::Ok()};
}

void PermitField::seed_demand_turn_floor(PermitTurn floor_turn) noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (floor_turn > local_demand_turn_) {
        local_demand_turn_ = floor_turn;
        demand_cycle_dirty_ = true;
    }
}

void PermitField::mark_peer_fenced(NodeId failed_node_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(failed_node_id) || failed_node_id == config_.local_node_id) {
        return;
    }
    peer_demands_.erase(failed_node_id);
    served_peer_turns_.erase(failed_node_id);
    fenced_peers_.insert(failed_node_id);
}

void PermitField::clear_fenced_peer(NodeId node_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    fenced_peers_.erase(node_id);
}

void PermitField::note_peer_boot_id(NodeId peer_id, uint64_t boot_id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(peer_id) || peer_id == config_.local_node_id || boot_id == 0ULL) {
        return;
    }
    auto [it, inserted] = peer_boot_ids_.emplace(peer_id, boot_id);
    const bool was_fenced = (fenced_peers_.find(peer_id) != fenced_peers_.end());
    if ((!inserted && boot_id > it->second) || (inserted && was_fenced)) {
        it->second = boot_id;
        peer_demands_.erase(peer_id);
        served_peer_turns_.erase(peer_id);
        fenced_peers_.erase(peer_id);
    }
}

std::vector<PermitFluxRecord> PermitField::unconfirmed_local_fluxes() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<PermitFluxRecord> out;
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return out;
    }
    for (const auto& slot : slots_) {
        if (slot.owner_node_id == config_.local_node_id && !slot.sink_claim_confirmed) {
            const NodeId from_id =
                is_valid_ballot_node_id(slot.last_from_node_id) ? slot.last_from_node_id
                                                                : slot.owner_node_id;
            out.push_back(PermitFluxRecord{from_id, slot.owner_node_id, slot.slot_id,
                                           slot.slot_gen, slot.slot_handoff_seq,
                                           slot.last_flux_turn});
        }
    }
    return out;
}

std::vector<PermitFluxRecord> PermitField::fence_failed_node(NodeId failed_node_id,
                                                             std::span<const NodeId> alive_nodes,
                                                             UtcMs now_utc_ms) {
    (void)now_utc_ms;
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<PermitFluxRecord> reclaimed;
    if (!is_valid_ballot_node_id(config_.local_node_id) ||
        !is_valid_ballot_node_id(failed_node_id) ||
        failed_node_id == config_.local_node_id) {
        return reclaimed;
    }

    bool local_is_alive = false;
    for (NodeId id : alive_nodes) {
        if (!is_valid_ballot_node_id(id)) {
            return {};
        }
        if (id == config_.local_node_id) {
            local_is_alive = true;
        }
    }
    if (!local_is_alive) {
        return reclaimed;
    }

    // Purge cached demand from the fenced peer and block re-entry until confirmed rejoin.
    peer_demands_.erase(failed_node_id);
    served_peer_turns_.erase(failed_node_id);
    fenced_peers_.insert(failed_node_id);

    for (auto& slot : slots_) {
        if (slot.owner_node_id != failed_node_id) {
            continue;
        }
        if (!can_advance_ballot(slot.slot_gen) ||
            slot.slot_handoff_seq == std::numeric_limits<uint64_t>::max()) {
            continue;
        }
        const SlotGen new_gen = next_ballot_above(slot.slot_gen, config_.local_node_id);
        const uint64_t new_handoff = slot.slot_handoff_seq + 1ULL;
        slot.owner_node_id = config_.local_node_id;
        slot.last_from_node_id = failed_node_id;
        slot.last_flux_turn = 0ULL;
        slot.slot_gen = new_gen;
        slot.slot_handoff_seq = new_handoff;
        slot.in_flight = false;
        slot.active_lease_id = 0ULL;
        slot.sink_claim_confirmed = false;
        slot.executions_since_claim = 0U;

        reclaimed.push_back(PermitFluxRecord{failed_node_id, config_.local_node_id, slot.slot_id,
                                             new_gen, new_handoff, 0ULL});
    }
    return reclaimed;
}

std::vector<PermitFluxRecord> PermitField::snapshot_flux_records() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<PermitFluxRecord> snapshot;
    snapshot.reserve(slots_.size());
    for (const auto& slot : slots_) {
        if (!is_valid_ballot_node_id(slot.owner_node_id)) {
            continue;
        }
        const NodeId from_id =
            is_valid_ballot_node_id(slot.last_from_node_id) ? slot.last_from_node_id
                                                            : slot.owner_node_id;
        snapshot.push_back(PermitFluxRecord{from_id, slot.owner_node_id, slot.slot_id,
                                            slot.slot_gen, slot.slot_handoff_seq,
                                            slot.last_flux_turn});
    }
    return snapshot;
}

uint32_t PermitField::c_max() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_.c_max;
}

uint32_t PermitField::conserved_total() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    uint32_t count = 0U;
    for (const auto& slot : slots_) {
        if (is_valid_ballot_node_id(slot.owner_node_id)) {
            ++count;
        }
    }
    return count;
}

uint32_t PermitField::local_available() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return 0U;
    }
    uint32_t count = 0U;
    for (const auto& slot : slots_) {
        if (slot.owner_node_id == config_.local_node_id && slot.sink_claim_confirmed &&
            !slot.in_flight) {
            ++count;
        }
    }
    return count;
}

uint32_t PermitField::local_in_flight() const noexcept {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return 0U;
    }
    uint32_t count = 0U;
    for (const auto& slot : slots_) {
        if (slot.owner_node_id == config_.local_node_id && slot.in_flight) {
            ++count;
        }
    }
    return count;
}

}  // namespace field_engine
