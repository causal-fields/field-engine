#include "field_engine/permit_field.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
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
        slots_[i].slot_gen = make_slot_gen(0ULL, owner);
        slots_[i].slot_handoff_seq = 0ULL;
        slots_[i].in_flight = false;
        slots_[i].sink_claim_confirmed = false;
        slots_[i].acquired_utc_ms = 0LL;
    }
}

Result<PermitSlotLease> PermitField::try_acquire_slot(UtcMs now_utc_ms) {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    for (auto& slot : slots_) {
        if (slot.owner_node_id == config_.local_node_id && slot.sink_claim_confirmed &&
            !slot.in_flight) {
            slot.in_flight = true;
            slot.acquired_utc_ms = now_utc_ms;
            return {PermitSlotLease{slot.slot_id, slot.slot_gen, slot.owner_node_id, now_utc_ms},
                    Status::Ok()};
        }
    }
    return {{}, Status::Error(StatusCode::NoPermitAvailable)};
}

Status PermitField::release_slot(SlotId slot_id, SlotGen slot_gen) {
    if (!is_valid_ballot_node_id(config_.local_node_id) || slot_id >= slots_.size()) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    SlotState& slot = slots_[slot_id];
    if (slot.slot_gen != slot_gen) {
        return Status::Error(StatusCode::StaleGeneration);
    }
    if (!slot.in_flight) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    slot.in_flight = false;
    slot.acquired_utc_ms = 0LL;
    return Status::Ok();
}

Status PermitField::confirm_slot_claim(SlotId slot_id, SlotGen slot_gen) {
    if (!is_valid_ballot_node_id(config_.local_node_id) || slot_id >= slots_.size() ||
        ballot_owner(slot_gen) != config_.local_node_id) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    SlotState& slot = slots_[slot_id];
    if (slot.owner_node_id != config_.local_node_id || slot.slot_gen != slot_gen) {
        return Status::Error(StatusCode::StaleGeneration);
    }
    slot.sink_claim_confirmed = true;
    return Status::Ok();
}

Result<PermitFluxRecord> PermitField::transfer_slot(SlotId slot_id, NodeId target_node_id) {
    if (!is_valid_ballot_node_id(config_.local_node_id) ||
        !is_valid_ballot_node_id(target_node_id) ||
        target_node_id == config_.local_node_id ||
        slot_id >= slots_.size()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    SlotState& slot = slots_[slot_id];
    if (slot.owner_node_id != config_.local_node_id) {
        return {{}, Status::Error(StatusCode::SlotClaimConflict)};
    }
    if (slot.in_flight) {
        return {{}, Status::Error(StatusCode::InFlightConflict)};
    }

    const SlotGen new_gen = next_ballot_above(slot.slot_gen, target_node_id);
    const uint64_t new_handoff = slot.slot_handoff_seq + 1ULL;
    slot.owner_node_id = target_node_id;
    slot.slot_gen = new_gen;
    slot.slot_handoff_seq = new_handoff;
    slot.sink_claim_confirmed = false;
    slot.in_flight = false;
    slot.acquired_utc_ms = 0LL;
    ++local_turn_;

    return {PermitFluxRecord{config_.local_node_id, target_node_id, slot_id, new_gen, new_handoff,
                             local_turn_},
            Status::Ok()};
}

Status PermitField::absorb_flux(const PermitFluxRecord& flux) {
    if (flux.slot_id >= slots_.size() || !is_valid_ballot_node_id(flux.to_node_id) ||
        ballot_owner(flux.slot_gen) != flux.to_node_id) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (flux.from_node_id != kInvalidNodeId && !is_valid_ballot_node_id(flux.from_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }

    SlotState& slot = slots_[flux.slot_id];
    const auto cur_key = std::tie(slot.slot_gen, slot.slot_handoff_seq);
    const auto new_key = std::tie(flux.slot_gen, flux.slot_handoff_seq);
    if (cur_key < new_key) {
        slot.owner_node_id = flux.to_node_id;
        slot.slot_gen = flux.slot_gen;
        slot.slot_handoff_seq = flux.slot_handoff_seq;
        slot.sink_claim_confirmed = false;
        if (slot.owner_node_id != config_.local_node_id) {
            slot.in_flight = false;
            slot.acquired_utc_ms = 0LL;
        }
    }
    return Status::Ok();
}

Status PermitField::update_demand(const PermitDemand& demand) {
    if (!is_valid_ballot_node_id(demand.node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    auto [it, inserted] = peer_demands_.emplace(demand.node_id, demand);
    if (!inserted && demand.local_permit_turn > it->second.local_permit_turn) {
        it->second = demand;
    }
    return Status::Ok();
}

Result<NodeId> PermitField::select_takeover_owner(
    SlotId slot_id,
    std::span<const NodeId> alive_nodes) noexcept {
    if (alive_nodes.empty()) {
        return {kInvalidNodeId, Status::Error(StatusCode::InvalidArgument)};
    }

    // Validate all IDs and count unique alive nodes without heap allocation (strictly noexcept).
    std::size_t unique_count = 0U;
    for (std::size_t i = 0U; i < alive_nodes.size(); ++i) {
        const NodeId id = alive_nodes[i];
        if (!is_valid_ballot_node_id(id)) {
            return {kInvalidNodeId, Status::Error(StatusCode::InvalidArgument)};
        }
        bool seen = false;
        for (std::size_t j = 0U; j < i; ++j) {
            if (alive_nodes[j] == id) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            ++unique_count;
        }
    }

    const std::size_t target_rank = static_cast<std::size_t>(slot_id) % unique_count;
    NodeId prev_min = kInvalidNodeId;
    NodeId selected = kInvalidNodeId;
    for (std::size_t rank = 0U; rank <= target_rank; ++rank) {
        NodeId next_min = std::numeric_limits<NodeId>::max();
        for (NodeId id : alive_nodes) {
            if (id > prev_min && id < next_min) {
                next_min = id;
            }
        }
        selected = next_min;
        prev_min = next_min;
    }
    return {selected, Status::Ok()};
}

std::vector<PermitFluxRecord> PermitField::fence_failed_node(NodeId failed_node_id,
                                                             std::span<const NodeId> alive_nodes,
                                                             UtcMs now_utc_ms) {
    (void)now_utc_ms;
    std::vector<PermitFluxRecord> reclaimed;
    if (!is_valid_ballot_node_id(config_.local_node_id) ||
        !is_valid_ballot_node_id(failed_node_id)) {
        return reclaimed;
    }

    std::vector<NodeId> filtered_alive;
    filtered_alive.reserve(alive_nodes.size());
    for (NodeId id : alive_nodes) {
        if (!is_valid_ballot_node_id(id)) {
            return {};
        }
        if (id != failed_node_id) {
            filtered_alive.push_back(id);
        }
    }
    if (filtered_alive.empty()) {
        return reclaimed;
    }

    for (auto& slot : slots_) {
        if (slot.owner_node_id != failed_node_id) {
            continue;
        }
        const auto winner = select_takeover_owner(slot.slot_id, filtered_alive);
        if (!winner.ok() || winner.value != config_.local_node_id) {
            continue;
        }
        const SlotGen new_gen = next_ballot_above(slot.slot_gen, config_.local_node_id);
        const uint64_t new_handoff = slot.slot_handoff_seq + 1ULL;
        slot.owner_node_id = config_.local_node_id;
        slot.slot_gen = new_gen;
        slot.slot_handoff_seq = new_handoff;
        slot.in_flight = false;
        slot.sink_claim_confirmed = false;
        slot.acquired_utc_ms = 0LL;
        ++local_turn_;

        reclaimed.push_back(PermitFluxRecord{failed_node_id, config_.local_node_id, slot.slot_id,
                                             new_gen, new_handoff, local_turn_});
    }
    return reclaimed;
}

std::vector<PermitFluxRecord> PermitField::snapshot_flux_records() const {
    std::vector<PermitFluxRecord> snapshot;
    snapshot.reserve(slots_.size());
    for (const auto& slot : slots_) {
        if (!is_valid_ballot_node_id(slot.owner_node_id)) {
            continue;
        }
        snapshot.push_back(PermitFluxRecord{slot.owner_node_id, slot.owner_node_id, slot.slot_id,
                                            slot.slot_gen, slot.slot_handoff_seq, local_turn_});
    }
    return snapshot;
}

uint32_t PermitField::conserved_total() const noexcept {
    uint32_t count = 0U;
    for (const auto& slot : slots_) {
        if (is_valid_ballot_node_id(slot.owner_node_id)) {
            ++count;
        }
    }
    return count;
}

uint32_t PermitField::local_available() const noexcept {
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
