#pragma once

#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

struct PermitFieldConfig {
    // Valid node IDs MUST satisfy is_valid_ballot_node_id() ([1, 0xFFFF]);
    // kInvalidNodeId (0) is reserved as unassigned sentinel and rejected by validation.
    NodeId local_node_id{kInvalidNodeId};
    uint32_t c_max{16U};
    int64_t zombie_lease_ttl_ms{5000LL};
    // Deterministic initial cluster membership used to partition slots [0, c_max)
    // via slot_id % sorted_members.size() so total initial permits equal c_max
    // (zero N * CMax inflation). Every member ID MUST satisfy is_valid_ballot_node_id().
    std::vector<NodeId> initial_member_nodes{};
};

struct PermitSlotLease {
    SlotId slot_id{0};
    SlotGen slot_gen{0};
    NodeId owner_node_id{kInvalidNodeId};
    UtcMs acquired_utc_ms{0};
    uint64_t lease_id{0};
};

struct PermitDemand {
    NodeId node_id{kInvalidNodeId};
    uint32_t wanted_permits{0};
    PermitTurn local_permit_turn{0};
};

// Cross-channel conserved downstream permit field shared by immediate, delayed,
// and periodic UTC workers.
//
// Invariants:
//   - Slots [0, c_max) are partitioned deterministically across initial_member_nodes.
//   - Every slot carries a strictly totally ordered node-disjoint ballot
//     slot_gen = (round << 16) | owner_node_id and a strictly monotonic per-slot
//     slot_handoff_seq incremented by the current slot holder prior to durable flush.
//   - Semilattice absorption merges strictly by lexicographic max of
//     (slot_gen, slot_handoff_seq).
//   - Failed-node fencing selects a deterministic single takeover owner from the
//     alive ring, backed by SinkInterface::try_claim_slot so concurrent failover
//     attempts can never double-mint permits.
class PermitField {
public:
    explicit PermitField(PermitFieldConfig config);

    // Acquire one locally owned, sink-confirmed idle permit slot.
    [[nodiscard]] Result<PermitSlotLease> try_acquire_slot(UtcMs now_utc_ms);

    // Release an active local permit slot after sink arbitration returns.
    // Always requires the full PermitSlotLease (including lease_id) to prevent stale
    // workers from releasing a re-acquired same-generation slot.
    [[nodiscard]] Status release_slot(const PermitSlotLease& lease);

    // Mark a locally received or reclaimed slot as confirmed by SinkInterface::try_claim_slot.
    [[nodiscard]] Status confirm_slot_claim(SlotId slot_id, SlotGen slot_gen);

    // Transfer an idle local slot to target_node_id by advancing both
    // slot_gen = next_ballot_above(cur.slot_gen, target_node_id) and
    // slot_handoff_seq = cur.slot_handoff_seq + 1.
    // Caller MUST persist and flush_and_sync() the returned PermitFluxRecord before UDP send.
    [[nodiscard]] Result<PermitFluxRecord> transfer_slot(SlotId slot_id, NodeId target_node_id);

    // Monotone semilattice absorption of a peer PermitFluxRecord ordered strictly by
    // (slot_gen, slot_handoff_seq).
    [[nodiscard]] Status absorb_flux(const PermitFluxRecord& flux);

    // Atomic all-or-nothing absorption of a batch of PermitFluxRecords.
    // Validates every record before mutating any slot so observer bootstrap never
    // leaves partially absorbed permit state on invalid input.
    [[nodiscard]] Status absorb_flux_batch(std::span<const PermitFluxRecord> fluxes);

    // Absorb peer demand ordered by LocalPermitTurn to prevent demand-oscillation livelock.
    [[nodiscard]] Status update_demand(const PermitDemand& demand);
    [[nodiscard]] std::optional<PermitDemand> peer_demand_for(NodeId peer_id) const;
    [[nodiscard]] std::optional<NodeId> select_demand_transfer_target() const;
    [[nodiscard]] Result<PermitFluxRecord> transfer_idle_slot_to_highest_demand();

    // Clear a peer's fenced status after confirmed rejoin under a higher boot_id.
    void clear_fenced_peer(NodeId node_id);

    // Deterministically select the single takeover owner for slot_id from the alive ring.
    [[nodiscard]] static Result<NodeId> select_takeover_owner(
        SlotId slot_id,
        std::span<const NodeId> alive_nodes) noexcept;

    // Reclaim ONLY slots owned by failed_node_id whose deterministic takeover owner
    // from alive_nodes is local_node_id, advancing each slot's ballot and handoff seq.
    // Live peers' in-flight slots remain untouched (zero global drain freeze).
    // Caller MUST confirm each reclaimed slot via SinkInterface::try_claim_slot and
    // persist+fsync the returned records before broadcasting or executing.
    [[nodiscard]] std::vector<PermitFluxRecord> fence_failed_node(
        NodeId failed_node_id,
        std::span<const NodeId> alive_nodes,
        UtcMs now_utc_ms);

    // Snapshot all slot states as PermitFluxRecords for peer sync / observer bootstrap.
    [[nodiscard]] std::vector<PermitFluxRecord> snapshot_flux_records() const;

    // Conservation invariant check: sum of slots across all owners must equal c_max.
    [[nodiscard]] uint32_t c_max() const noexcept;
    [[nodiscard]] uint32_t conserved_total() const noexcept;
    [[nodiscard]] uint32_t local_available() const noexcept;
    [[nodiscard]] uint32_t local_in_flight() const noexcept;

private:
    struct SlotState {
        SlotId slot_id{0};
        SlotGen slot_gen{0};
        uint64_t slot_handoff_seq{0};
        NodeId owner_node_id{kInvalidNodeId};
        NodeId last_from_node_id{kInvalidNodeId};
        PermitTurn last_flux_turn{0};
        bool in_flight{false};
        uint64_t active_lease_id{0};
        bool sink_claim_confirmed{false};
        UtcMs acquired_utc_ms{0};
    };

    mutable std::mutex mutex_{};
    PermitFieldConfig config_{};
    PermitTurn local_turn_{0};
    uint64_t next_lease_id_{1U};
    std::vector<SlotState> slots_{};
    std::unordered_map<NodeId, PermitDemand> peer_demands_{};
    std::unordered_set<NodeId> fenced_peers_{};
};

}  // namespace field_engine
