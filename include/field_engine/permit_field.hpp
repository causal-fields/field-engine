#pragma once

#include <cstdint>
#include <unordered_map>
#include <vector>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

struct PermitFieldConfig {
    NodeId local_node_id{0};
    uint32_t c_max{16U};
    int64_t zombie_lease_ttl_ms{5000LL};
};

struct PermitSlotLease {
    SlotId slot_id{0};
    SlotGen slot_gen{0};
    NodeId owner_node_id{0};
    UtcMs acquired_utc_ms{0};
};

struct PermitDemand {
    NodeId node_id{0};
    uint32_t wanted_permits{0};
    PermitTurn local_permit_turn{0};
};

// Cross-channel conserved downstream permit field shared by immediate, delayed,
// and periodic UTC workers. Uses monotone flux ledgers (sent/recv) + LocalPermitTurn
// and per-slot generation fencing (slot_id in [0, CMax)) so fencing a dead node
// reclaims only that dead node's slots without halting live peers.
class PermitField {
public:
    explicit PermitField(PermitFieldConfig config);

    // Acquire one locally owned idle permit slot.
    [[nodiscard]] Result<PermitSlotLease> try_acquire_slot(UtcMs now_utc_ms);

    // Release an active local permit slot after sink arbitration returns.
    [[nodiscard]] Status release_slot(SlotId slot_id, SlotGen slot_gen);

    // Transfer an idle local slot to a peer; caller MUST persist and fsync
    // the returned PermitFluxRecord before sending it over UDP.
    [[nodiscard]] Result<PermitFluxRecord> transfer_slot(SlotId slot_id, NodeId target_node_id);

    // Monotone semilattice absorption of a peer PermitFluxRecord.
    [[nodiscard]] Status absorb_flux(const PermitFluxRecord& flux);

    // Absorb peer demand ordered by LocalPermitTurn to prevent demand-oscillation livelock.
    [[nodiscard]] Status update_demand(const PermitDemand& demand);

    // Reclaim ONLY slots owned by failed_node_id by advancing their per-slot slot_gen.
    // Live peers' in-flight slots remain untouched (zero global drain freeze).
    [[nodiscard]] std::vector<PermitFluxRecord> fence_failed_node(NodeId failed_node_id,
                                                                  NodeId reclaimer_node_id,
                                                                  UtcMs now_utc_ms);

    // Conservation invariant check: sum of slots across all owners must equal c_max.
    [[nodiscard]] uint32_t conserved_total() const noexcept;
    [[nodiscard]] uint32_t local_available() const noexcept;
    [[nodiscard]] uint32_t local_in_flight() const noexcept;

private:
    struct SlotState {
        SlotId slot_id{0};
        SlotGen slot_gen{0};
        NodeId owner_node_id{0};
        bool in_flight{false};
        UtcMs acquired_utc_ms{0};
        uint64_t sent_total{0};
    };

    PermitFieldConfig config_{};
    PermitTurn local_turn_{0};
    std::vector<SlotState> slots_{};
    std::unordered_map<NodeId, PermitDemand> peer_demands_{};
};

}  // namespace field_engine
