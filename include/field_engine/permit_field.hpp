#pragma once

#include <cstdint>
#include <functional>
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
    // Minimum local executions per claimed slot before yielding under local contention.
    // Set to 0 only for negative-control testing of ping-pong livelock.
    uint32_t min_work_quantum_before_yield{2U};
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
//   - Failed-node fencing is leaderless and symmetric: any surviving peer in
//     alive_nodes proposes higher node-disjoint ballots for slots held by
//     failed_node_id, arbitrated solely by monotonic ballots and SinkInterface::try_claim_slot
//     so concurrent failover attempts can never double-mint permits.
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

    // Build monotonic local demand for compact peer frontier heartbeats.
    [[nodiscard]] PermitDemand build_local_demand(uint32_t local_ready_work);

    // Absorb peer demand ordered by LocalPermitTurn to prevent demand-oscillation livelock
    // and suppress duplicate grants for turns already served (including across disk restore).
    [[nodiscard]] Status update_demand(const PermitDemand& demand);
    [[nodiscard]] std::optional<PermitDemand> peer_demand_for(NodeId peer_id) const;
    [[nodiscard]] std::optional<NodeId> select_demand_transfer_target() const;
    [[nodiscard]] Result<PermitFluxRecord> transfer_idle_slot_to_highest_demand(
        uint32_t local_ready_work = 0U);

    // Atomically prepare hysteresis-guarded transfers and invoke persist_fn(transfers, appended_out).
    // If persist_fn fails BEFORE storage append (appended_out == false), rolls back all
    // unpersisted slot, demand, and served-turn mutations cleanly.
    // If persist_fn fails AFTER storage append (appended_out == true, e.g. flush_and_sync failed),
    // keeps live memory aligned with the already-appended storage record (no rollback / no split-brain)
    // and sets *appended_on_error_out = true so the caller can gate broadcasts until sync succeeds.
    [[nodiscard]] Result<std::vector<PermitFluxRecord>> transfer_idle_slots_to_demands_durable(
        uint32_t local_ready_work,
        const std::function<Status(std::span<const PermitFluxRecord>, bool& appended_out)>&
            persist_fn,
        bool* appended_on_error_out = nullptr);

    // Seed a monotonic lower bound for local_demand_turn_ (e.g., epoch-based floor on restart)
    // so simultaneous double-restarts never collide with peer served_peer_turns_.
    void seed_demand_turn_floor(PermitTurn floor_turn) noexcept;

    // Mark failed_node_id as fenced (purging cached demand/served-turn state) without
    // reclaiming unconfirmed slots.
    void mark_peer_fenced(NodeId failed_node_id);

    // Clear a peer's fenced status after confirmed rejoin under a higher boot_id.
    void clear_fenced_peer(NodeId node_id);

    // Record an authenticated peer boot_id. When boot_id strictly advances above a
    // previously observed live boot_id, or on first authenticated boot_id arrival for a
    // previously fenced peer, clear stale demand/served-turn/fenced state.
    void note_peer_boot_id(NodeId peer_id, uint64_t boot_id);

    // Return locally owned slots whose sink claim has not yet been confirmed.
    [[nodiscard]] std::vector<PermitFluxRecord> unconfirmed_local_fluxes() const;

    // Leaderless symmetric failover: when local_node_id is in alive_nodes, propose higher
    // node-disjoint ballots and handoff_seq for all slots currently owned by failed_node_id.
    // Live peers' in-flight slots remain untouched (zero global drain freeze).
    // Caller MUST confirm each proposed slot via SinkInterface::try_claim_slot and
    // persist+fsync the confirmed records before broadcasting or executing.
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
        uint32_t executions_since_claim{0U};
    };

    void apply_flux_locked(const PermitFluxRecord& flux);
    [[nodiscard]] std::optional<NodeId> select_demand_target_locked() const;
    [[nodiscard]] Result<PermitFluxRecord> transfer_one_idle_slot_locked(
        uint32_t local_ready_work,
        bool* was_surplus_out = nullptr);

    mutable std::mutex mutex_{};
    PermitFieldConfig config_{};
    PermitTurn local_demand_turn_{0};
    uint32_t last_reported_deficit_{0U};
    bool demand_cycle_dirty_{false};
    std::size_t acquire_cursor_{0U};
    std::size_t yield_cursor_{0U};
    NodeId transfer_peer_cursor_{kInvalidNodeId};
    uint64_t next_lease_id_{1U};
    std::vector<SlotState> slots_{};
    std::unordered_map<NodeId, PermitDemand> peer_demands_{};
    std::unordered_map<NodeId, PermitTurn> served_peer_turns_{};
    std::unordered_map<NodeId, uint64_t> peer_boot_ids_{};
    std::unordered_set<NodeId> fenced_peers_{};
};

}  // namespace field_engine
