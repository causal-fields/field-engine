#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <unordered_map>
#include <vector>

#include "field_engine/crypto_crc.hpp"
#include "field_engine/field_slab.hpp"
#include "field_engine/state_field.hpp"
#include "field_engine/storage_backend.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

inline constexpr uint32_t kUdpFrameMagic = 0x46455531U;  // "FEU1"
inline constexpr uint16_t kUdpProtocolVersion = 1U;

enum class NodeRoleState : uint8_t {
    ColdStartObserver = 0,
    ActiveParticipant = 1,
    Suspected = 2,
    Fenced = 3,
};

enum class PeerHealthState : uint8_t {
    Alive = 0,
    Suspect = 1,
    Fenced = 2,
};

enum class UdpMessageKind : uint8_t {
    Heartbeat = 1,
    ProbePing = 2,
    ProbeAck = 3,
    SlabChunk = 4,
    OwnershipHandoff = 5,
    FenceNotice = 6,
    PermitFluxTransfer = 7,
};

// Fixed 64-byte authenticated UDP header (little-endian).
struct UdpFrameHeader {
    uint32_t magic{kUdpFrameMagic};
    uint16_t version{kUdpProtocolVersion};
    uint8_t kind{static_cast<uint8_t>(UdpMessageKind::Heartbeat)};
    uint8_t flags{0};
    NodeId sender_node_id{0};
    uint32_t payload_bytes{0};
    uint64_t packet_seq{0};
    EpochGen sender_epoch_gen{0};
    HmacSha256Tag hmac_sha256{};
};

static_assert(sizeof(UdpFrameHeader) == 64U, "UdpFrameHeader must remain exactly 64 bytes");

struct ReplayWindowState {
    uint64_t highest_seq{0};
    uint64_t seen_bitmap{0};

    [[nodiscard]] bool accept(uint64_t seq) noexcept;
};

struct SyncProtocolConfig {
    NodeId local_node_id{0};
    std::array<uint8_t, 32U> shared_hmac_key{};
    int64_t heartbeat_interval_ms{200LL};
    int64_t suspect_timeout_ms{800LL};
    int64_t fence_timeout_ms{2000LL};
    std::size_t rebalance_hysteresis{kRebalanceHysteresisDelta};
    bool require_fsync_before_send{true};
    std::size_t max_udp_payload_bytes{1200U};
};

struct DecodedUdpFrame {
    UdpFrameHeader header{};
    std::vector<uint8_t> payload{};
};

// Decentralized peer synchronization coordinator implementing:
// - Authenticated UDP framing (self-contained HMAC-SHA256) + replay protection
// - fsync-before-send durability ordering on handoffs/permits/fences
// - Mass-1 ownership rebalancing with +2 hysteresis
// - Suspect-Probe-Fence failover carrying full known_seq vectors
// - Cold-Start Observer Guard preventing epoch/watermark reset amnesia
class SyncCoordinator {
public:
    explicit SyncCoordinator(SyncProtocolConfig config, bool start_as_observer);

    [[nodiscard]] NodeRoleState role_state() const noexcept;
    [[nodiscard]] bool can_participate_in_writes() const noexcept;

    // Transition from ColdStartObserver to ActiveParticipant only after
    // absorbing current cluster epoch_gen and confirmed GC watermark.
    [[nodiscard]] Status complete_observer_bootstrap(EpochGen observed_epoch_gen,
                                                     BucketId observed_gc_watermark);

    // Enforce append_slab -> flush_and_sync -> sign-and-frame ordering
    // before handing a wire datagram to the UDP socket layer.
    [[nodiscard]] Result<std::vector<uint8_t>> prepare_durable_outbound(
        StorageBackend& storage,
        const FieldSlab& slab,
        UdpMessageKind kind);

    // Authenticate HMAC-SHA256 tag and check per-peer replay window.
    [[nodiscard]] Result<DecodedUdpFrame> verify_and_decode_inbound(
        std::span<const uint8_t> datagram);

    // Mass-1 ownership hysteresis check: transfer only when source_load >= target_load + 2.
    [[nodiscard]] bool should_rebalance(std::size_t source_load,
                                        std::size_t target_load) const noexcept;

    // Construct OwnershipLeaseRecords for buckets formerly owned by failed_node_id,
    // attaching the complete known_seq vector to avoid cross-bucket GC deadlocks.
    [[nodiscard]] std::vector<OwnershipLeaseRecord> build_fence_handoff(
        NodeId failed_node_id,
        const std::vector<BucketId>& affected_buckets,
        const StateField& state,
        EpochGen next_epoch_gen) const;

    [[nodiscard]] PeerHealthState peer_health(NodeId peer_id) const noexcept;
    void record_peer_heartbeat(NodeId peer_id, UtcMs now_utc_ms);
    void evaluate_peer_timeouts(UtcMs now_utc_ms);

private:
    struct PeerTracker {
        PeerHealthState health{PeerHealthState::Alive};
        UtcMs last_heard_utc_ms{0};
        ReplayWindowState replay_window{};
    };

    SyncProtocolConfig config_{};
    NodeRoleState role_state_{NodeRoleState::ColdStartObserver};
    EpochGen local_epoch_gen_{0};
    BucketId confirmed_gc_watermark_{0};
    uint64_t next_packet_seq_{1U};
    std::unordered_map<NodeId, PeerTracker> peers_{};
};

}  // namespace field_engine
