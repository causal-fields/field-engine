#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "field_engine/crypto_crc.hpp"
#include "field_engine/field_slab.hpp"
#include "field_engine/permit_field.hpp"
#include "field_engine/state_field.hpp"
#include "field_engine/storage_backend.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

// Endian-safe literal wire magic bytes ("FEU1") — zero byte-order reversal.
inline constexpr std::array<uint8_t, 4> kUdpFrameMagic{'F', 'E', 'U', '1'};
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
    TakingOver = 2,
    Fenced = 3,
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

// Fixed 88-byte authenticated UDP header.
// Wire encoding:
//   - magic bytes [0..3] are literal wire order {'F','E','U','1'};
//   - all multi-byte integers are canonical little-endian;
//   - HMAC-SHA256 covers the 88-byte serialized header with bytes [56..87]
//     (the hmac_sha256 field) zero-filled, concatenated immediately with the
//     payload_bytes fragment bytes ([0..payload_bytes-1]).
struct UdpFrameHeader {
    std::array<uint8_t, 4> magic{kUdpFrameMagic};
    uint16_t version{kUdpProtocolVersion};
    uint8_t kind{static_cast<uint8_t>(UdpMessageKind::Heartbeat)};
    uint8_t flags{0};
    NodeId sender_node_id{kInvalidNodeId};
    uint32_t payload_bytes{0};
    uint64_t sender_boot_id{0};
    uint64_t packet_seq{0};
    EpochGen sender_epoch_gen{0};
    uint64_t slab_id{0};
    uint16_t frag_idx{0};
    uint16_t frag_count{1U};
    uint32_t total_payload_len{0};
    HmacSha256Tag hmac_sha256{};
};

static_assert(std::is_standard_layout_v<UdpFrameHeader>,
              "UdpFrameHeader must be standard-layout");
static_assert(sizeof(UdpFrameHeader) == 88U,
              "UdpFrameHeader must remain exactly 88 bytes");
static_assert(offsetof(UdpFrameHeader, magic) == 0U);
static_assert(offsetof(UdpFrameHeader, sender_node_id) == 8U);
static_assert(offsetof(UdpFrameHeader, payload_bytes) == 12U);
static_assert(offsetof(UdpFrameHeader, sender_boot_id) == 16U);
static_assert(offsetof(UdpFrameHeader, packet_seq) == 24U);
static_assert(offsetof(UdpFrameHeader, sender_epoch_gen) == 32U);
static_assert(offsetof(UdpFrameHeader, slab_id) == 40U);
static_assert(offsetof(UdpFrameHeader, frag_idx) == 48U);
static_assert(offsetof(UdpFrameHeader, frag_count) == 50U);
static_assert(offsetof(UdpFrameHeader, total_payload_len) == 52U);
static_assert(offsetof(UdpFrameHeader, hmac_sha256) == 56U);

// Per-peer replay protection window scoped by monotonic sender_boot_id.
// MUST only be consulted AFTER HMAC-SHA256 verification succeeds:
//   - sender_boot_id > peer_boot_id: advance peer_boot_id, reset window, accept
//   - sender_boot_id < peer_boot_id: reject (ReplayDetected)
//   - sender_boot_id == peer_boot_id: 1024-packet sliding bitmap check
//     (seen_bitmap mirrors seen_words[0] for backward compatibility).
struct ReplayWindowState {
    uint64_t peer_boot_id{0};
    uint64_t highest_seq{0};
    uint64_t seen_bitmap{0};
    std::array<uint64_t, 16U> seen_words{};

    [[nodiscard]] bool accept(uint64_t sender_boot_id, uint64_t packet_seq) noexcept;
};

struct DecodedUdpFrame {
    UdpFrameHeader header{};
    std::vector<uint8_t> payload{};
};

struct FragmentReassemblyConfig {
    std::size_t max_in_flight_slabs{256U};
    std::size_t max_total_buffered_bytes{16U * 1024U * 1024U};
    uint16_t max_fragments_per_slab{1024U};
    int64_t reassembly_timeout_ms{5000LL};
};

struct ReassemblyKey {
    NodeId sender_node_id{kInvalidNodeId};
    uint64_t sender_boot_id{0};
    uint64_t slab_id{0};

    [[nodiscard]] constexpr bool operator==(const ReassemblyKey&) const noexcept = default;
};

struct ReassemblyKeyHash {
    [[nodiscard]] constexpr std::size_t operator()(const ReassemblyKey& key) const noexcept {
        uint64_t h = static_cast<uint64_t>(key.sender_node_id) ^
                     (key.sender_boot_id * 0x9E3779B97F4A7C15ULL) ^
                     (key.slab_id * 0xBF58476D1CE4E5B9ULL);
        h ^= h >> 30U;
        h *= 0x94D049BB133111EBULL;
        h ^= h >> 31U;
        return static_cast<std::size_t>(h);
    }
};

// Bounded UDP fragment reassembly table.
// Enforces:
//   1. Per-frame HMAC-SHA256 verification happens BEFORE buffering any fragment.
//   2. Memory and entry caps prevent unauthenticated/partial-fragment DoS.
//   3. Full FieldSlab dual CRC32C is verified via decode_slab() after reassembly
//      before the caller absorbs the slab into StateField or PermitField.
class FragmentReassemblyTable {
public:
    explicit FragmentReassemblyTable(FragmentReassemblyConfig config = {});

    // Insert one HMAC-verified fragment. Returns:
    //   - Ok + std::optional<FieldSlab>{slab} once all fragments arrive and pass CRC32C;
    //   - Ok + std::nullopt while awaiting additional fragments;
    //   - Error (CorruptedFrame / ChecksumMismatch / FragmentBufferFull / InvalidArgument).
    [[nodiscard]] Result<std::optional<FieldSlab>> insert_verified_fragment(
        const DecodedUdpFrame& frame,
        UtcMs now_utc_ms);

    std::size_t evict_expired(UtcMs now_utc_ms) noexcept;

    [[nodiscard]] std::size_t active_entries() const noexcept;
    [[nodiscard]] std::size_t buffered_bytes() const noexcept;

private:
    struct Entry {
        uint16_t frag_count{0};
        uint16_t received_count{0};
        uint32_t total_payload_len{0};
        UtcMs first_seen_utc_ms{0};
        std::vector<std::vector<uint8_t>> fragments{};
        std::vector<uint8_t> received_mask{};
    };

    FragmentReassemblyConfig config_{};
    std::size_t total_buffered_bytes_{0};
    std::unordered_map<ReassemblyKey, Entry, ReassemblyKeyHash> entries_{};
};

// Verified state snapshot required to transition a cold-restarted node from
// ColdStartObserver to ActiveParticipant without epoch, watermark, task, revoke,
// coalesce watermark, cursor, lease, or permit ledger amnesia.
struct ObserverBootstrapSnapshot {
    EpochGen observed_epoch_gen{0};
    BucketId observed_gc_watermark{0};
    std::vector<TaskRecord> unsettled_tasks{};
    std::vector<RevokeTombstoneRecord> unsettled_revokes{};
    std::vector<CoalesceWatermarkRecord> active_coalesce_watermarks{};
    std::vector<EntityKnownSeq> known_seq_vector{};
    std::vector<EntityCursorRecord> active_cursors{};
    std::vector<OwnershipLeaseRecord> bucket_leases{};
    std::vector<PermitFluxRecord> permit_flux_ledger{};
    bool verified_from_cluster_and_sink{false};
};

struct PeerUnsettledBoundReport {
    uint64_t peer_boot_id{0};
    uint64_t report_seq{0};
    BucketId peer_sealed_bucket{0};
    std::optional<BucketId> min_unsettled_bucket{};
    UtcMs observed_utc_ms{0};
};

struct SyncProtocolConfig {
    // Valid node IDs MUST satisfy is_valid_ballot_node_id() ([1, 0xFFFF]);
    // kInvalidNodeId (0) is reserved as unassigned sentinel and rejected by validation.
    NodeId local_node_id{kInvalidNodeId};
    uint64_t local_boot_id{1U};
    std::array<uint8_t, 32U> shared_hmac_key{};
    int64_t heartbeat_interval_ms{200LL};
    int64_t suspect_timeout_ms{800LL};
    int64_t fence_timeout_ms{2000LL};
    std::size_t rebalance_hysteresis{kRebalanceHysteresisDelta};
    // Safe per-fragment payload cap: 88B header + 1112B payload = 1200B UDP datagram.
    std::size_t max_udp_payload_bytes{1112U};
    FragmentReassemblyConfig reassembly_config{};
    // Known cluster membership (including peers that have not yet spoken);
    // GC watermark cannot advance while any non-Fenced member has not reported.
    std::vector<NodeId> cluster_members{};
};

// Decentralized peer synchronization coordinator implementing:
// - Authenticated UDP framing (self-contained HMAC-SHA256) + sender_boot_id replay protection
// - Unconditional polymorphic fsync-before-send (append_slab -> flush_and_sync -> fragment & sign)
// - Bounded MTU fragmentation & reassembly with full-slab dual CRC32C verification
// - Mass-1 ownership rebalancing with +2 hysteresis
// - Suspect-Probe-Fence failover carrying full known_seq vectors & node-disjoint ballots
// - Contiguous global GC watermark aggregation across all un-fenced peers
// - Non-bypassable Cold-Start Observer Guard with explicit initial-cluster bring-up path
// - Durable disk crash-recovery state injection and inbound slab lease synchronization
class SyncCoordinator {
public:
    // config.local_node_id MUST satisfy is_valid_ballot_node_id() ([1, 0xFFFF]).
    explicit SyncCoordinator(SyncProtocolConfig config, bool start_as_observer);

    [[nodiscard]] NodeRoleState role_state() const noexcept;
    [[nodiscard]] bool can_participate_in_writes() const noexcept;

    // Explicit clean initial-cluster bring-up path (distinct from cold-restart rejoin).
    // Allowed ONLY when bootstrapping a brand-new cluster with empty durable/sink state.
    [[nodiscard]] Status bootstrap_initial_cluster(BucketId initial_gc_watermark = 0);

    // Transition a cold-restarted node from ColdStartObserver to ActiveParticipant ONLY
    // after absorbing all 7 verified state components via monotone join (⊔):
    //   1. unsettled_tasks
    //   2. unsettled_revokes
    //   3. active_coalesce_watermarks
    //   4. known_seq_vector
    //   5. active_cursors
    //   6. bucket_leases (into both StateField and SyncCoordinator::bucket_leases_)
    //   7. permit_flux_ledger (into PermitField)
    // Also advances local_epoch_gen_ and confirmed_gc_watermark_ monotonically before
    // promoting role_state_ to ActiveParticipant.
    [[nodiscard]] Status complete_observer_bootstrap(const ObserverBootstrapSnapshot& snapshot,
                                                     StateField& state,
                                                     PermitField& permits,
                                                     UtcMs now_utc_ms = 0LL);
    // Persist-before-visible variant: after validation and the staged join succeed, appends
    // source_slab and runs storage.flush_and_sync() BEFORE absorbing permits, committing live
    // state or promoting the role. On any storage error the error is returned and state,
    // permits and role_state_ are left untouched.
    [[nodiscard]] Status complete_observer_bootstrap(const ObserverBootstrapSnapshot& snapshot,
                                                     StateField& state,
                                                     PermitField& permits,
                                                     StorageBackend& storage,
                                                     const FieldSlab& source_slab,
                                                     UtcMs now_utc_ms = 0LL);

    // Inject durable state recovered from SlabFileBackend::recover(...) into SyncCoordinator
    // (when start_as_observer == false after replaying all disk slabs into StateField and
    // PermitField). Syncs bucket_leases_ from state.all_bucket_leases(), updates
    // local_epoch_gen_ monotonically from recovered leases/local node ownership (preventing
    // empty leases or sender_epoch_gen == 0 after disk crash recovery), optionally absorbs
    // authoritative_cursors before enforcing confirmed_gc_watermark_, and rejects with
    // ObserverColdStart (without mutating state or role_state_) if GC pruning would sever
    // any surviving entity's causal predecessor chain.
    [[nodiscard]] Status restore_recovered_state(
        StateField& state,
        BucketId sink_confirmed_gc_watermark,
        std::span<const EntityCursorRecord> authoritative_cursors = {},
        UtcMs now_utc_ms = 0LL);
    [[nodiscard]] Status restore_recovered_state(
        StateField& state,
        const PermitField& permits,
        BucketId sink_confirmed_gc_watermark,
        std::span<const EntityCursorRecord> authoritative_cursors = {},
        UtcMs now_utc_ms = 0LL);

    // Register a known cluster member so GC cannot advance until it reports or is Fenced.
    [[nodiscard]] Status register_cluster_member(NodeId peer_id);

    // Explicitly transition a TakingOver peer to Fenced ONLY after sink-confirmed
    // bucket lease handoff and permit slot takeover have completed.
    [[nodiscard]] Status confirm_peer_fenced(NodeId peer_id);

    // Re-admit a previously Fenced peer when it rejoins with a strictly newer boot_id.
    [[nodiscard]] Status confirm_peer_rejoin(NodeId peer_id,
                                             uint64_t new_boot_id,
                                             UtcMs now_utc_ms);

    // Absorb all OwnershipLeaseRecord entries from an inbound or recovered FieldSlab into
    // SyncCoordinator::bucket_leases_ using max(epoch_gen) ownership and unconditional
    // component-wise max(known_seq_vector), advancing local_epoch_gen_ monotonically so
    // SyncCoordinator and StateField remain strictly aligned.
    [[nodiscard]] Status absorb_slab_leases(const FieldSlab& slab);

    // Unconditionally enforce append_slab -> storage.flush_and_sync() -> MTU-bounded
    // fragmented authenticated datagrams before returning frames to the UDP socket layer.
    // No config bypass switch exists; persistence barrier is polymorphic via StorageBackend.
    [[nodiscard]] Result<std::vector<std::vector<uint8_t>>> prepare_durable_outbound(
        StorageBackend& storage,
        const FieldSlab& slab,
        UdpMessageKind kind);

    // Authenticate HMAC-SHA256 tag (over zero-filled hmac field + payload) and enforce
    // per-peer sender_boot_id replay window.
    [[nodiscard]] Result<DecodedUdpFrame> verify_and_decode_inbound(
        std::span<const uint8_t> datagram);
    [[nodiscard]] Result<DecodedUdpFrame> verify_and_decode_inbound(
        std::span<const uint8_t> datagram,
        UtcMs now_utc_ms);

    // End-to-end authenticated slab receive: verify per-frame HMAC and replay window,
    // buffer into the bounded FragmentReassemblyTable, and verify full FieldSlab CRC32C
    // before returning the complete slab for absorption.
    [[nodiscard]] Result<std::optional<FieldSlab>> receive_authenticated_slab_datagram(
        std::span<const uint8_t> datagram,
        UtcMs now_utc_ms);

    // Mass-1 ownership hysteresis check: transfer only when source_load >= target_load + 2.
    [[nodiscard]] bool should_rebalance(std::size_t source_load,
                                        std::size_t target_load) const noexcept;

    // Construct OwnershipLeaseRecords for buckets formerly owned by failed_node_id,
    // advancing each bucket's ballot strictly via next_ballot_above(cur, local_node_id)
    // and attaching the complete known_seq vector to avoid cross-bucket GC deadlocks.
    [[nodiscard]] std::vector<OwnershipLeaseRecord> build_fence_handoff(
        NodeId failed_node_id,
        const std::vector<BucketId>& affected_buckets,
        const StateField& state) const;

    // Lookup locally tracked ownership lease for bucket_id.
    [[nodiscard]] std::optional<OwnershipLeaseRecord> lease_for(BucketId bucket_id) const;

    // Record a peer's reported min_unsettled_bucket (std::nullopt means zero unsettled).
    void record_peer_unsettled_bound(NodeId peer_id,
                                     std::optional<BucketId> min_unsettled_bucket,
                                     UtcMs now_utc_ms);
    void record_peer_unsettled_bound(NodeId peer_id,
                                     const PeerUnsettledBoundReport& report);

    // Seal local new-write admission monotonically up to now_utc_ms and build a
    // self-consistent PeerUnsettledBoundReport for peer GC watermark aggregation.
    // Returns ObserverColdStart when the coordinator is not yet an ActiveParticipant.
    [[nodiscard]] Result<PeerUnsettledBoundReport> build_local_unsettled_bound_report(
        StateField& local_state,
        UtcMs now_utc_ms,
        uint64_t report_seq) const noexcept;

    // Aggregate local and all un-fenced peers' unsettled lower bounds to compute the
    // highest contiguous, globally settled bucket watermark (never jumps over any
    // unsettled bucket or any un-fenced peer whose lower bound has not been reported).
    [[nodiscard]] std::optional<BucketId> compute_contiguous_gc_watermark(
        const StateField& local_state,
        BucketId current_sealed_bucket) const noexcept;

    [[nodiscard]] PeerHealthState peer_health(NodeId peer_id) const noexcept;
    void record_peer_heartbeat(NodeId peer_id, UtcMs now_utc_ms);
    void evaluate_peer_timeouts(UtcMs now_utc_ms);
    std::size_t evict_expired_fragments(UtcMs now_utc_ms) noexcept;

private:
    struct PeerTracker {
        PeerHealthState health{PeerHealthState::Alive};
        UtcMs last_heard_utc_ms{0};
        ReplayWindowState replay_window{};
        bool has_reported_unsettled_bound{false};
        uint64_t bound_boot_id{0};
        uint64_t bound_report_seq{0};
        UtcMs bound_observed_utc_ms{0};
        std::optional<BucketId> peer_sealed_bucket{};
        std::optional<BucketId> min_unsettled_bucket{};
    };

    [[nodiscard]] std::vector<std::vector<uint8_t>> frame_encoded_slab(
        const std::vector<uint8_t>& encoded,
        uint16_t frag_count,
        UdpMessageKind kind);

    [[nodiscard]] Status restore_recovered_state_impl(
        StateField& state,
        const PermitField* permits,
        BucketId sink_confirmed_gc_watermark,
        std::span<const EntityCursorRecord> authoritative_cursors,
        UtcMs now_utc_ms);

    SyncProtocolConfig config_{};
    NodeRoleState role_state_{NodeRoleState::ColdStartObserver};
    EpochGen local_epoch_gen_{0};
    BucketId confirmed_gc_watermark_{0};
    uint64_t next_packet_seq_{1U};
    uint64_t next_slab_id_{1U};
    std::unordered_map<BucketId, OwnershipLeaseRecord> bucket_leases_{};
    std::unordered_map<NodeId, PeerTracker> peers_{};
    std::unordered_set<NodeId> cluster_members_{};
    FragmentReassemblyTable reassembly_table_{};

    [[nodiscard]] Status complete_observer_bootstrap_impl(const ObserverBootstrapSnapshot& snapshot,
                                                          StateField& state,
                                                          PermitField& permits,
                                                          StorageBackend* storage,
                                                          const FieldSlab* source_slab,
                                                          UtcMs now_utc_ms);
};

// Durable-intent barrier for externally visible actions (e.g. fence takeover):
// persists intent_slab through the non-bypassable prepare_durable_outbound fsync path and
// invokes external_action ONLY after persistence succeeded. On failure external_action
// is never invoked and the persistence status is returned unchanged.
template <typename ExternalAction>
[[nodiscard]] Result<std::vector<std::vector<uint8_t>>> persist_intent_then(
    SyncCoordinator& sync,
    StorageBackend& storage,
    const FieldSlab& intent_slab,
    UdpMessageKind kind,
    ExternalAction&& external_action) {
    auto frames = sync.prepare_durable_outbound(storage, intent_slab, kind);
    if (frames.ok()) {
        external_action();
    }
    return frames;
}

}  // namespace field_engine
