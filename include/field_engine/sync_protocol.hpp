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
#include <utility>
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
    SlabPullReq = 8,
    RecoverySyncReq = 9,
    RecoverySyncSnap = 10,
};

inline constexpr std::size_t kFrontierHeartbeatPayloadBytes = 84U;
inline constexpr std::size_t kSlabPullReqPayloadBytes = 32U;
inline constexpr std::size_t kRecoverySyncReqPayloadBytes = 24U;

inline constexpr uint8_t kUdpFrameFlagRelayedOriginBootId = 0x01U;

inline constexpr uint32_t kFrontierFlagHasUnsettled = 1U << 0U;
inline constexpr uint32_t kFrontierFlagActiveParticipant = 1U << 1U;

// Explicit FieldSlabHeader::flags bits for read-only anti-entropy / chunked observer recovery.
inline constexpr uint16_t kSlabFlagFullStateSnapshot = 0x0001U;
inline constexpr uint16_t kSlabFlagRecoveryPrefixChunk = 0x0002U;
inline constexpr uint16_t kSlabFlagChunkedSnapshot = 0x0004U;
inline constexpr uint16_t kSlabFlagExtendedChunkCount = 0x0008U;
inline constexpr unsigned kSlabChunkCountShift = 4U;
inline constexpr uint32_t kMaxRecoveryPrefixChunks = 65535U;
inline constexpr uint32_t kMaxRecoveryChunks = kMaxRecoveryPrefixChunks + 1U;

// Compact 84-byte frontier heartbeat payload (172-byte total authenticated UDP frame,
// single datagram even at MTU=216). Carries one round-robin advertised-origin tuple so
// surviving peers can advertise buffered progress for non-Alive origins without blind probes.
struct FrontierHeartbeatPayload {
    uint64_t report_seq{0};
    BucketId sealed_bucket{0};
    BucketId min_unsettled_bucket{0};
    SlabSeq latest_local_slab_seq{0};
    BucketId confirmed_gc_watermark{0};
    PermitTurn permit_demand_turn{0};
    uint32_t wanted_permits{0};
    uint32_t flags{0};
    uint64_t state_digest{0};
    NodeId advertised_origin_id{kInvalidNodeId};
    uint64_t advertised_origin_boot_id{0};
    SlabSeq advertised_contiguous_seq{0};
};

// Gate for excluding a confirmed-Fenced peer from online global GC watermark advancement.
// A Fenced peer may be excluded ONLY when live progress has been observed for that peer
// (so 0/0 is never mistaken for zero gap when a peer has never been heard from) AND no
// replication gap is known for it (contiguous_rx_seq >= highest_observed_seq and zero
// pending out-of-order seqs).
[[nodiscard]] constexpr bool can_exclude_fenced_peer_from_gc(
    PeerHealthState health,
    bool peer_progress_observed,
    SlabSeq contiguous_rx_seq,
    SlabSeq highest_observed_seq,
    bool has_pending_out_of_order_seqs) noexcept {
    if (health != PeerHealthState::Fenced || !peer_progress_observed) {
        return false;
    }
    if (has_pending_out_of_order_seqs || contiguous_rx_seq < highest_observed_seq) {
        return false;
    }
    return true;
}

// Compact 32-byte on-demand slab pull request payload (120-byte total authenticated UDP frame).
struct SlabPullReqPayload {
    NodeId origin_node_id{kInvalidNodeId};
    uint32_t max_slabs{0};
    SlabSeq from_slab_seq{0};
    SlabSeq to_slab_seq{0};
    uint64_t origin_boot_id{0};
};

// Gate for accepting sequence progress from a relayed SlabChunk (origin != sender).
// A live restarted origin repairs directly from its own authenticated sender_boot_id;
// relayed chunks only advance origin sequence tracking while the origin is non-Alive
// (Suspect/TakingOver/Fenced) and boot_id (when known) does not conflict.
[[nodiscard]] constexpr bool should_accept_relayed_slab_seq(
    PeerHealthState origin_health,
    NodeId slab_origin,
    NodeId frame_sender,
    uint64_t expected_origin_boot_id = 0ULL,
    uint64_t relayed_origin_boot_id = 0ULL) noexcept {
    if (slab_origin == frame_sender) {
        return true;
    }
    if (origin_health == PeerHealthState::Alive) {
        return false;
    }
    if (expected_origin_boot_id != 0ULL &&
        relayed_origin_boot_id != expected_origin_boot_id) {
        return false;
    }
    return true;
}

// Compact 24-byte leaderless recovery sync request payload (112-byte total authenticated UDP frame).
struct RecoverySyncReqPayload {
    uint64_t req_nonce{0};
    BucketId known_gc_watermark{0};
    SlabSeq requester_latest_slab_seq{0};
};

[[nodiscard]] std::array<uint8_t, kFrontierHeartbeatPayloadBytes> encode_frontier_heartbeat(
    const FrontierHeartbeatPayload& payload) noexcept;
[[nodiscard]] Result<FrontierHeartbeatPayload> decode_frontier_heartbeat(
    std::span<const uint8_t> bytes) noexcept;

[[nodiscard]] std::array<uint8_t, kSlabPullReqPayloadBytes> encode_slab_pull_req(
    const SlabPullReqPayload& payload) noexcept;
[[nodiscard]] Result<SlabPullReqPayload> decode_slab_pull_req(
    std::span<const uint8_t> bytes) noexcept;

[[nodiscard]] std::array<uint8_t, kRecoverySyncReqPayloadBytes> encode_recovery_sync_req(
    const RecoverySyncReqPayload& payload) noexcept;
[[nodiscard]] Result<RecoverySyncReqPayload> decode_recovery_sync_req(
    std::span<const uint8_t> bytes) noexcept;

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
    // When appended_out != nullptr, sets *appended_out = true immediately after append_slab
    // succeeds (before flush_and_sync) so callers can distinguish append failure (safe rollback)
    // from sync-only failure (must keep memory aligned and fail-stop without broadcasting).
    [[nodiscard]] Result<std::vector<std::vector<uint8_t>>> prepare_durable_outbound(
        StorageBackend& storage,
        const FieldSlab& slab,
        UdpMessageKind kind,
        bool* appended_out = nullptr);

    // Exact maximum encoded FieldSlab wire size allowed by the configured MTU and reassembly caps.
    [[nodiscard]] std::size_t max_slab_wire_bytes() const noexcept;

    // Partition confirmed takeover handoffs, reclaimed permit fluxes, and unassigned
    // known_seq_vector carriers into MTU-bounded FenceNotice slabs strictly within
    // max_slab_wire_bytes() without duplicating known_seq_vector across buckets.
    [[nodiscard]] Result<std::vector<FieldSlab>> build_mtu_bounded_fence_slabs(
        std::span<const OwnershipLeaseRecord> confirmed_handoffs,
        std::span<const PermitFluxRecord> confirmed_fluxes,
        const StateField& state,
        HorizonLane lane,
        UtcMs created_utc_ms) const;

    // Sign a single non-mutating control datagram without writing to storage.
    // Role gates: Heartbeat & SlabPullReq require ActiveParticipant; RecoverySyncReq
    // requires ColdStartObserver.
    [[nodiscard]] Result<std::vector<uint8_t>> prepare_control_frame(
        UdpMessageKind kind,
        std::span<const uint8_t> payload);

    // Frame an already-persisted slab (SlabChunk) or read-only RecoverySyncSnap for
    // on-demand pull / observer recovery without writing duplicate records to storage.
    // When relayed_origin_boot_id != 0 for a relayed slab, stamps the authenticated
    // origin boot_id in the UDP frame header (kUdpFrameFlagRelayedOriginBootId).
    // Requires ActiveParticipant role.
    [[nodiscard]] Result<std::vector<std::vector<uint8_t>>> prepare_read_only_slab_frames(
        const FieldSlab& slab,
        UdpMessageKind kind,
        uint64_t relayed_origin_boot_id = 0ULL);

    // Frame a full-state snapshot for read-only recovery. When the encoded slab exceeds
    // the single-slab fragment/reassembly budget (e.g., small MTU), splits non-permit
    // records into bounded prefix SlabChunk slabs (slab_seq=0, kSlabFlagRecoveryPrefixChunk)
    // followed by a compact final RecoverySyncSnap carrying all PermitFluxRecords.
    // Requires ActiveParticipant role.
    [[nodiscard]] Result<std::vector<std::vector<uint8_t>>> prepare_chunked_recovery_frames(
        const FieldSlab& full_snapshot_slab);

    // Authenticate HMAC-SHA256 tag (over zero-filled hmac field + payload) and enforce
    // per-peer sender_boot_id replay window.
    [[nodiscard]] Result<DecodedUdpFrame> verify_and_decode_inbound(
        std::span<const uint8_t> datagram);
    [[nodiscard]] Result<DecodedUdpFrame> verify_and_decode_inbound(
        std::span<const uint8_t> datagram,
        UtcMs now_utc_ms);

    // Feed an already-authenticated slab fragment into the bounded FragmentReassemblyTable
    // and verify full FieldSlab dual CRC32C upon completion.
    [[nodiscard]] Result<std::optional<FieldSlab>> feed_verified_slab_frame(
        const DecodedUdpFrame& frame,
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

    [[nodiscard]] BucketId confirmed_gc_watermark() const noexcept;
    void advance_confirmed_gc_watermark(BucketId new_watermark) noexcept;
    [[nodiscard]] uint64_t peer_boot_id(NodeId peer_id) const noexcept;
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
        UdpMessageKind kind,
        uint8_t header_flags = 0U,
        uint64_t header_meta_override = 0ULL);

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
    UtcMs last_recovery_batch_utc_ms_{0LL};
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

// Streaming semilattice assembly for single or multi-chunk recovery snapshots.
// Joins every unique chunk index (0..total_chunks-1) directly into an embedded StateField
// and drops the raw chunk immediately (zero raw-slab memory cliff), binding chunks strictly
// by (origin_node_id, batch_utc_ms, chunk_index, total_chunks).
class ChunkedRecoveryAssembly {
public:
    explicit ChunkedRecoveryAssembly(StateFieldConfig state_cfg = {});

    void reset();
    [[nodiscard]] Status feed_chunk(const FieldSlab& chunk);

    [[nodiscard]] bool has_batch() const noexcept { return has_batch_; }
    [[nodiscard]] bool is_complete() const noexcept { return complete_; }
    [[nodiscard]] NodeId origin_node_id() const noexcept { return origin_node_id_; }
    [[nodiscard]] UtcMs batch_utc_ms() const noexcept { return batch_utc_ms_; }
    [[nodiscard]] uint32_t total_chunks() const noexcept { return total_chunks_; }
    [[nodiscard]] uint32_t received_count() const noexcept { return received_count_; }
    [[nodiscard]] SlabSeq final_slab_seq() const noexcept { return final_slab_seq_; }
    [[nodiscard]] const StateField& assembled_state() const noexcept { return assembled_state_; }
    [[nodiscard]] const std::vector<PermitFluxRecord>& permits() const noexcept { return permits_; }

    // Build a verified ObserverBootstrapSnapshot from the completed assembly.
    [[nodiscard]] Result<ObserverBootstrapSnapshot> build_bootstrap_snapshot(
        BucketId sink_gc_watermark) const;

    // Export the completed semilattice state + permit fluxes as a single snapshot slab.
    [[nodiscard]] Result<FieldSlab> export_assembled_snapshot(
        HorizonLane lane,
        UtcMs now_utc_ms) const;

private:
    StateFieldConfig state_cfg_{};
    NodeId origin_node_id_{kInvalidNodeId};
    UtcMs batch_utc_ms_{0LL};
    uint32_t total_chunks_{0U};
    uint32_t received_count_{0U};
    uint32_t expected_prefix_mod_{0U};
    std::vector<bool> received_idx_{};
    StateField assembled_state_;
    std::vector<PermitFluxRecord> permits_{};
    SlabSeq final_slab_seq_{0ULL};
    bool has_batch_{false};
    bool extended_batch_{false};
    bool final_received_{false};
    bool complete_{false};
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

enum class OriginBootSource : uint8_t {
    None = 0,
    UnverifiedDisk = 1,
    Relayed = 2,
    Direct = 3,
};

struct VerifiedBootWalFloor {
    uint64_t boot_id{0ULL};
    std::size_t near_wal_index{0U};
    std::size_t far_wal_index{0U};
};

struct OriginBootObservation {
    bool accepted{false};
    bool state_reset_required{false};
    uint64_t active_boot_id{0ULL};
    OriginBootSource source{OriginBootSource::None};
};

// Unified per-origin boot authority and verified WAL pull floor table.
// Tracks direct and relayed origin boot IDs in a single authoritative table so that:
//   - direct contact supersedes any mismatched relayed or unverified disk boot and triggers
//     a clean per-origin state reset;
//   - stale or mismatched relays are rejected before dedup, persistence, or state absorption;
//   - WAL pull fallback remains available for slabs persisted under the current verified boot
//     (at or above the recorded per-lane WAL floor) while never exposing pre-rotation slabs.
class OriginBootTable {
public:
    void note_wal_slab_present(const FieldSlab& slab);
    void mark_unverified_disk(NodeId origin_node_id);
    void reset_boots_preserve_wal_counts();

    [[nodiscard]] OriginBootObservation observe_boot(NodeId origin_node_id,
                                                     uint64_t boot_id,
                                                     bool is_direct);

    [[nodiscard]] uint64_t verified_boot_for(NodeId origin_node_id) const noexcept;
    [[nodiscard]] bool has_verified_boot(NodeId origin_node_id) const noexcept;
    [[nodiscard]] OriginBootSource source_for(NodeId origin_node_id) const noexcept;

    [[nodiscard]] std::optional<VerifiedBootWalFloor> wal_floor_for(
        NodeId origin_node_id,
        uint64_t requested_boot_id = 0ULL) const noexcept;

private:
    struct OriginWalCounts {
        std::size_t near_count{0U};
        std::size_t far_count{0U};
    };

    struct OriginBootEntry {
        OriginBootSource source{OriginBootSource::None};
        uint64_t boot_id{0ULL};
        VerifiedBootWalFloor wal_floor{};
    };

    std::unordered_map<NodeId, OriginWalCounts> wal_counts_{};
    std::unordered_map<NodeId, OriginBootEntry> entries_{};
};

// Select up to max_slabs non-snapshot delta slabs for origin_node_id starting at from_slab_seq
// (and <= to_slab_seq when non-zero) whose per-lane WAL index is at or above wal_floor.
// Returns an empty vector if from_slab_seq itself is not present at or above wal_floor.
[[nodiscard]] std::vector<FieldSlab> select_verified_wal_pull_slabs(
    std::vector<FieldSlab>& scanned_slabs,
    NodeId origin_node_id,
    const VerifiedBootWalFloor& wal_floor,
    SlabSeq from_slab_seq,
    SlabSeq to_slab_seq,
    uint32_t max_slabs);

}  // namespace field_engine
