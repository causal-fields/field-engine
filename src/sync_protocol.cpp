#include "field_engine/sync_protocol.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <utility>
#include <vector>

namespace field_engine {
namespace {

inline constexpr std::size_t kUdpHeaderBytes = 88U;
inline constexpr std::size_t kUdpHmacOffset = 56U;

void write_u16_le(uint8_t* ptr, uint16_t value) noexcept {
    ptr[0] = static_cast<uint8_t>(value & 0xFFU);
    ptr[1] = static_cast<uint8_t>((value >> 8U) & 0xFFU);
}

void write_u32_le(uint8_t* ptr, uint32_t value) noexcept {
    ptr[0] = static_cast<uint8_t>(value & 0xFFU);
    ptr[1] = static_cast<uint8_t>((value >> 8U) & 0xFFU);
    ptr[2] = static_cast<uint8_t>((value >> 16U) & 0xFFU);
    ptr[3] = static_cast<uint8_t>((value >> 24U) & 0xFFU);
}

void write_u64_le(uint8_t* ptr, uint64_t value) noexcept {
    for (unsigned i = 0U; i < 8U; ++i) {
        ptr[i] = static_cast<uint8_t>((value >> (i * 8U)) & 0xFFULL);
    }
}

uint16_t read_u16_le(const uint8_t* ptr) noexcept {
    return static_cast<uint16_t>(ptr[0]) |
           static_cast<uint16_t>(static_cast<uint16_t>(ptr[1]) << 8U);
}

uint32_t read_u32_le(const uint8_t* ptr) noexcept {
    return static_cast<uint32_t>(ptr[0]) |
           (static_cast<uint32_t>(ptr[1]) << 8U) |
           (static_cast<uint32_t>(ptr[2]) << 16U) |
           (static_cast<uint32_t>(ptr[3]) << 24U);
}

uint64_t read_u64_le(const uint8_t* ptr) noexcept {
    uint64_t value = 0ULL;
    for (unsigned i = 0U; i < 8U; ++i) {
        value |= static_cast<uint64_t>(ptr[i]) << (i * 8U);
    }
    return value;
}

void serialize_udp_header(const UdpFrameHeader& hdr, uint8_t* out) noexcept {
    std::memcpy(out, hdr.magic.data(), 4U);
    write_u16_le(out + 4U, hdr.version);
    out[6] = hdr.kind;
    out[7] = hdr.flags;
    write_u32_le(out + 8U, hdr.sender_node_id);
    write_u32_le(out + 12U, hdr.payload_bytes);
    write_u64_le(out + 16U, hdr.sender_boot_id);
    write_u64_le(out + 24U, hdr.packet_seq);
    write_u64_le(out + 32U, hdr.sender_epoch_gen);
    write_u64_le(out + 40U, hdr.slab_id);
    write_u16_le(out + 48U, hdr.frag_idx);
    write_u16_le(out + 50U, hdr.frag_count);
    write_u32_le(out + 52U, hdr.total_payload_len);
    std::memcpy(out + kUdpHmacOffset, hdr.hmac_sha256.data(), kHmacSha256Bytes);
}

UdpFrameHeader deserialize_udp_header(const uint8_t* in) noexcept {
    UdpFrameHeader hdr{};
    std::memcpy(hdr.magic.data(), in, 4U);
    hdr.version = read_u16_le(in + 4U);
    hdr.kind = in[6];
    hdr.flags = in[7];
    hdr.sender_node_id = read_u32_le(in + 8U);
    hdr.payload_bytes = read_u32_le(in + 12U);
    hdr.sender_boot_id = read_u64_le(in + 16U);
    hdr.packet_seq = read_u64_le(in + 24U);
    hdr.sender_epoch_gen = read_u64_le(in + 32U);
    hdr.slab_id = read_u64_le(in + 40U);
    hdr.frag_idx = read_u16_le(in + 48U);
    hdr.frag_count = read_u16_le(in + 50U);
    hdr.total_payload_len = read_u32_le(in + 52U);
    std::memcpy(hdr.hmac_sha256.data(), in + kUdpHmacOffset, kHmacSha256Bytes);
    return hdr;
}

bool validate_lease_record(const OwnershipLeaseRecord& lease) noexcept {
    if (lease.owner_node_id == kInvalidNodeId) {
        return lease.epoch_gen == 0ULL;
    }
    return is_valid_ballot_node_id(lease.owner_node_id) &&
           ballot_owner(lease.epoch_gen) == lease.owner_node_id;
}

OwnershipLeaseRecord merge_lease_records(const OwnershipLeaseRecord& lhs,
                                         const OwnershipLeaseRecord& rhs) {
    OwnershipLeaseRecord merged{};
    merged.bucket_id = lhs.bucket_id;
    if (rhs.epoch_gen > lhs.epoch_gen) {
        merged.owner_node_id = rhs.owner_node_id;
        merged.epoch_gen = rhs.epoch_gen;
    } else if (lhs.epoch_gen > rhs.epoch_gen) {
        merged.owner_node_id = lhs.owner_node_id;
        merged.epoch_gen = lhs.epoch_gen;
    } else {
        merged.owner_node_id = std::max(lhs.owner_node_id, rhs.owner_node_id);
        merged.epoch_gen = lhs.epoch_gen;
    }

    std::map<EntityId, SeqNo> merged_known;
    for (const auto& entry : lhs.known_seq_vector) {
        auto [it, inserted] = merged_known.emplace(entry.entity_id, entry.known_seq);
        if (!inserted && entry.known_seq > it->second) {
            it->second = entry.known_seq;
        }
    }
    for (const auto& entry : rhs.known_seq_vector) {
        auto [it, inserted] = merged_known.emplace(entry.entity_id, entry.known_seq);
        if (!inserted && entry.known_seq > it->second) {
            it->second = entry.known_seq;
        }
    }
    merged.known_seq_vector.reserve(merged_known.size());
    for (const auto& [entity_id, seq] : merged_known) {
        merged.known_seq_vector.push_back(EntityKnownSeq{entity_id, seq});
    }
    return merged;
}

}  // namespace

// ============================================================================
// ReplayWindowState
// ============================================================================

bool ReplayWindowState::accept(uint64_t sender_boot_id, uint64_t packet_seq) noexcept {
    if (sender_boot_id == 0ULL || packet_seq == 0ULL) {
        return false;
    }

    if (peer_boot_id == 0ULL || sender_boot_id > peer_boot_id) {
        peer_boot_id = sender_boot_id;
        highest_seq = packet_seq;
        seen_bitmap = 1ULL;
        return true;
    }

    if (sender_boot_id < peer_boot_id) {
        return false;
    }

    if (packet_seq > highest_seq) {
        const uint64_t shift = packet_seq - highest_seq;
        if (shift >= 64ULL) {
            seen_bitmap = 1ULL;
        } else {
            seen_bitmap = (seen_bitmap << shift) | 1ULL;
        }
        highest_seq = packet_seq;
        return true;
    }

    const uint64_t delta = highest_seq - packet_seq;
    if (delta >= 64ULL) {
        return false;
    }
    const uint64_t bit = 1ULL << delta;
    if ((seen_bitmap & bit) != 0ULL) {
        return false;
    }
    seen_bitmap |= bit;
    return true;
}

// ============================================================================
// FragmentReassemblyTable
// ============================================================================

FragmentReassemblyTable::FragmentReassemblyTable(FragmentReassemblyConfig config)
    : config_(config) {}

Result<std::optional<FieldSlab>> FragmentReassemblyTable::insert_verified_fragment(
    const DecodedUdpFrame& frame,
    UtcMs now_utc_ms) {
    (void)evict_expired(now_utc_ms);

    const UdpFrameHeader& hdr = frame.header;
    if (hdr.frag_count == 0U || hdr.frag_count > config_.max_fragments_per_slab ||
        hdr.frag_idx >= hdr.frag_count || hdr.payload_bytes != frame.payload.size() ||
        hdr.total_payload_len == 0U || hdr.payload_bytes > hdr.total_payload_len) {
        return {std::nullopt, Status::Error(StatusCode::CorruptedFrame)};
    }

    if (hdr.frag_count == 1U) {
        if (frame.payload.size() != static_cast<std::size_t>(hdr.total_payload_len)) {
            return {std::nullopt, Status::Error(StatusCode::CorruptedFrame)};
        }
        auto decoded = decode_slab(frame.payload);
        if (!decoded.ok()) {
            return {std::nullopt, decoded.status};
        }
        return {std::optional<FieldSlab>{std::move(decoded.value)}, Status::Ok()};
    }

    const ReassemblyKey key{hdr.sender_node_id, hdr.sender_boot_id, hdr.slab_id};
    auto it = entries_.find(key);
    if (it == entries_.end()) {
        if (entries_.size() >= config_.max_in_flight_slabs) {
            return {std::nullopt, Status::Error(StatusCode::FragmentBufferFull)};
        }
        if (frame.payload.size() > config_.max_total_buffered_bytes ||
            total_buffered_bytes_ > config_.max_total_buffered_bytes - frame.payload.size()) {
            return {std::nullopt, Status::Error(StatusCode::FragmentBufferFull)};
        }
        Entry entry{};
        entry.frag_count = hdr.frag_count;
        entry.received_count = 0U;
        entry.total_payload_len = hdr.total_payload_len;
        entry.first_seen_utc_ms = now_utc_ms;
        entry.fragments.resize(hdr.frag_count);
        entry.received_mask.assign(hdr.frag_count, 0U);
        auto [inserted_it, ok] = entries_.emplace(key, std::move(entry));
        (void)ok;
        it = inserted_it;
    } else {
        Entry& existing = it->second;
        if (existing.frag_count != hdr.frag_count ||
            existing.total_payload_len != hdr.total_payload_len) {
            return {std::nullopt, Status::Error(StatusCode::CorruptedFrame)};
        }
        if (existing.received_mask[hdr.frag_idx] != 0U) {
            return {std::nullopt, Status::Ok()};
        }
        if (frame.payload.size() > config_.max_total_buffered_bytes ||
            total_buffered_bytes_ > config_.max_total_buffered_bytes - frame.payload.size()) {
            return {std::nullopt, Status::Error(StatusCode::FragmentBufferFull)};
        }
    }

    Entry& entry = it->second;
    entry.fragments[hdr.frag_idx] = frame.payload;
    entry.received_mask[hdr.frag_idx] = 1U;
    ++entry.received_count;
    total_buffered_bytes_ += frame.payload.size();

    if (entry.received_count < entry.frag_count) {
        return {std::nullopt, Status::Ok()};
    }

    std::vector<uint8_t> assembled;
    assembled.reserve(entry.total_payload_len);
    std::size_t entry_bytes = 0U;
    for (const auto& frag : entry.fragments) {
        entry_bytes += frag.size();
        assembled.insert(assembled.end(), frag.begin(), frag.end());
    }
    const uint32_t expected_len = entry.total_payload_len;
    total_buffered_bytes_ =
        (entry_bytes <= total_buffered_bytes_) ? (total_buffered_bytes_ - entry_bytes) : 0U;
    entries_.erase(it);

    if (assembled.size() != static_cast<std::size_t>(expected_len)) {
        return {std::nullopt, Status::Error(StatusCode::CorruptedFrame)};
    }

    auto decoded = decode_slab(assembled);
    if (!decoded.ok()) {
        return {std::nullopt, decoded.status};
    }
    return {std::optional<FieldSlab>{std::move(decoded.value)}, Status::Ok()};
}

std::size_t FragmentReassemblyTable::evict_expired(UtcMs now_utc_ms) noexcept {
    if (config_.reassembly_timeout_ms <= 0LL) {
        return 0U;
    }
    std::size_t evicted = 0U;
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (now_utc_ms - it->second.first_seen_utc_ms >= config_.reassembly_timeout_ms) {
            std::size_t bytes = 0U;
            for (const auto& frag : it->second.fragments) {
                bytes += frag.size();
            }
            total_buffered_bytes_ =
                (bytes <= total_buffered_bytes_) ? (total_buffered_bytes_ - bytes) : 0U;
            it = entries_.erase(it);
            ++evicted;
        } else {
            ++it;
        }
    }
    return evicted;
}

std::size_t FragmentReassemblyTable::active_entries() const noexcept {
    return entries_.size();
}

std::size_t FragmentReassemblyTable::buffered_bytes() const noexcept {
    return total_buffered_bytes_;
}

// ============================================================================
// SyncCoordinator
// ============================================================================

SyncCoordinator::SyncCoordinator(SyncProtocolConfig config, bool start_as_observer)
    : config_(std::move(config)),
      role_state_((start_as_observer || !is_valid_ballot_node_id(config_.local_node_id))
                      ? NodeRoleState::ColdStartObserver
                      : NodeRoleState::ActiveParticipant),
      local_epoch_gen_(is_valid_ballot_node_id(config_.local_node_id) && !start_as_observer
                           ? make_epoch_gen(0ULL, config_.local_node_id)
                           : 0ULL),
      reassembly_table_(config_.reassembly_config) {}

NodeRoleState SyncCoordinator::role_state() const noexcept {
    return role_state_;
}

bool SyncCoordinator::can_participate_in_writes() const noexcept {
    return role_state_ == NodeRoleState::ActiveParticipant &&
           is_valid_ballot_node_id(config_.local_node_id);
}

Status SyncCoordinator::bootstrap_initial_cluster(BucketId initial_gc_watermark) {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (role_state_ != NodeRoleState::ColdStartObserver) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(0ULL, config_.local_node_id));
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, initial_gc_watermark);
    role_state_ = NodeRoleState::ActiveParticipant;
    return Status::Ok();
}

Status SyncCoordinator::complete_observer_bootstrap(const ObserverBootstrapSnapshot& snapshot,
                                                    StateField& state,
                                                    PermitField& permits) {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (!snapshot.verified_from_cluster_and_sink) {
        return Status::Error(StatusCode::ObserverColdStart);
    }

    for (const auto& lease : snapshot.bucket_leases) {
        if (!validate_lease_record(lease)) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }

    // Build a single FieldSlab carrying components 1..6 and absorb atomically via semilattice join.
    FieldSlab bootstrap_slab{};
    bootstrap_slab.header.origin_node_id = config_.local_node_id;
    bootstrap_slab.records.reserve(snapshot.unsettled_tasks.size() +
                                   snapshot.unsettled_revokes.size() +
                                   snapshot.active_coalesce_watermarks.size() +
                                   snapshot.active_cursors.size() +
                                   snapshot.bucket_leases.size() + 1U);

    for (const auto& task : snapshot.unsettled_tasks) {
        bootstrap_slab.records.emplace_back(task);
    }
    for (const auto& revoke : snapshot.unsettled_revokes) {
        bootstrap_slab.records.emplace_back(revoke);
    }
    for (const auto& wm : snapshot.active_coalesce_watermarks) {
        bootstrap_slab.records.emplace_back(wm);
    }
    for (const auto& cursor : snapshot.active_cursors) {
        bootstrap_slab.records.emplace_back(cursor);
    }
    for (const auto& lease : snapshot.bucket_leases) {
        bootstrap_slab.records.emplace_back(lease);
    }
    if (!snapshot.known_seq_vector.empty()) {
        // Carry top-level known_seq_vector into StateField::known_seq_ without inserting a fake lease.
        OwnershipLeaseRecord known_carrier{};
        known_carrier.bucket_id = 0ULL;
        known_carrier.owner_node_id = kInvalidNodeId;
        known_carrier.epoch_gen = 0ULL;
        known_carrier.known_seq_vector = snapshot.known_seq_vector;
        bootstrap_slab.records.emplace_back(std::move(known_carrier));
    }

    if (const Status st = state.join_slab(bootstrap_slab); !st.ok()) {
        return st;
    }

    // Absorb component 7 (permit flux ledger) before promoting to ActiveParticipant.
    for (const auto& flux : snapshot.permit_flux_ledger) {
        if (const Status st = permits.absorb_flux(flux); !st.ok()) {
            return st;
        }
    }

    if (const Status st = absorb_slab_leases(bootstrap_slab); !st.ok()) {
        return st;
    }

    uint64_t target_round = ballot_round(local_epoch_gen_);
    if (snapshot.observed_epoch_gen != 0ULL) {
        target_round = std::max(target_round, ballot_round(snapshot.observed_epoch_gen));
    }
    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(target_round, config_.local_node_id));
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, snapshot.observed_gc_watermark);
    role_state_ = NodeRoleState::ActiveParticipant;
    return Status::Ok();
}

Status SyncCoordinator::restore_recovered_state(const StateField& state,
                                                BucketId sink_confirmed_gc_watermark) {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }

    uint64_t max_round = ballot_round(local_epoch_gen_);
    for (const auto& lease : state.all_bucket_leases()) {
        if (!validate_lease_record(lease)) {
            return Status::Error(StatusCode::InvalidArgument);
        }
        if (lease.owner_node_id == kInvalidNodeId) {
            continue;
        }
        auto [it, inserted] =
            bucket_leases_.emplace(lease.bucket_id, merge_lease_records(lease, lease));
        if (!inserted) {
            it->second = merge_lease_records(it->second, lease);
        }
        max_round = std::max(max_round, ballot_round(it->second.epoch_gen));
        if (it->second.owner_node_id == config_.local_node_id) {
            local_epoch_gen_ = std::max(local_epoch_gen_, it->second.epoch_gen);
        }
    }

    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(max_round, config_.local_node_id));
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);
    return Status::Ok();
}

Status SyncCoordinator::absorb_slab_leases(const FieldSlab& slab) {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }

    for (const auto& record : slab.records) {
        const auto* lease = std::get_if<OwnershipLeaseRecord>(&record);
        if (lease == nullptr) {
            continue;
        }
        if (!validate_lease_record(*lease)) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }

    for (const auto& record : slab.records) {
        const auto* lease = std::get_if<OwnershipLeaseRecord>(&record);
        if (lease == nullptr || lease->owner_node_id == kInvalidNodeId) {
            continue;
        }
        auto [it, inserted] =
            bucket_leases_.emplace(lease->bucket_id, merge_lease_records(*lease, *lease));
        if (!inserted) {
            it->second = merge_lease_records(it->second, *lease);
        }
        if (it->second.owner_node_id == config_.local_node_id) {
            local_epoch_gen_ = std::max(local_epoch_gen_, it->second.epoch_gen);
        }
    }

    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(0ULL, config_.local_node_id));
    return Status::Ok();
}

Result<std::vector<std::vector<uint8_t>>> SyncCoordinator::prepare_durable_outbound(
    StorageBackend& storage,
    const FieldSlab& slab,
    UdpMessageKind kind) {
    if (!is_valid_ballot_node_id(config_.local_node_id) || config_.max_udp_payload_bytes == 0U) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (!can_participate_in_writes()) {
        return {{}, Status::Error(StatusCode::ObserverColdStart)};
    }

    // Encode and validate slab before persisting.
    auto encoded_res = encode_slab(slab);
    if (!encoded_res.ok()) {
        return {{}, encoded_res.status};
    }
    const std::vector<uint8_t>& encoded = encoded_res.value;
    if (encoded.size() > std::numeric_limits<uint32_t>::max()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    const std::size_t max_chunk = config_.max_udp_payload_bytes;
    const std::size_t frag_count_sz = (encoded.size() + max_chunk - 1U) / max_chunk;
    if (frag_count_sz == 0U || frag_count_sz > std::numeric_limits<uint16_t>::max() ||
        frag_count_sz > config_.reassembly_config.max_fragments_per_slab) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    // Non-bypassable fsync-before-send durability barrier via polymorphic StorageBackend.
    if (const Status append_st = storage.append_slab(slab); !append_st.ok()) {
        return {{}, append_st};
    }
    if (const Status sync_st = storage.flush_and_sync(); !sync_st.ok()) {
        return {{}, sync_st};
    }

    const uint16_t frag_count = static_cast<uint16_t>(frag_count_sz);
    const uint64_t slab_id = next_slab_id_++;
    std::vector<std::vector<uint8_t>> datagrams;
    datagrams.reserve(frag_count);

    for (uint16_t frag_idx = 0U; frag_idx < frag_count; ++frag_idx) {
        const std::size_t offset = static_cast<std::size_t>(frag_idx) * max_chunk;
        const std::size_t chunk_len = std::min(max_chunk, encoded.size() - offset);

        UdpFrameHeader hdr{};
        hdr.magic = kUdpFrameMagic;
        hdr.version = kUdpProtocolVersion;
        hdr.kind = static_cast<uint8_t>(kind);
        hdr.flags = 0U;
        hdr.sender_node_id = config_.local_node_id;
        hdr.payload_bytes = static_cast<uint32_t>(chunk_len);
        hdr.sender_boot_id = config_.local_boot_id;
        hdr.packet_seq = next_packet_seq_++;
        hdr.sender_epoch_gen = local_epoch_gen_;
        hdr.slab_id = slab_id;
        hdr.frag_idx = frag_idx;
        hdr.frag_count = frag_count;
        hdr.total_payload_len = static_cast<uint32_t>(encoded.size());
        hdr.hmac_sha256.fill(0U);

        std::vector<uint8_t> frame(kUdpHeaderBytes + chunk_len);
        serialize_udp_header(hdr, frame.data());
        std::memcpy(frame.data() + kUdpHeaderBytes, encoded.data() + offset, chunk_len);

        const HmacSha256Tag tag = hmac_sha256(config_.shared_hmac_key, frame);
        std::memcpy(frame.data() + kUdpHmacOffset, tag.data(), tag.size());
        datagrams.push_back(std::move(frame));
    }

    return {std::move(datagrams), Status::Ok()};
}

Result<DecodedUdpFrame> SyncCoordinator::verify_and_decode_inbound(
    std::span<const uint8_t> datagram) {
    if (datagram.size() < kUdpHeaderBytes) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    const UdpFrameHeader hdr = deserialize_udp_header(datagram.data());
    if (hdr.magic != kUdpFrameMagic || hdr.version != kUdpProtocolVersion ||
        !is_valid_ballot_node_id(hdr.sender_node_id) ||
        hdr.kind < static_cast<uint8_t>(UdpMessageKind::Heartbeat) ||
        hdr.kind > static_cast<uint8_t>(UdpMessageKind::PermitFluxTransfer)) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    const std::size_t expected_size = kUdpHeaderBytes + static_cast<std::size_t>(hdr.payload_bytes);
    if (datagram.size() != expected_size) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    // Authenticate HMAC-SHA256 BEFORE consulting or mutating ReplayWindowState.
    std::vector<uint8_t> verify_buf(datagram.begin(), datagram.end());
    std::memset(verify_buf.data() + kUdpHmacOffset, 0, kHmacSha256Bytes);
    const HmacSha256Tag expected_tag = hmac_sha256(config_.shared_hmac_key, verify_buf);
    if (!constant_time_equal(expected_tag, hdr.hmac_sha256)) {
        return {{}, Status::Error(StatusCode::AuthFailed)};
    }

    PeerTracker& peer = peers_[hdr.sender_node_id];
    if (!peer.replay_window.accept(hdr.sender_boot_id, hdr.packet_seq)) {
        return {{}, Status::Error(StatusCode::ReplayDetected)};
    }

    DecodedUdpFrame decoded{};
    decoded.header = hdr;
    decoded.payload.assign(datagram.begin() + static_cast<std::ptrdiff_t>(kUdpHeaderBytes),
                           datagram.end());
    return {std::move(decoded), Status::Ok()};
}

Result<std::optional<FieldSlab>> SyncCoordinator::receive_authenticated_slab_datagram(
    std::span<const uint8_t> datagram,
    UtcMs now_utc_ms) {
    auto decoded = verify_and_decode_inbound(datagram);
    if (!decoded.ok()) {
        return {std::nullopt, decoded.status};
    }
    return reassembly_table_.insert_verified_fragment(decoded.value, now_utc_ms);
}

bool SyncCoordinator::should_rebalance(std::size_t source_load,
                                       std::size_t target_load) const noexcept {
    return source_load >= target_load &&
           (source_load - target_load) >= config_.rebalance_hysteresis;
}

std::vector<OwnershipLeaseRecord> SyncCoordinator::build_fence_handoff(
    NodeId failed_node_id,
    const std::vector<BucketId>& affected_buckets,
    const StateField& state) const {
    std::vector<OwnershipLeaseRecord> handoffs;
    if (!is_valid_ballot_node_id(config_.local_node_id) ||
        !is_valid_ballot_node_id(failed_node_id)) {
        return handoffs;
    }

    std::map<EntityId, SeqNo> base_known;
    for (const auto& entry : state.known_seq_vector()) {
        auto [it, inserted] = base_known.emplace(entry.entity_id, entry.known_seq);
        if (!inserted && entry.known_seq > it->second) {
            it->second = entry.known_seq;
        }
    }

    handoffs.reserve(affected_buckets.size());
    for (BucketId bucket_id : affected_buckets) {
        std::optional<OwnershipLeaseRecord> current;
        if (const auto coord_it = bucket_leases_.find(bucket_id);
            coord_it != bucket_leases_.end()) {
            current = coord_it->second;
        }
        if (const auto state_lease = state.lease_for(bucket_id); state_lease.has_value()) {
            if (current.has_value()) {
                current = merge_lease_records(*current, *state_lease);
            } else {
                current = *state_lease;
            }
        }

        if (current.has_value() && current->owner_node_id != kInvalidNodeId &&
            current->owner_node_id != failed_node_id) {
            continue;
        }

        const EpochGen base_gen = current.has_value() ? current->epoch_gen : 0ULL;
        const EpochGen new_gen = next_ballot_above(base_gen, config_.local_node_id);

        std::map<EntityId, SeqNo> merged_known = base_known;
        if (current.has_value()) {
            for (const auto& entry : current->known_seq_vector) {
                auto [it, inserted] = merged_known.emplace(entry.entity_id, entry.known_seq);
                if (!inserted && entry.known_seq > it->second) {
                    it->second = entry.known_seq;
                }
            }
        }

        OwnershipLeaseRecord handoff{};
        handoff.bucket_id = bucket_id;
        handoff.owner_node_id = config_.local_node_id;
        handoff.epoch_gen = new_gen;
        handoff.known_seq_vector.reserve(merged_known.size());
        for (const auto& [entity_id, seq] : merged_known) {
            handoff.known_seq_vector.push_back(EntityKnownSeq{entity_id, seq});
        }
        handoffs.push_back(std::move(handoff));
    }

    return handoffs;
}

std::optional<OwnershipLeaseRecord> SyncCoordinator::lease_for(BucketId bucket_id) const {
    const auto it = bucket_leases_.find(bucket_id);
    if (it == bucket_leases_.end()) {
        return std::nullopt;
    }
    return it->second;
}

void SyncCoordinator::record_peer_unsettled_bound(NodeId peer_id,
                                                  std::optional<BucketId> min_unsettled_bucket,
                                                  UtcMs now_utc_ms) {
    if (!is_valid_ballot_node_id(peer_id)) {
        return;
    }
    PeerTracker& peer = peers_[peer_id];
    peer.has_reported_unsettled_bound = true;
    peer.min_unsettled_bucket = min_unsettled_bucket;
    peer.last_heard_utc_ms = std::max(peer.last_heard_utc_ms, now_utc_ms);
    if (peer.health == PeerHealthState::Suspect) {
        peer.health = PeerHealthState::Alive;
    }
}

std::optional<BucketId> SyncCoordinator::compute_contiguous_gc_watermark(
    const StateField& local_state,
    BucketId current_sealed_bucket) const noexcept {
    std::optional<BucketId> global_min_unsettled = local_state.min_unsettled_bucket();

    for (const auto& [peer_id, tracker] : peers_) {
        if (peer_id == config_.local_node_id) {
            continue;
        }
        if (tracker.health == PeerHealthState::Fenced) {
            continue;
        }
        // Never jump over an un-fenced peer whose unsettled lower bound is unknown.
        if (!tracker.has_reported_unsettled_bound) {
            return std::nullopt;
        }
        if (tracker.min_unsettled_bucket.has_value()) {
            if (!global_min_unsettled.has_value() ||
                *tracker.min_unsettled_bucket < *global_min_unsettled) {
                global_min_unsettled = *tracker.min_unsettled_bucket;
            }
        }
    }

    BucketId candidate = current_sealed_bucket;
    if (global_min_unsettled.has_value()) {
        if (*global_min_unsettled == 0ULL || *global_min_unsettled <= confirmed_gc_watermark_) {
            return std::nullopt;
        }
        candidate = std::min<BucketId>(
            current_sealed_bucket, static_cast<BucketId>(*global_min_unsettled - BucketId{1U}));
    }

    if (candidate < confirmed_gc_watermark_) {
        return std::nullopt;
    }
    return candidate;
}

PeerHealthState SyncCoordinator::peer_health(NodeId peer_id) const noexcept {
    const auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return PeerHealthState::Alive;
    }
    return it->second.health;
}

void SyncCoordinator::record_peer_heartbeat(NodeId peer_id, UtcMs now_utc_ms) {
    if (!is_valid_ballot_node_id(peer_id)) {
        return;
    }
    PeerTracker& peer = peers_[peer_id];
    peer.last_heard_utc_ms = std::max(peer.last_heard_utc_ms, now_utc_ms);
    if (peer.health != PeerHealthState::Fenced) {
        peer.health = PeerHealthState::Alive;
    }
}

void SyncCoordinator::evaluate_peer_timeouts(UtcMs now_utc_ms) {
    for (auto& [peer_id, peer] : peers_) {
        if (peer_id == config_.local_node_id || peer.health == PeerHealthState::Fenced) {
            continue;
        }
        const int64_t elapsed = now_utc_ms - peer.last_heard_utc_ms;
        if (elapsed >= config_.fence_timeout_ms) {
            peer.health = PeerHealthState::Fenced;
        } else if (elapsed >= config_.suspect_timeout_ms) {
            peer.health = PeerHealthState::Suspect;
        }
    }
}

std::size_t SyncCoordinator::evict_expired_fragments(UtcMs now_utc_ms) noexcept {
    return reassembly_table_.evict_expired(now_utc_ms);
}

}  // namespace field_engine
