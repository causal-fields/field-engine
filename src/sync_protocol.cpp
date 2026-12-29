#include "field_engine/sync_protocol.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace field_engine {
namespace {

inline constexpr std::size_t kUdpHeaderBytes = 88U;
inline constexpr std::size_t kUdpHmacOffset = 56U;
inline constexpr uint64_t kReplayWindowBits = 1024ULL;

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
        return lease.epoch_gen == 0ULL && lease.bucket_id == 0ULL;
    }
    return lease.bucket_id != 0ULL &&
           is_valid_ballot_node_id(lease.owner_node_id) &&
           ballot_owner(lease.epoch_gen) == lease.owner_node_id;
}

bool validate_flux_record(const PermitFluxRecord& flux, uint32_t c_max) noexcept {
    if (flux.slot_id >= c_max) {
        return false;
    }
    if (!is_valid_ballot_node_id(flux.from_node_id)) {
        return false;
    }
    return is_valid_ballot_node_id(flux.to_node_id) &&
           ballot_owner(flux.slot_gen) == flux.to_node_id;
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

void shift_left_1024(std::array<uint64_t, 16U>& words, uint64_t shift) noexcept {
    if (shift >= kReplayWindowBits) {
        words.fill(0ULL);
        return;
    }
    const std::size_t word_shift = static_cast<std::size_t>(shift / 64ULL);
    const unsigned bit_shift = static_cast<unsigned>(shift % 64ULL);
    if (word_shift > 0U) {
        for (std::size_t i = words.size(); i-- > word_shift;) {
            words[i] = words[i - word_shift];
        }
        for (std::size_t i = 0U; i < word_shift; ++i) {
            words[i] = 0ULL;
        }
    }
    if (bit_shift > 0U) {
        const unsigned inv_shift = 64U - bit_shift;
        for (std::size_t i = words.size(); i-- > 1U;) {
            words[i] = (words[i] << bit_shift) | (words[i - 1U] >> inv_shift);
        }
        words[0U] <<= bit_shift;
    }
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
        seen_words.fill(0ULL);
        seen_words[0U] = 1ULL;
        seen_bitmap = seen_words[0U];
        return true;
    }

    if (sender_boot_id < peer_boot_id) {
        return false;
    }

    if (packet_seq > highest_seq) {
        const uint64_t shift = packet_seq - highest_seq;
        shift_left_1024(seen_words, shift);
        seen_words[0U] |= 1ULL;
        seen_bitmap = seen_words[0U];
        highest_seq = packet_seq;
        return true;
    }

    const uint64_t delta = highest_seq - packet_seq;
    if (delta >= kReplayWindowBits) {
        return false;
    }
    const std::size_t word_idx = static_cast<std::size_t>(delta / 64ULL);
    const uint64_t bit = 1ULL << static_cast<unsigned>(delta % 64ULL);
    if ((seen_words[word_idx] & bit) != 0ULL) {
        return false;
    }
    seen_words[word_idx] |= bit;
    seen_bitmap = seen_words[0U];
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
      role_state_(NodeRoleState::ColdStartObserver),
      local_epoch_gen_(0ULL),
      reassembly_table_(config_.reassembly_config) {
    // Unconditional ColdStartObserver construction: start_as_observer is retained
    // purely for constructor signature compatibility and cannot bypass recovery/bootstrap.
    (void)start_as_observer;
    for (NodeId member : config_.cluster_members) {
        if (!is_valid_ballot_node_id(member)) {
            continue;
        }
        cluster_members_.insert(member);
        if (member != config_.local_node_id) {
            (void)peers_[member];
        }
    }
}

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
                                                    PermitField& permits,
                                                    UtcMs now_utc_ms) {
    return complete_observer_bootstrap_impl(snapshot, state, permits, nullptr, nullptr,
                                            now_utc_ms);
}

Status SyncCoordinator::complete_observer_bootstrap(const ObserverBootstrapSnapshot& snapshot,
                                                    StateField& state,
                                                    PermitField& permits,
                                                    StorageBackend& storage,
                                                    const FieldSlab& source_slab,
                                                    UtcMs now_utc_ms) {
    return complete_observer_bootstrap_impl(snapshot, state, permits, &storage, &source_slab,
                                            now_utc_ms);
}

Status SyncCoordinator::complete_observer_bootstrap_impl(const ObserverBootstrapSnapshot& snapshot,
                                                         StateField& state,
                                                         PermitField& permits,
                                                         StorageBackend* storage,
                                                         const FieldSlab* source_slab,
                                                         UtcMs now_utc_ms) {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (!snapshot.verified_from_cluster_and_sink) {
        return Status::Error(StatusCode::ObserverColdStart);
    }
    if (snapshot.observed_epoch_gen != 0ULL &&
        !is_valid_ballot_node_id(ballot_owner(snapshot.observed_epoch_gen))) {
        return Status::Error(StatusCode::InvalidArgument);
    }

    for (const auto& task : snapshot.unsettled_tasks) {
        if (task.seq == 0ULL || task.due_bucket == 0ULL) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }
    for (const auto& revoke : snapshot.unsettled_revokes) {
        if (revoke.target_seq == 0ULL || revoke.target_due_bucket == 0ULL) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }
    for (const auto& lease : snapshot.bucket_leases) {
        if (!validate_lease_record(lease)) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }

    // Validate complete [0, permits.c_max()) permit ledger coverage before any mutation.
    const uint32_t c_max = permits.c_max();
    std::vector<uint8_t> covered_slots(c_max, 0U);
    for (const auto& flux : snapshot.permit_flux_ledger) {
        if (!validate_flux_record(flux, c_max)) {
            return Status::Error(StatusCode::InvalidArgument);
        }
        covered_slots[flux.slot_id] = 1U;
    }
    for (uint32_t slot = 0U; slot < c_max; ++slot) {
        if (covered_slots[slot] == 0U) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }

    const BucketId next_gc_wm = std::max(confirmed_gc_watermark_, snapshot.observed_gc_watermark);

    // Build bootstrap slab and stage on a StateField copy for atomic failure semantics.
    FieldSlab bootstrap_slab{};
    bootstrap_slab.header.magic = kFieldSlabMagic;
    bootstrap_slab.header.version = kFieldSlabFormatVersion;
    bootstrap_slab.header.origin_node_id = config_.local_node_id;
    bootstrap_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
    bootstrap_slab.header.slab_seq = 0ULL;
    bootstrap_slab.header.created_utc_ms = 0LL;

    bootstrap_slab.records.reserve(
        snapshot.unsettled_tasks.size() + snapshot.unsettled_revokes.size() +
        snapshot.active_coalesce_watermarks.size() + snapshot.active_cursors.size() +
        snapshot.bucket_leases.size() +
        (snapshot.known_seq_vector.empty() ? 0U : 1U));

    for (const auto& task : snapshot.unsettled_tasks) {
        if (next_gc_wm > 0ULL && task.due_bucket <= next_gc_wm) {
            continue;
        }
        bootstrap_slab.records.emplace_back(task);
    }
    for (const auto& revoke : snapshot.unsettled_revokes) {
        if (next_gc_wm > 0ULL && revoke.target_due_bucket <= next_gc_wm) {
            continue;
        }
        bootstrap_slab.records.emplace_back(revoke);
    }
    for (const auto& wm : snapshot.active_coalesce_watermarks) {
        if (next_gc_wm > 0ULL && wm.witness_due_bucket <= next_gc_wm) {
            continue;
        }
        bootstrap_slab.records.emplace_back(wm);
    }
    for (const auto& cursor : snapshot.active_cursors) {
        bootstrap_slab.records.emplace_back(cursor);
    }
    for (const auto& lease : snapshot.bucket_leases) {
        if (lease.owner_node_id != kInvalidNodeId &&
            next_gc_wm > 0ULL && lease.bucket_id <= next_gc_wm) {
            continue;
        }
        bootstrap_slab.records.emplace_back(lease);
    }
    if (!snapshot.known_seq_vector.empty()) {
        OwnershipLeaseRecord carrier{};
        carrier.bucket_id = 0ULL;
        carrier.owner_node_id = kInvalidNodeId;
        carrier.epoch_gen = 0ULL;
        carrier.known_seq_vector = snapshot.known_seq_vector;
        bootstrap_slab.records.emplace_back(std::move(carrier));
    }
    bootstrap_slab.header.record_count = static_cast<uint32_t>(bootstrap_slab.records.size());

    std::unordered_set<EntityId> pre_existing_entities;
    for (const auto& c : state.active_cursors()) {
        pre_existing_entities.insert(c.entity_id);
    }
    for (const auto& t : state.unsettled_tasks()) {
        pre_existing_entities.insert(t.entity_id);
    }
    for (const auto& r : state.unsettled_revokes()) {
        pre_existing_entities.insert(r.entity_id);
    }

    StateField pre_gc_state = state;
    if (const Status st = pre_gc_state.join_slab_for_recovery(bootstrap_slab); !st.ok()) {
        return st;
    }
    StateField staged_state = pre_gc_state;
    staged_state.enforce_gc_watermark(next_gc_wm);

    if (next_gc_wm > 0ULL && !pre_existing_entities.empty()) {
        std::unordered_map<EntityId, SeqNo> settled_by_entity;
        for (const auto& cur : staged_state.active_cursors()) {
            auto [it, ins] = settled_by_entity.emplace(cur.entity_id, cur.settled_seq);
            if (!ins && cur.settled_seq > it->second) {
                it->second = cur.settled_seq;
            }
        }

        std::unordered_map<EntityId, std::unordered_set<SeqNo>> pruned_unsettled_by_entity;
        auto note_pre_gc_step = [&](EntityId eid, SeqNo seq, BucketId bucket) {
            if (pre_existing_entities.find(eid) == pre_existing_entities.end()) {
                return;
            }
            const auto sit = settled_by_entity.find(eid);
            const SeqNo settled = (sit == settled_by_entity.end()) ? 0ULL : sit->second;
            if (seq > settled && bucket <= next_gc_wm) {
                pruned_unsettled_by_entity[eid].insert(seq);
            }
        };
        for (const auto& task : pre_gc_state.unsettled_tasks()) {
            note_pre_gc_step(task.entity_id, task.seq, task.due_bucket);
        }
        for (const auto& revoke : pre_gc_state.unsettled_revokes()) {
            note_pre_gc_step(revoke.entity_id, revoke.target_seq, revoke.target_due_bucket);
        }

        for (const auto& [eid, pruned_seqs] : pruned_unsettled_by_entity) {
            for (const SeqNo pruned_seq : pruned_seqs) {
                if (staged_state.has_viable_settlement_path(eid, pruned_seq) &&
                    !pre_gc_state.has_surviving_settlement_winner_above(eid, pruned_seq,
                                                                        next_gc_wm)) {
                    return Status::Error(StatusCode::ObserverColdStart);
                }
            }
        }

        struct SurvivingSeqBounds {
            SeqNo min_seq{std::numeric_limits<SeqNo>::max()};
            SeqNo max_seq{0ULL};
        };
        std::unordered_map<EntityId, SurvivingSeqBounds> surviving_by_entity;
        std::unordered_set<EntitySeqKey, EntitySeqKeyHash> surviving_viable_steps;
        auto note_surviving = [&](EntityId eid, SeqNo seq) {
            if (pre_existing_entities.find(eid) == pre_existing_entities.end()) {
                return;
            }
            const auto sit = settled_by_entity.find(eid);
            const SeqNo settled = (sit == settled_by_entity.end()) ? 0ULL : sit->second;
            if (seq <= settled) {
                return;
            }
            auto& bounds = surviving_by_entity[eid];
            bounds.min_seq = std::min(bounds.min_seq, seq);
            bounds.max_seq = std::max(bounds.max_seq, seq);
            if (staged_state.has_viable_settlement_path(eid, seq)) {
                surviving_viable_steps.insert(EntitySeqKey{eid, seq});
            }
        };
        for (const auto& task : staged_state.unsettled_tasks()) {
            note_surviving(task.entity_id, task.seq);
        }
        for (const auto& revoke : staged_state.unsettled_revokes()) {
            note_surviving(revoke.entity_id, revoke.target_seq);
        }

        for (const auto& [eid, bounds] : surviving_by_entity) {
            const auto sit = settled_by_entity.find(eid);
            const SeqNo settled = (sit == settled_by_entity.end()) ? 0ULL : sit->second;
            if (bounds.min_seq > settled + 1ULL) {
                return Status::Error(StatusCode::ObserverColdStart);
            }
            if (const auto pit = pruned_unsettled_by_entity.find(eid);
                pit != pruned_unsettled_by_entity.end()) {
                for (const SeqNo pruned_seq : pit->second) {
                    if (pruned_seq < bounds.max_seq &&
                        surviving_viable_steps.find(EntitySeqKey{eid, pruned_seq}) ==
                            surviving_viable_steps.end()) {
                        return Status::Error(StatusCode::ObserverColdStart);
                    }
                }
            }
        }
    }

    if (const Status st = staged_state.finish_recovery_replay(now_utc_ms); !st.ok()) {
        return st;
    }

    // Persist-before-visible: the verified snapshot is durable before anything becomes live.
    if (storage != nullptr) {
        if (const Status st = storage->append_slab(*source_slab); !st.ok()) {
            return st;
        }
        if (const Status st = storage->flush_and_sync(); !st.ok()) {
            return st;
        }
    }

    // Apply permit flux ledger atomically BEFORE mutating state or SyncCoordinator members.
    if (const Status st = permits.absorb_flux_batch(snapshot.permit_flux_ledger); !st.ok()) {
        return st;
    }

    // Commit atomically after all validations, staged join, and atomic permit batch succeeded.
    state = std::move(staged_state);

    for (const auto& flux : snapshot.permit_flux_ledger) {
        if (flux.to_node_id != kInvalidNodeId && flux.to_node_id != config_.local_node_id) {
            cluster_members_.insert(flux.to_node_id);
            (void)peers_[flux.to_node_id];
        }
    }

    confirmed_gc_watermark_ = next_gc_wm;
    if (confirmed_gc_watermark_ > 0ULL) {
        for (auto it = bucket_leases_.begin(); it != bucket_leases_.end();) {
            if (it->first <= confirmed_gc_watermark_) {
                it = bucket_leases_.erase(it);
            } else {
                ++it;
            }
        }
    }

    for (const auto& lease : snapshot.bucket_leases) {
        if (lease.owner_node_id == kInvalidNodeId) {
            continue;
        }
        if (confirmed_gc_watermark_ > 0ULL && lease.bucket_id <= confirmed_gc_watermark_) {
            continue;
        }
        auto [it, inserted] =
            bucket_leases_.emplace(lease.bucket_id, merge_lease_records(lease, lease));
        if (!inserted) {
            it->second = merge_lease_records(it->second, lease);
        }
        if (it->second.owner_node_id != config_.local_node_id &&
            is_valid_ballot_node_id(it->second.owner_node_id)) {
            cluster_members_.insert(it->second.owner_node_id);
            (void)peers_[it->second.owner_node_id];
        }
        if (it->second.owner_node_id == config_.local_node_id) {
            local_epoch_gen_ = std::max(local_epoch_gen_, it->second.epoch_gen);
        }
    }

    EpochGen min_epoch = make_epoch_gen(0ULL, config_.local_node_id);
    if (snapshot.observed_epoch_gen != 0ULL) {
        const uint64_t obs_round = ballot_round(snapshot.observed_epoch_gen);
        if (ballot_owner(snapshot.observed_epoch_gen) == config_.local_node_id) {
            min_epoch = std::max(min_epoch, snapshot.observed_epoch_gen);
        } else {
            min_epoch = std::max(min_epoch, make_epoch_gen(obs_round, config_.local_node_id));
            if (min_epoch < snapshot.observed_epoch_gen && can_advance_ballot(snapshot.observed_epoch_gen)) {
                min_epoch = next_ballot_above(snapshot.observed_epoch_gen, config_.local_node_id);
            }
        }
    }
    local_epoch_gen_ = std::max(local_epoch_gen_, min_epoch);
    role_state_ = NodeRoleState::ActiveParticipant;
    return Status::Ok();
}

Status SyncCoordinator::restore_recovered_state(
    StateField& state,
    BucketId sink_confirmed_gc_watermark,
    std::span<const EntityCursorRecord> authoritative_cursors,
    UtcMs now_utc_ms) {
    return restore_recovered_state_impl(state, nullptr, sink_confirmed_gc_watermark,
                                        authoritative_cursors, now_utc_ms);
}

Status SyncCoordinator::restore_recovered_state(
    StateField& state,
    const PermitField& permits,
    BucketId sink_confirmed_gc_watermark,
    std::span<const EntityCursorRecord> authoritative_cursors,
    UtcMs now_utc_ms) {
    return restore_recovered_state_impl(state, &permits, sink_confirmed_gc_watermark,
                                        authoritative_cursors, now_utc_ms);
}

Status SyncCoordinator::restore_recovered_state_impl(
    StateField& state,
    const PermitField* permits,
    BucketId sink_confirmed_gc_watermark,
    std::span<const EntityCursorRecord> authoritative_cursors,
    UtcMs now_utc_ms) {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }

    StateField staged_state = state;
    if (!authoritative_cursors.empty()) {
        FieldSlab cursor_slab{};
        cursor_slab.header.origin_node_id = config_.local_node_id;
        cursor_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
        cursor_slab.header.slab_seq = 1U;
        cursor_slab.header.created_utc_ms = 0LL;
        cursor_slab.records.reserve(authoritative_cursors.size());
        for (const auto& cursor : authoritative_cursors) {
            cursor_slab.records.emplace_back(cursor);
        }
        if (const Status st = staged_state.join_slab_for_recovery(cursor_slab); !st.ok()) {
            return st;
        }
    }

    const auto leases = staged_state.all_bucket_leases();
    std::vector<PermitFluxRecord> fluxes;
    bool has_permit_state = false;
    if (permits != nullptr) {
        fluxes = permits->snapshot_flux_records();
        for (const auto& flux : fluxes) {
            if (ballot_round(flux.slot_gen) > 0ULL ||
                flux.slot_handoff_seq > 0ULL ||
                flux.local_permit_turn > 0ULL) {
                has_permit_state = true;
                break;
            }
        }
    }

    const auto unsettled_tasks = staged_state.unsettled_tasks();
    const auto unsettled_revokes = staged_state.unsettled_revokes();
    const auto active_cursors = staged_state.active_cursors();
    const bool has_state =
        has_permit_state || !leases.empty() || !unsettled_tasks.empty() ||
        !unsettled_revokes.empty() || !active_cursors.empty() ||
        !staged_state.active_coalesce_watermarks().empty() ||
        !staged_state.known_seq_vector().empty();
    if (!has_state) {
        return Status::Error(StatusCode::ObserverColdStart);
    }

    for (const auto& lease : leases) {
        if (!validate_lease_record(lease)) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }

    const BucketId next_gc_wm = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);
    if (next_gc_wm > 0ULL) {
        // Preserve the pre-GC recovered state to verify that pruning buckets <= next_gc_wm
        // cannot destroy the true settlement winner (or permanent revoke) of any surviving step
        // and falsely expose a dominated loser in a higher bucket.
        const StateField pre_gc_state = staged_state;
        // Apply GC pruning to the staged copy so settlement viability reflects the exact
        // post-pruning state (bucket > next_gc_wm + retained cursors and watermarks).
        // Never fabricate settled_seq from bucket watermarks: if pruning would leave any surviving
        // unsettled step un-settleable or missing a lower viable unsettled predecessor, require
        // Observer bootstrap or authoritative cursor sync.
        staged_state.enforce_gc_watermark(next_gc_wm);

        std::unordered_map<EntityId, SeqNo> settled_by_entity;
        settled_by_entity.reserve(active_cursors.size());
        for (const auto& cursor : active_cursors) {
            auto [it, ins] = settled_by_entity.emplace(cursor.entity_id, cursor.settled_seq);
            if (!ins && cursor.settled_seq > it->second) {
                it->second = cursor.settled_seq;
            }
        }

        struct SurvivingSeqBounds {
            SeqNo min_seq{std::numeric_limits<SeqNo>::max()};
            SeqNo max_seq{0ULL};
        };
        std::unordered_map<EntityId, SurvivingSeqBounds> surviving_by_entity;
        std::unordered_set<EntitySeqKey, EntitySeqKeyHash> surviving_viable_steps;
        std::unordered_map<EntityId, std::vector<SeqNo>> pruned_unsettled_by_entity;

        auto inspect_record = [&](EntityId eid, SeqNo seq, BucketId bucket) -> bool {
            const auto sit = settled_by_entity.find(eid);
            const SeqNo settled = (sit == settled_by_entity.end()) ? 0ULL : sit->second;
            if (seq <= settled) {
                return true;
            }
            if (bucket > next_gc_wm) {
                if (!pre_gc_state.has_surviving_settlement_winner_above(eid, seq, next_gc_wm) ||
                    !staged_state.has_viable_settlement_path(eid, seq)) {
                    return false;
                }
                surviving_viable_steps.insert(EntitySeqKey{eid, seq});
                auto& bounds = surviving_by_entity[eid];
                if (seq < bounds.min_seq) {
                    bounds.min_seq = seq;
                }
                if (seq > bounds.max_seq) {
                    bounds.max_seq = seq;
                }
            } else {
                pruned_unsettled_by_entity[eid].push_back(seq);
            }
            return true;
        };

        for (const auto& task : unsettled_tasks) {
            if (!inspect_record(task.entity_id, task.seq, task.due_bucket)) {
                return Status::Error(StatusCode::ObserverColdStart);
            }
        }
        for (const auto& revoke : unsettled_revokes) {
            if (!inspect_record(revoke.entity_id, revoke.target_seq, revoke.target_due_bucket)) {
                return Status::Error(StatusCode::ObserverColdStart);
            }
        }

        for (const auto& [eid, bounds] : surviving_by_entity) {
            const auto sit = settled_by_entity.find(eid);
            const SeqNo settled = (sit == settled_by_entity.end()) ? 0ULL : sit->second;
            if (bounds.min_seq > settled + 1ULL) {
                return Status::Error(StatusCode::ObserverColdStart);
            }
            if (const auto pit = pruned_unsettled_by_entity.find(eid);
                pit != pruned_unsettled_by_entity.end()) {
                for (SeqNo pruned_seq : pit->second) {
                    if (pruned_seq < bounds.max_seq &&
                        surviving_viable_steps.find(EntitySeqKey{eid, pruned_seq}) ==
                            surviving_viable_steps.end()) {
                        return Status::Error(StatusCode::ObserverColdStart);
                    }
                }
            }
        }
    }

    if (const Status st = staged_state.finish_recovery_replay(now_utc_ms); !st.ok()) {
        return st;
    }

    state = std::move(staged_state);
    confirmed_gc_watermark_ = next_gc_wm;
    if (confirmed_gc_watermark_ > 0ULL) {
        for (auto it = bucket_leases_.begin(); it != bucket_leases_.end();) {
            if (it->first <= confirmed_gc_watermark_) {
                it = bucket_leases_.erase(it);
            } else {
                ++it;
            }
        }
    }

    for (const auto& lease : leases) {
        if (lease.owner_node_id == kInvalidNodeId) {
            continue;
        }
        if (confirmed_gc_watermark_ > 0ULL && lease.bucket_id <= confirmed_gc_watermark_) {
            continue;
        }
        auto [it, inserted] =
            bucket_leases_.emplace(lease.bucket_id, merge_lease_records(lease, lease));
        if (!inserted) {
            it->second = merge_lease_records(it->second, lease);
        }
        if (it->second.owner_node_id != config_.local_node_id &&
            is_valid_ballot_node_id(it->second.owner_node_id)) {
            cluster_members_.insert(it->second.owner_node_id);
            (void)peers_[it->second.owner_node_id];
        }
        if (it->second.owner_node_id == config_.local_node_id) {
            local_epoch_gen_ = std::max(local_epoch_gen_, it->second.epoch_gen);
        }
    }

    for (const auto& flux : fluxes) {
        if (flux.to_node_id != kInvalidNodeId && flux.to_node_id != config_.local_node_id &&
            is_valid_ballot_node_id(flux.to_node_id)) {
            cluster_members_.insert(flux.to_node_id);
            (void)peers_[flux.to_node_id];
        }
    }

    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(0ULL, config_.local_node_id));
    role_state_ = NodeRoleState::ActiveParticipant;
    return Status::Ok();
}

Status SyncCoordinator::register_cluster_member(NodeId peer_id) {
    if (!is_valid_ballot_node_id(peer_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    cluster_members_.insert(peer_id);
    if (peer_id != config_.local_node_id) {
        (void)peers_[peer_id];
    }
    return Status::Ok();
}

Status SyncCoordinator::confirm_peer_fenced(NodeId peer_id) {
    if (!is_valid_ballot_node_id(peer_id) || peer_id == config_.local_node_id) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    const auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (it->second.health == PeerHealthState::Fenced) {
        return Status::Ok();
    }
    if (it->second.health != PeerHealthState::TakingOver) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    it->second.health = PeerHealthState::Fenced;
    return Status::Ok();
}

Status SyncCoordinator::confirm_peer_rejoin(NodeId peer_id,
                                            uint64_t new_boot_id,
                                            UtcMs now_utc_ms) {
    if (!is_valid_ballot_node_id(peer_id) || peer_id == config_.local_node_id ||
        new_boot_id == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    PeerTracker& peer = peers_[peer_id];
    const uint64_t known_boot_id =
        std::max(peer.replay_window.peer_boot_id, peer.bound_boot_id);
    if (new_boot_id <= known_boot_id) {
        return Status::Error(StatusCode::StaleGeneration);
    }
    cluster_members_.insert(peer_id);
    peer.health = PeerHealthState::Alive;
    peer.last_heard_utc_ms = std::max(peer.last_heard_utc_ms, now_utc_ms);
    peer.has_reported_unsettled_bound = false;
    peer.min_unsettled_bucket.reset();
    peer.peer_sealed_bucket.reset();
    peer.bound_boot_id = new_boot_id;
    peer.bound_report_seq = 0ULL;
    peer.bound_observed_utc_ms = now_utc_ms;
    peer.replay_window = ReplayWindowState{};
    peer.replay_window.peer_boot_id = new_boot_id;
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
        if (confirmed_gc_watermark_ > 0ULL && lease->bucket_id <= confirmed_gc_watermark_) {
            continue;
        }
        auto [it, inserted] =
            bucket_leases_.emplace(lease->bucket_id, merge_lease_records(*lease, *lease));
        if (!inserted) {
            it->second = merge_lease_records(it->second, *lease);
        }
        if (it->second.owner_node_id != config_.local_node_id &&
            is_valid_ballot_node_id(it->second.owner_node_id)) {
            cluster_members_.insert(it->second.owner_node_id);
            (void)peers_[it->second.owner_node_id];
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
    if (!is_valid_ballot_node_id(config_.local_node_id) || config_.local_boot_id == 0ULL ||
        config_.max_udp_payload_bytes == 0U) {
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

    return {frame_encoded_slab(encoded, static_cast<uint16_t>(frag_count_sz), kind),
            Status::Ok()};
}

std::vector<std::vector<uint8_t>> SyncCoordinator::frame_encoded_slab(
    const std::vector<uint8_t>& encoded,
    uint16_t frag_count,
    UdpMessageKind kind) {
    const std::size_t max_chunk = config_.max_udp_payload_bytes;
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

    return datagrams;
}

Result<DecodedUdpFrame> SyncCoordinator::verify_and_decode_inbound(
    std::span<const uint8_t> datagram) {
    return verify_and_decode_inbound(datagram, 0LL);
}

Result<DecodedUdpFrame> SyncCoordinator::verify_and_decode_inbound(
    std::span<const uint8_t> datagram,
    UtcMs now_utc_ms) {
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
    const uint64_t known_boot_id =
        std::max(peer.replay_window.peer_boot_id, peer.bound_boot_id);

    // A fenced peer may only rejoin on a strictly newer authenticated boot_id.
    if (peer.health == PeerHealthState::Fenced && hdr.sender_boot_id <= known_boot_id) {
        return {{}, Status::Error(StatusCode::StaleGeneration)};
    }
    if (hdr.sender_boot_id == 0ULL) {
        return {{}, Status::Error(StatusCode::ReplayDetected)};
    }
    if (hdr.sender_boot_id < known_boot_id) {
        return {{}, Status::Error(StatusCode::StaleGeneration)};
    }

    if (!peer.replay_window.accept(hdr.sender_boot_id, hdr.packet_seq)) {
        return {{}, Status::Error(StatusCode::ReplayDetected)};
    }

    cluster_members_.insert(hdr.sender_node_id);

    const bool boot_advanced = (hdr.sender_boot_id > known_boot_id);
    if (peer.health == PeerHealthState::Fenced || boot_advanced) {
        peer.health = PeerHealthState::Alive;
        peer.has_reported_unsettled_bound = false;
        peer.min_unsettled_bucket.reset();
        peer.peer_sealed_bucket.reset();
        peer.bound_boot_id = hdr.sender_boot_id;
        peer.bound_report_seq = 0ULL;
    }

    if (now_utc_ms > 0LL) {
        peer.last_heard_utc_ms = std::max(peer.last_heard_utc_ms, now_utc_ms);
        if (peer.health == PeerHealthState::Suspect ||
            peer.health == PeerHealthState::TakingOver) {
            peer.health = PeerHealthState::Alive;
            peer.has_reported_unsettled_bound = false;
            peer.min_unsettled_bucket.reset();
            peer.peer_sealed_bucket.reset();
        }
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
    auto decoded = verify_and_decode_inbound(datagram, now_utc_ms);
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

    const BucketId gc_floor = std::max(confirmed_gc_watermark_, state.confirmed_gc_watermark());
    handoffs.reserve(affected_buckets.size());
    for (BucketId bucket_id : affected_buckets) {
        if (bucket_id == 0ULL || (gc_floor > 0ULL && bucket_id <= gc_floor)) {
            continue;
        }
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
        if (!can_advance_ballot(base_gen)) {
            continue;
        }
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
    if (!is_valid_ballot_node_id(peer_id) || peer_id == config_.local_node_id) {
        return;
    }
    cluster_members_.insert(peer_id);
    PeerTracker& peer = peers_[peer_id];
    if (peer.health == PeerHealthState::Fenced) {
        return;
    }
    if (std::max(peer.replay_window.peer_boot_id, peer.bound_boot_id) > 0ULL) {
        return;
    }
    if (peer.has_reported_unsettled_bound && now_utc_ms < peer.bound_observed_utc_ms) {
        return;
    }
    peer.has_reported_unsettled_bound = true;
    peer.min_unsettled_bucket = min_unsettled_bucket;
    // Legacy overload carries no peer_sealed_bucket proof and must never advance GC past 0.
    peer.peer_sealed_bucket = 0ULL;
    peer.bound_observed_utc_ms = std::max(peer.bound_observed_utc_ms, now_utc_ms);
    peer.last_heard_utc_ms = std::max(peer.last_heard_utc_ms, now_utc_ms);
    if (peer.health == PeerHealthState::Suspect || peer.health == PeerHealthState::TakingOver) {
        peer.health = PeerHealthState::Alive;
    }
}

Result<PeerUnsettledBoundReport> SyncCoordinator::build_local_unsettled_bound_report(
    StateField& local_state,
    UtcMs now_utc_ms,
    uint64_t report_seq) const noexcept {
    if (!is_valid_ballot_node_id(config_.local_node_id) || config_.local_boot_id == 0ULL ||
        report_seq == 0ULL) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (!can_participate_in_writes()) {
        return {{}, Status::Error(StatusCode::ObserverColdStart)};
    }
    local_state.advance_local_write_seal_bucket(local_state.sealed_bucket_for_utc_ms(now_utc_ms));
    return {
        PeerUnsettledBoundReport{
            config_.local_boot_id,
            report_seq,
            local_state.local_write_seal_bucket(),
            local_state.min_unsettled_bucket(),
            now_utc_ms,
        },
        Status::Ok(),
    };
}

void SyncCoordinator::record_peer_unsettled_bound(NodeId peer_id,
                                                  const PeerUnsettledBoundReport& report) {
    if (!is_valid_ballot_node_id(peer_id) || peer_id == config_.local_node_id ||
        report.peer_boot_id == 0ULL || report.report_seq == 0ULL) {
        return;
    }
    cluster_members_.insert(peer_id);
    PeerTracker& peer = peers_[peer_id];
    const uint64_t known_boot_id =
        std::max(peer.replay_window.peer_boot_id, peer.bound_boot_id);

    if (peer.health == PeerHealthState::Fenced) {
        if (report.peer_boot_id <= known_boot_id) {
            return;
        }
        peer.health = PeerHealthState::Alive;
        peer.replay_window = ReplayWindowState{};
        peer.replay_window.peer_boot_id = report.peer_boot_id;
        peer.bound_boot_id = report.peer_boot_id;
        peer.bound_report_seq = report.report_seq;
    } else {
        if (report.peer_boot_id < known_boot_id) {
            return;
        }
        if (report.peer_boot_id > known_boot_id) {
            peer.replay_window = ReplayWindowState{};
            peer.replay_window.peer_boot_id = report.peer_boot_id;
            peer.bound_boot_id = report.peer_boot_id;
            peer.bound_report_seq = report.report_seq;
            peer.health = PeerHealthState::Alive;
        } else {
            const uint64_t last_seq_in_boot =
                (peer.bound_boot_id == known_boot_id) ? peer.bound_report_seq : 0ULL;
            if (report.report_seq <= last_seq_in_boot) {
                return;
            }
            peer.bound_boot_id = known_boot_id;
            peer.replay_window.peer_boot_id =
                std::max(peer.replay_window.peer_boot_id, known_boot_id);
            peer.bound_report_seq = report.report_seq;
        }
    }

    peer.has_reported_unsettled_bound = true;
    peer.min_unsettled_bucket = report.min_unsettled_bucket;
    peer.peer_sealed_bucket = report.peer_sealed_bucket;
    peer.bound_observed_utc_ms = std::max(peer.bound_observed_utc_ms, report.observed_utc_ms);
    peer.last_heard_utc_ms = std::max(peer.last_heard_utc_ms, report.observed_utc_ms);
    if (peer.health == PeerHealthState::Suspect || peer.health == PeerHealthState::TakingOver) {
        peer.health = PeerHealthState::Alive;
    }
}

std::optional<BucketId> SyncCoordinator::compute_contiguous_gc_watermark(
    const StateField& local_state,
    BucketId current_sealed_bucket) const noexcept {
    // Refuse GC advancement when cluster membership is completely unknown.
    if (cluster_members_.empty() && peers_.empty()) {
        return std::nullopt;
    }

    std::optional<BucketId> global_min_unsettled = local_state.min_unsettled_bucket();
    BucketId effective_sealed = current_sealed_bucket;

    for (NodeId member : cluster_members_) {
        if (member == config_.local_node_id) {
            continue;
        }
        const auto pit = peers_.find(member);
        if (pit == peers_.end()) {
            return std::nullopt;
        }
        if (pit->second.health == PeerHealthState::Fenced) {
            continue;
        }
        if (!pit->second.has_reported_unsettled_bound) {
            return std::nullopt;
        }
    }

    for (const auto& [peer_id, tracker] : peers_) {
        if (peer_id == config_.local_node_id) {
            continue;
        }
        if (tracker.health == PeerHealthState::Fenced) {
            continue;
        }
        // Never jump over an un-fenced peer (Alive, Suspect, or TakingOver) whose
        // unsettled lower bound is unknown.
        if (!tracker.has_reported_unsettled_bound) {
            return std::nullopt;
        }
        if (!tracker.peer_sealed_bucket.has_value() || *tracker.peer_sealed_bucket == 0ULL) {
            return std::nullopt;
        }
        effective_sealed = std::min(effective_sealed, *tracker.peer_sealed_bucket);
        if (tracker.min_unsettled_bucket.has_value()) {
            if (!global_min_unsettled.has_value() ||
                *tracker.min_unsettled_bucket < *global_min_unsettled) {
                global_min_unsettled = *tracker.min_unsettled_bucket;
            }
        }
    }

    BucketId candidate = effective_sealed;
    if (global_min_unsettled.has_value()) {
        if (*global_min_unsettled == 0ULL || *global_min_unsettled <= confirmed_gc_watermark_) {
            return std::nullopt;
        }
        candidate = std::min<BucketId>(
            effective_sealed, static_cast<BucketId>(*global_min_unsettled - BucketId{1U}));
    }

    if (candidate == 0ULL || candidate < confirmed_gc_watermark_) {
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
    if (!is_valid_ballot_node_id(peer_id) || peer_id == config_.local_node_id) {
        return;
    }
    cluster_members_.insert(peer_id);
    PeerTracker& peer = peers_[peer_id];
    if (peer.health == PeerHealthState::Fenced) {
        return;
    }
    peer.last_heard_utc_ms = std::max(peer.last_heard_utc_ms, now_utc_ms);
    if (peer.health == PeerHealthState::Suspect || peer.health == PeerHealthState::TakingOver) {
        peer.health = PeerHealthState::Alive;
        // Require a fresh unsettled bound report after recovering from Suspect/TakingOver.
        peer.has_reported_unsettled_bound = false;
        peer.min_unsettled_bucket.reset();
        peer.peer_sealed_bucket.reset();
    }
}

void SyncCoordinator::evaluate_peer_timeouts(UtcMs now_utc_ms) {
    for (auto& [peer_id, peer] : peers_) {
        if (peer_id == config_.local_node_id || peer.health == PeerHealthState::Fenced) {
            continue;
        }
        if (peer.last_heard_utc_ms == 0LL) {
            peer.last_heard_utc_ms = now_utc_ms;
            continue;
        }
        const int64_t elapsed = now_utc_ms - peer.last_heard_utc_ms;
        if (elapsed >= config_.fence_timeout_ms) {
            // Timeout alone transitions only to TakingOver; GC exclusion requires explicit
            // confirm_peer_fenced() after sink-confirmed bucket/slot takeover.
            peer.health = PeerHealthState::TakingOver;
        } else if (elapsed >= config_.suspect_timeout_ms &&
                   peer.health == PeerHealthState::Alive) {
            peer.health = PeerHealthState::Suspect;
        }
    }
}

std::size_t SyncCoordinator::evict_expired_fragments(UtcMs now_utc_ms) noexcept {
    return reassembly_table_.evict_expired(now_utc_ms);
}

}  // namespace field_engine
