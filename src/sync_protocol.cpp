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
    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(uint64_t{0}, config_.local_node_id));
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

        // Refuse observer bootstrap if sink GC would prune ANY locally pre-existing unsettled
        // step whose settlement cursor is absent from the merged snapshot and that has no
        // surviving viable step above next_gc_wm — even when the entity has no higher surviving
        // steps post-merge.
        for (const auto& [eid, pruned_seqs] : pruned_unsettled_by_entity) {
            for (const SeqNo pruned_seq : pruned_seqs) {
                if (surviving_viable_steps.find(EntitySeqKey{eid, pruned_seq}) ==
                    surviving_viable_steps.end()) {
                    return Status::Error(StatusCode::ObserverColdStart);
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

        // In a multi-node cluster, if sink GC would prune ANY local unsettled step whose
        // settlement cursor is missing locally and that has no surviving viable step above
        // next_gc_wm (e.g., settled offline by a peer while this node was crashed), refuse
        // local activation and require ObserverColdStart sync so the node recovers
        // authoritative peer cursors instead of reusing entity seq numbers.
        bool has_uncovered_pruned_step = false;
        for (const auto& [eid, pruned_seqs] : pruned_unsettled_by_entity) {
            for (const SeqNo pruned_seq : pruned_seqs) {
                if (surviving_viable_steps.find(EntitySeqKey{eid, pruned_seq}) ==
                    surviving_viable_steps.end()) {
                    has_uncovered_pruned_step = true;
                    break;
                }
            }
            if (has_uncovered_pruned_step) {
                break;
            }
        }
        if (has_uncovered_pruned_step) {
            bool has_remote_peers = !peers_.empty();
            if (!has_remote_peers) {
                for (const NodeId member : cluster_members_) {
                    if (member != config_.local_node_id && is_valid_ballot_node_id(member)) {
                        has_remote_peers = true;
                        break;
                    }
                }
            }
            if (!has_remote_peers) {
                for (const auto& lease : leases) {
                    if (lease.owner_node_id != kInvalidNodeId &&
                        lease.owner_node_id != config_.local_node_id) {
                        has_remote_peers = true;
                        break;
                    }
                }
            }
            if (!has_remote_peers) {
                for (const auto& flux : fluxes) {
                    if (flux.to_node_id != kInvalidNodeId &&
                        flux.to_node_id != config_.local_node_id) {
                        has_remote_peers = true;
                        break;
                    }
                }
            }
            if (has_remote_peers) {
                return Status::Error(StatusCode::ObserverColdStart);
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

    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(uint64_t{0}, config_.local_node_id));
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

    local_epoch_gen_ = std::max(local_epoch_gen_, make_epoch_gen(uint64_t{0}, config_.local_node_id));
    return Status::Ok();
}

std::size_t estimate_slab_record_wire_bytes(const SlabRecord& rec) noexcept {
    // Exact encoded sizes from FieldSlab wire format (5B record prefix + body):
    //   TaskRecord: 5 + 53 + payload, RevokeTombstoneRecord: 5 + 60 = 65B,
    //   EntityCursorRecord: 5 + 33 = 38B, CoalesceWatermarkRecord: 5 + 48 = 53B,
    //   PermitFluxRecord: 5 + 36 = 41B, OwnershipLeaseRecord: 5 + 24 + 16*N.
    if (const auto* t = std::get_if<TaskRecord>(&rec)) {
        return 58U + t->payload.size();
    }
    if (std::holds_alternative<RevokeTombstoneRecord>(rec)) {
        return 65U;
    }
    if (std::holds_alternative<EntityCursorRecord>(rec)) {
        return 38U;
    }
    if (std::holds_alternative<CoalesceWatermarkRecord>(rec)) {
        return 53U;
    }
    if (std::holds_alternative<PermitFluxRecord>(rec)) {
        return 41U;
    }
    if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec)) {
        return 29U + l->known_seq_vector.size() * 16U;
    }
    return 65U;
}

std::size_t SyncCoordinator::max_slab_wire_bytes() const noexcept {
    if (config_.max_udp_payload_bytes == 0U ||
        config_.reassembly_config.max_fragments_per_slab == 0U) {
        return 0U;
    }
    const std::size_t max_frags = std::min<std::size_t>(
        config_.reassembly_config.max_fragments_per_slab, std::numeric_limits<uint16_t>::max());
    const std::size_t cap = std::min<std::size_t>(
        config_.reassembly_config.max_total_buffered_bytes,
        static_cast<std::size_t>(std::numeric_limits<uint32_t>::max()));
    if (max_frags > cap / config_.max_udp_payload_bytes) {
        return cap;
    }
    return max_frags * config_.max_udp_payload_bytes;
}

Result<std::vector<std::vector<uint8_t>>> SyncCoordinator::prepare_durable_outbound(
    StorageBackend& storage,
    const FieldSlab& slab,
    UdpMessageKind kind,
    bool* appended_out) {
    if (appended_out != nullptr) {
        *appended_out = false;
    }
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
    if (appended_out != nullptr) {
        *appended_out = true;
    }
    if (const Status sync_st = storage.flush_and_sync(); !sync_st.ok()) {
        return {{}, sync_st};
    }

    return {frame_encoded_slab(encoded, static_cast<uint16_t>(frag_count_sz), kind),
            Status::Ok()};
}

Result<std::vector<FieldSlab>> SyncCoordinator::build_mtu_bounded_fence_slabs(
    std::span<const OwnershipLeaseRecord> confirmed_handoffs,
    std::span<const PermitFluxRecord> confirmed_fluxes,
    const StateField& state,
    HorizonLane lane,
    UtcMs created_utc_ms) const {
    if (!is_valid_ballot_node_id(config_.local_node_id)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    const std::size_t frag_budget = max_slab_wire_bytes();
    const std::size_t max_frags = std::min<std::size_t>(
        config_.reassembly_config.max_fragments_per_slab, std::numeric_limits<uint16_t>::max());
    if (frag_budget < 64U || max_frags == 0U) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    std::vector<SlabRecord> recs;
    const auto known_vec = state.known_seq_vector();
    if (!known_vec.empty() && !confirmed_handoffs.empty()) {
        const std::size_t max_entries =
            std::max<std::size_t>(1U, (frag_budget > 128U) ? ((frag_budget - 128U) / 16U) : 1U);
        for (std::size_t off = 0U; off < known_vec.size(); off += max_entries) {
            OwnershipLeaseRecord carrier{};
            carrier.bucket_id = 0ULL;
            carrier.owner_node_id = kInvalidNodeId;
            carrier.epoch_gen = 0ULL;
            const std::size_t end = std::min(known_vec.size(), off + max_entries);
            carrier.known_seq_vector.assign(
                known_vec.begin() + static_cast<std::ptrdiff_t>(off),
                known_vec.begin() + static_cast<std::ptrdiff_t>(end));
            recs.emplace_back(std::move(carrier));
        }
    }
    for (const auto& h : confirmed_handoffs) {
        OwnershipLeaseRecord lean = h;
        lean.known_seq_vector.clear();
        recs.emplace_back(std::move(lean));
    }
    for (const auto& f : confirmed_fluxes) {
        recs.emplace_back(f);
    }
    if (recs.empty()) {
        return {std::vector<FieldSlab>{}, Status::Ok()};
    }

    auto fits_budget = [&](const FieldSlab& s) -> bool {
        auto enc = encode_slab(s);
        if (!enc.ok()) return false;
        const std::size_t frags =
            (enc.value.size() + config_.max_udp_payload_bytes - 1U) / config_.max_udp_payload_bytes;
        return enc.value.size() <= frag_budget && frags > 0U && frags <= max_frags;
    };

    auto make_empty_fence_slab = [&]() {
        FieldSlab s{};
        s.header.flags = 0U;
        s.header.origin_node_id = config_.local_node_id;
        s.header.lane_id = static_cast<uint8_t>(lane);
        s.header.slab_seq = 1ULL;
        s.header.created_utc_ms = created_utc_ms;
        return s;
    };

    std::vector<FieldSlab> batches;
    FieldSlab current = make_empty_fence_slab();
    std::size_t est_bytes = 64U;

    for (auto& rec : recs) {
        const std::size_t rec_est = estimate_slab_record_wire_bytes(rec);
        if (!current.records.empty() && est_bytes + rec_est > frag_budget) {
            if (!fits_budget(current)) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            batches.push_back(std::move(current));
            current = make_empty_fence_slab();
            est_bytes = 64U;
        }
        current.records.push_back(std::move(rec));
        est_bytes += rec_est;
        if (est_bytes > frag_budget) {
            if (!fits_budget(current)) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
        }
    }
    if (!current.records.empty()) {
        if (!fits_budget(current)) {
            return {{}, Status::Error(StatusCode::InvalidArgument)};
        }
        batches.push_back(std::move(current));
    }
    return {std::move(batches), Status::Ok()};
}

std::array<uint8_t, kFrontierHeartbeatPayloadBytes> encode_frontier_heartbeat(
    const FrontierHeartbeatPayload& p) noexcept {
    std::array<uint8_t, kFrontierHeartbeatPayloadBytes> out{};
    write_u64_le(out.data() + 0U, p.report_seq);
    write_u64_le(out.data() + 8U, p.sealed_bucket);
    write_u64_le(out.data() + 16U, p.min_unsettled_bucket);
    write_u64_le(out.data() + 24U, p.latest_local_slab_seq);
    write_u64_le(out.data() + 32U, p.confirmed_gc_watermark);
    write_u64_le(out.data() + 40U, p.permit_demand_turn);
    write_u32_le(out.data() + 48U, p.wanted_permits);
    write_u32_le(out.data() + 52U, p.flags);
    write_u64_le(out.data() + 56U, p.state_digest);
    write_u32_le(out.data() + 64U, p.advertised_origin_id);
    write_u64_le(out.data() + 68U, p.advertised_origin_boot_id);
    write_u64_le(out.data() + 76U, p.advertised_contiguous_seq);
    return out;
}

Result<FrontierHeartbeatPayload> decode_frontier_heartbeat(std::span<const uint8_t> b) noexcept {
    if (b.size() != kFrontierHeartbeatPayloadBytes) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }
    return {FrontierHeartbeatPayload{
                read_u64_le(b.data() + 0U), read_u64_le(b.data() + 8U),
                read_u64_le(b.data() + 16U), read_u64_le(b.data() + 24U),
                read_u64_le(b.data() + 32U), read_u64_le(b.data() + 40U),
                read_u32_le(b.data() + 48U), read_u32_le(b.data() + 52U),
                read_u64_le(b.data() + 56U), read_u32_le(b.data() + 64U),
                read_u64_le(b.data() + 68U), read_u64_le(b.data() + 76U)},
            Status::Ok()};
}

std::array<uint8_t, kSlabPullReqPayloadBytes> encode_slab_pull_req(
    const SlabPullReqPayload& p) noexcept {
    std::array<uint8_t, kSlabPullReqPayloadBytes> out{};
    write_u32_le(out.data() + 0U, p.origin_node_id);
    write_u32_le(out.data() + 4U, p.max_slabs);
    write_u64_le(out.data() + 8U, p.from_slab_seq);
    write_u64_le(out.data() + 16U, p.to_slab_seq);
    write_u64_le(out.data() + 24U, p.origin_boot_id);
    return out;
}

Result<SlabPullReqPayload> decode_slab_pull_req(std::span<const uint8_t> b) noexcept {
    if (b.size() != kSlabPullReqPayloadBytes) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }
    const SlabPullReqPayload out{read_u32_le(b.data() + 0U), read_u32_le(b.data() + 4U),
                                 read_u64_le(b.data() + 8U), read_u64_le(b.data() + 16U),
                                 read_u64_le(b.data() + 24U)};
    if (!is_valid_ballot_node_id(out.origin_node_id) || out.max_slabs == 0U ||
        out.from_slab_seq == 0ULL ||
        (out.to_slab_seq != 0ULL && out.to_slab_seq < out.from_slab_seq)) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }
    return {out, Status::Ok()};
}

std::array<uint8_t, kRecoverySyncReqPayloadBytes> encode_recovery_sync_req(
    const RecoverySyncReqPayload& p) noexcept {
    std::array<uint8_t, kRecoverySyncReqPayloadBytes> out{};
    write_u64_le(out.data() + 0U, p.req_nonce);
    write_u64_le(out.data() + 8U, p.known_gc_watermark);
    write_u64_le(out.data() + 16U, p.requester_latest_slab_seq);
    return out;
}

Result<RecoverySyncReqPayload> decode_recovery_sync_req(std::span<const uint8_t> b) noexcept {
    if (b.size() != kRecoverySyncReqPayloadBytes) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }
    return {RecoverySyncReqPayload{read_u64_le(b.data() + 0U), read_u64_le(b.data() + 8U),
                                   read_u64_le(b.data() + 16U)},
            Status::Ok()};
}

Result<std::vector<uint8_t>> SyncCoordinator::prepare_control_frame(
    UdpMessageKind kind, std::span<const uint8_t> payload) {
    if (!is_valid_ballot_node_id(config_.local_node_id) || config_.local_boot_id == 0ULL ||
        config_.max_udp_payload_bytes == 0U || payload.size() > config_.max_udp_payload_bytes ||
        (kind != UdpMessageKind::Heartbeat && kind != UdpMessageKind::ProbePing &&
         kind != UdpMessageKind::ProbeAck && kind != UdpMessageKind::SlabPullReq &&
         kind != UdpMessageKind::RecoverySyncReq)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if ((kind == UdpMessageKind::Heartbeat || kind == UdpMessageKind::SlabPullReq) &&
        !can_participate_in_writes()) {
        return {{}, Status::Error(StatusCode::ObserverColdStart)};
    }
    if (kind == UdpMessageKind::RecoverySyncReq &&
        role_state_ != NodeRoleState::ColdStartObserver) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    UdpFrameHeader hdr{kUdpFrameMagic, kUdpProtocolVersion, static_cast<uint8_t>(kind), 0U,
                       config_.local_node_id, static_cast<uint32_t>(payload.size()),
                       config_.local_boot_id, next_packet_seq_++, local_epoch_gen_,
                       0ULL, 0U, 1U, static_cast<uint32_t>(payload.size()), {}};
    std::vector<uint8_t> frame(kUdpHeaderBytes + payload.size());
    serialize_udp_header(hdr, frame.data());
    if (!payload.empty()) std::memcpy(frame.data() + kUdpHeaderBytes, payload.data(), payload.size());
    const HmacSha256Tag tag = hmac_sha256(config_.shared_hmac_key, frame);
    std::memcpy(frame.data() + kUdpHmacOffset, tag.data(), tag.size());
    return {std::move(frame), Status::Ok()};
}

Result<std::vector<std::vector<uint8_t>>> SyncCoordinator::prepare_read_only_slab_frames(
    const FieldSlab& slab, UdpMessageKind kind, uint64_t relayed_origin_boot_id) {
    if (!is_valid_ballot_node_id(config_.local_node_id) || config_.local_boot_id == 0ULL ||
        config_.max_udp_payload_bytes == 0U ||
        (kind != UdpMessageKind::SlabChunk && kind != UdpMessageKind::RecoverySyncSnap)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (!can_participate_in_writes()) return {{}, Status::Error(StatusCode::ObserverColdStart)};
    auto encoded_res = encode_slab(slab);
    if (!encoded_res.ok()) return {{}, encoded_res.status};
    const auto& encoded = encoded_res.value;
    const std::size_t max_chunk = config_.max_udp_payload_bytes;
    const std::size_t frag_count_sz = (encoded.size() + max_chunk - 1U) / max_chunk;
    if (encoded.size() > std::numeric_limits<uint32_t>::max() || frag_count_sz == 0U ||
        frag_count_sz > std::numeric_limits<uint16_t>::max() ||
        frag_count_sz > config_.reassembly_config.max_fragments_per_slab) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    const bool stamp_relayed_boot =
        (relayed_origin_boot_id != 0ULL && slab.header.origin_node_id != config_.local_node_id);
    return {frame_encoded_slab(
                encoded, static_cast<uint16_t>(frag_count_sz), kind,
                stamp_relayed_boot ? kUdpFrameFlagRelayedOriginBootId : 0U,
                stamp_relayed_boot ? relayed_origin_boot_id : 0ULL),
            Status::Ok()};
}

Result<std::vector<std::vector<uint8_t>>> SyncCoordinator::prepare_chunked_recovery_frames(
    const FieldSlab& full_snapshot_slab) {
    if (!is_valid_ballot_node_id(config_.local_node_id) || config_.local_boot_id == 0ULL ||
        config_.max_udp_payload_bytes == 0U) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (!can_participate_in_writes()) return {{}, Status::Error(StatusCode::ObserverColdStart)};

    const std::size_t max_frags = std::min<std::size_t>(
        config_.reassembly_config.max_fragments_per_slab, std::numeric_limits<uint16_t>::max());
    const std::size_t frag_budget = max_slab_wire_bytes();
    if (frag_budget < 64U || max_frags == 0U) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    // Strictly monotonic per-sender batch timestamp binds every chunk in a single recovery round.
    UtcMs batch_utc_ms = std::max<UtcMs>(full_snapshot_slab.header.created_utc_ms,
                                         last_recovery_batch_utc_ms_ + static_cast<UtcMs>(1));
    if (batch_utc_ms <= 0LL) {
        batch_utc_ms = 1LL;
    }
    last_recovery_batch_utc_ms_ = batch_utc_ms;

    auto fits_budget = [&](const FieldSlab& s) -> Result<std::vector<uint8_t>> {
        auto enc = encode_slab(s);
        if (!enc.ok()) return enc;
        const std::size_t frags =
            (enc.value.size() + config_.max_udp_payload_bytes - 1U) / config_.max_udp_payload_bytes;
        if (enc.value.size() > frag_budget || frags == 0U || frags > max_frags) {
            return {{}, Status::Error(StatusCode::InvalidArgument)};
        }
        return enc;
    };

    // Fast path: whole snapshot fits in a single RecoverySyncSnap slab.
    FieldSlab single_snap = full_snapshot_slab;
    single_snap.header.created_utc_ms = batch_utc_ms;
    single_snap.header.flags = kSlabFlagFullStateSnapshot;
    if (auto single_enc = fits_budget(single_snap); single_enc.ok()) {
        const uint16_t fcnt = static_cast<uint16_t>(
            (single_enc.value.size() + config_.max_udp_payload_bytes - 1U) /
            config_.max_udp_payload_bytes);
        return {frame_encoded_slab(single_enc.value, fcnt, UdpMessageKind::RecoverySyncSnap),
                Status::Ok()};
    }

    // Split into bounded indexed prefix SlabChunk slabs (non-permit records) + final
    // RecoverySyncSnap carrying all PermitFluxRecords and any trailing non-permit records.
    std::vector<SlabRecord> permit_recs;
    std::vector<SlabRecord> data_recs;
    data_recs.reserve(full_snapshot_slab.records.size());
    for (const auto& rec : full_snapshot_slab.records) {
        if (std::holds_alternative<PermitFluxRecord>(rec)) {
            permit_recs.push_back(rec);
        } else if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec);
                   l != nullptr && l->owner_node_id == kInvalidNodeId &&
                   !l->known_seq_vector.empty()) {
            const std::size_t max_entries =
                std::max<std::size_t>(1U, (frag_budget > 128U) ? ((frag_budget - 128U) / 16U) : 1U);
            for (std::size_t off = 0U; off < l->known_seq_vector.size(); off += max_entries) {
                OwnershipLeaseRecord part = *l;
                const std::size_t end = std::min(l->known_seq_vector.size(), off + max_entries);
                part.known_seq_vector.assign(
                    l->known_seq_vector.begin() + static_cast<std::ptrdiff_t>(off),
                    l->known_seq_vector.begin() + static_cast<std::ptrdiff_t>(end));
                data_recs.emplace_back(std::move(part));
            }
        } else {
            data_recs.push_back(rec);
        }
    }

    FieldSlab final_slab{};
    final_slab.header = full_snapshot_slab.header;
    final_slab.header.created_utc_ms = batch_utc_ms;
    final_slab.records = std::move(permit_recs);
    if (!fits_budget(final_slab).ok()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    std::vector<FieldSlab> prefix_slabs;
    FieldSlab current_prefix{};
    current_prefix.header = full_snapshot_slab.header;
    current_prefix.header.created_utc_ms = batch_utc_ms;
    current_prefix.header.slab_seq = 0ULL;
    std::size_t est_bytes = 64U;

    for (auto& rec : data_recs) {
        const std::size_t rec_est = estimate_slab_record_wire_bytes(rec);
        if (!current_prefix.records.empty() && est_bytes + rec_est > frag_budget) {
            if (!fits_budget(current_prefix).ok()) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            prefix_slabs.push_back(std::move(current_prefix));
            current_prefix = FieldSlab{};
            current_prefix.header = full_snapshot_slab.header;
            current_prefix.header.created_utc_ms = batch_utc_ms;
            current_prefix.header.slab_seq = 0ULL;
            est_bytes = 64U;
        }
        current_prefix.records.push_back(std::move(rec));
        est_bytes += rec_est;
        if (est_bytes > frag_budget) {
            if (!fits_budget(current_prefix).ok()) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
        }
    }

    if (!current_prefix.records.empty()) {
        FieldSlab trial_final = final_slab;
        for (const auto& rec : current_prefix.records) {
            trial_final.records.push_back(rec);
        }
        if (fits_budget(trial_final).ok()) {
            final_slab = std::move(trial_final);
        } else {
            if (!fits_budget(current_prefix).ok()) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            prefix_slabs.push_back(std::move(current_prefix));
        }
    }

    if (prefix_slabs.size() > kMaxRecoveryPrefixChunks) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    const uint32_t prefix_count = static_cast<uint32_t>(prefix_slabs.size());
    const uint32_t total_chunks = prefix_count + 1U;
    const bool extended = (prefix_count > 0x0FFFU);
    const uint16_t count_bits =
        static_cast<uint16_t>((prefix_count & 0x0FFFU) << kSlabChunkCountShift);
    const uint16_t ext_bit = extended ? kSlabFlagExtendedChunkCount : 0U;

    std::vector<std::vector<uint8_t>> all_frames;
    for (uint32_t idx = 0U; idx < prefix_count; ++idx) {
        auto& ps = prefix_slabs[idx];
        ps.header.created_utc_ms = batch_utc_ms;
        ps.header.slab_seq =
            (static_cast<uint64_t>(total_chunks) << 32U) | static_cast<uint64_t>(idx);
        ps.header.flags = static_cast<uint16_t>(kSlabFlagRecoveryPrefixChunk | ext_bit | count_bits);
        auto pf = prepare_read_only_slab_frames(ps, UdpMessageKind::SlabChunk);
        if (!pf.ok()) return {{}, pf.status};
        for (auto& d : pf.value) all_frames.push_back(std::move(d));
    }
    final_slab.header.created_utc_ms = batch_utc_ms;
    final_slab.header.flags = prefix_slabs.empty()
        ? kSlabFlagFullStateSnapshot
        : static_cast<uint16_t>(kSlabFlagFullStateSnapshot | kSlabFlagChunkedSnapshot |
                                ext_bit | count_bits);
    auto ff = prepare_read_only_slab_frames(final_slab, UdpMessageKind::RecoverySyncSnap);
    if (!ff.ok()) return {{}, ff.status};
    for (auto& d : ff.value) all_frames.push_back(std::move(d));
    return {std::move(all_frames), Status::Ok()};
}

ChunkedRecoveryAssembly::ChunkedRecoveryAssembly(StateFieldConfig state_cfg)
    : state_cfg_(state_cfg), assembled_state_(state_cfg) {}

void ChunkedRecoveryAssembly::reset() {
    origin_node_id_ = kInvalidNodeId;
    batch_utc_ms_ = 0LL;
    total_chunks_ = 0U;
    received_count_ = 0U;
    expected_prefix_mod_ = 0U;
    received_idx_.clear();
    assembled_state_ = StateField(state_cfg_);
    permits_.clear();
    final_slab_seq_ = 0ULL;
    has_batch_ = false;
    extended_batch_ = false;
    final_received_ = false;
    complete_ = false;
}

Status ChunkedRecoveryAssembly::feed_chunk(const FieldSlab& chunk) {
    if (!is_valid_ballot_node_id(chunk.header.origin_node_id)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    const uint16_t flags = chunk.header.flags;
    const bool is_prefix = (flags & kSlabFlagRecoveryPrefixChunk) != 0U;
    const bool is_final = (flags & kSlabFlagFullStateSnapshot) != 0U;
    const bool is_chunked = (flags & kSlabFlagChunkedSnapshot) != 0U;
    const bool is_extended = (flags & kSlabFlagExtendedChunkCount) != 0U;
    const uint32_t low_prefix_count =
        static_cast<uint32_t>(flags >> kSlabChunkCountShift);

    if (is_prefix == is_final) {
        return Status::Error(StatusCode::InvalidArgument);
    }

    // Single-chunk snapshot completes in one step.
    if (is_final && !is_chunked) {
        if (has_batch_ && chunk.header.origin_node_id == origin_node_id_ &&
            chunk.header.created_utc_ms < batch_utc_ms_) {
            return Status::Ok();
        }
        reset();
        const Status jst = assembled_state_.join_slab_for_recovery(chunk);
        if (!jst.ok()) {
            reset();
            return jst;
        }
        for (const auto& rec : chunk.records) {
            if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                permits_.push_back(*pf);
            }
        }
        origin_node_id_ = chunk.header.origin_node_id;
        batch_utc_ms_ = chunk.header.created_utc_ms;
        total_chunks_ = 1U;
        received_idx_.assign(1U, true);
        received_count_ = 1U;
        final_slab_seq_ = chunk.header.slab_seq;
        has_batch_ = true;
        final_received_ = true;
        complete_ = true;
        return Status::Ok();
    }

    uint32_t decoded_total = 0U;
    uint32_t chunk_index = 0U;
    if (is_prefix) {
        decoded_total = static_cast<uint32_t>(chunk.header.slab_seq >> 32U);
        chunk_index = static_cast<uint32_t>(chunk.header.slab_seq & 0xFFFFFFFFULL);
        if (decoded_total < 2U || decoded_total > kMaxRecoveryChunks ||
            chunk_index >= decoded_total - 1U) {
            return Status::Error(StatusCode::CorruptedFrame);
        }
        const uint32_t pcnt = decoded_total - 1U;
        if ((pcnt & 0x0FFFU) != low_prefix_count || (pcnt > 0x0FFFU) != is_extended) {
            return Status::Error(StatusCode::CorruptedFrame);
        }
    } else {
        if (!is_extended) {
            if (low_prefix_count == 0U) {
                return Status::Error(StatusCode::CorruptedFrame);
            }
            decoded_total = low_prefix_count + 1U;
            chunk_index = low_prefix_count;
        }
    }

    const bool same_batch =
        has_batch_ && chunk.header.origin_node_id == origin_node_id_ &&
        chunk.header.created_utc_ms == batch_utc_ms_;
    if (has_batch_ && !same_batch) {
        if (chunk.header.origin_node_id == origin_node_id_ &&
            chunk.header.created_utc_ms < batch_utc_ms_) {
            // Stale batch from same origin: drop without touching active assembly.
            return Status::Ok();
        }
        reset();
    }

    if (!has_batch_) {
        origin_node_id_ = chunk.header.origin_node_id;
        batch_utc_ms_ = chunk.header.created_utc_ms;
        extended_batch_ = is_extended;
        expected_prefix_mod_ = low_prefix_count;
        has_batch_ = true;
        if (decoded_total > 0U) {
            total_chunks_ = decoded_total;
            received_idx_.assign(total_chunks_, false);
        }
    } else {
        if (extended_batch_ != is_extended || expected_prefix_mod_ != low_prefix_count) {
            return Status::Error(StatusCode::CorruptedFrame);
        }
        if (decoded_total > 0U) {
            if (total_chunks_ == 0U) {
                total_chunks_ = decoded_total;
                received_idx_.assign(total_chunks_, false);
                if (final_received_) {
                    received_idx_[total_chunks_ - 1U] = true;
                }
            } else if (total_chunks_ != decoded_total) {
                return Status::Error(StatusCode::CorruptedFrame);
            }
        }
    }

    if (is_final) {
        if (final_received_) {
            return Status::Ok();
        }
        const Status jst = assembled_state_.join_slab_for_recovery(chunk);
        if (!jst.ok()) {
            return jst;
        }
        permits_.clear();
        for (const auto& rec : chunk.records) {
            if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                permits_.push_back(*pf);
            }
        }
        final_slab_seq_ = chunk.header.slab_seq;
        final_received_ = true;
        if (total_chunks_ > 0U) {
            received_idx_[total_chunks_ - 1U] = true;
        }
        ++received_count_;
    } else {
        if (received_idx_[chunk_index]) {
            return Status::Ok();
        }
        const Status jst = assembled_state_.join_slab_for_recovery(chunk);
        if (!jst.ok()) {
            return jst;
        }
        received_idx_[chunk_index] = true;
        ++received_count_;
    }

    if (total_chunks_ > 0U && final_received_ && received_count_ == total_chunks_) {
        complete_ = true;
    }
    return Status::Ok();
}

Result<ObserverBootstrapSnapshot> ChunkedRecoveryAssembly::build_bootstrap_snapshot(
    BucketId sink_gc_watermark) const {
    if (!complete_) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    auto exported_res =
        assembled_state_.export_snapshot_slab(origin_node_id_, HorizonLane::Near,
                                              final_slab_seq_, batch_utc_ms_);
    if (!exported_res.ok()) {
        return {{}, exported_res.status};
    }
    const FieldSlab& exported = exported_res.value;
    ObserverBootstrapSnapshot snap{};
    EpochGen max_gen = 0ULL;
    for (const auto& rec : exported.records) {
        if (const auto* t = std::get_if<TaskRecord>(&rec)) {
            if (sink_gc_watermark > 0ULL && t->due_bucket <= sink_gc_watermark) continue;
            snap.unsettled_tasks.push_back(*t);
        } else if (const auto* r = std::get_if<RevokeTombstoneRecord>(&rec)) {
            if (sink_gc_watermark > 0ULL && r->target_due_bucket <= sink_gc_watermark) continue;
            snap.unsettled_revokes.push_back(*r);
        } else if (const auto* w = std::get_if<CoalesceWatermarkRecord>(&rec)) {
            if (sink_gc_watermark > 0ULL && w->witness_due_bucket <= sink_gc_watermark) continue;
            snap.active_coalesce_watermarks.push_back(*w);
        } else if (const auto* c = std::get_if<EntityCursorRecord>(&rec)) {
            snap.active_cursors.push_back(*c);
        } else if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec)) {
            if (l->owner_node_id != kInvalidNodeId) {
                if (sink_gc_watermark > 0ULL && l->bucket_id <= sink_gc_watermark) continue;
                snap.bucket_leases.push_back(*l);
                if (l->epoch_gen > max_gen) max_gen = l->epoch_gen;
            }
        }
    }
    snap.known_seq_vector = assembled_state_.known_seq_vector();
    snap.permit_flux_ledger = permits_;
    snap.observed_gc_watermark = sink_gc_watermark;
    snap.observed_epoch_gen = max_gen;
    snap.verified_from_cluster_and_sink = true;
    return {std::move(snap), Status::Ok()};
}

Result<FieldSlab> ChunkedRecoveryAssembly::export_assembled_snapshot(
    HorizonLane lane,
    UtcMs now_utc_ms) const {
    if (!complete_) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    auto snap_res =
        assembled_state_.export_snapshot_slab(origin_node_id_, lane, final_slab_seq_, now_utc_ms);
    if (!snap_res.ok()) {
        return {{}, snap_res.status};
    }
    FieldSlab snap = std::move(snap_res.value);
    snap.header.flags = kSlabFlagFullStateSnapshot;
    for (const auto& pf : permits_) {
        snap.records.emplace_back(pf);
    }
    return {std::move(snap), Status::Ok()};
}

std::vector<std::vector<uint8_t>> SyncCoordinator::frame_encoded_slab(
    const std::vector<uint8_t>& encoded,
    uint16_t frag_count,
    UdpMessageKind kind,
    uint8_t header_flags,
    uint64_t header_meta_override) {
    const std::size_t max_chunk = config_.max_udp_payload_bytes;
    const uint64_t slab_id = next_slab_id_++;
    const uint64_t header_meta =
        (header_meta_override != 0ULL) ? header_meta_override : local_epoch_gen_;
    std::vector<std::vector<uint8_t>> datagrams;
    datagrams.reserve(frag_count);
    for (uint16_t frag_idx = 0U; frag_idx < frag_count; ++frag_idx) {
        const std::size_t offset = static_cast<std::size_t>(frag_idx) * max_chunk;
        const std::size_t chunk_len = std::min(max_chunk, encoded.size() - offset);
        UdpFrameHeader hdr{kUdpFrameMagic, kUdpProtocolVersion, static_cast<uint8_t>(kind),
                           header_flags, config_.local_node_id, static_cast<uint32_t>(chunk_len),
                           config_.local_boot_id, next_packet_seq_++, header_meta,
                           slab_id, frag_idx, frag_count, static_cast<uint32_t>(encoded.size()), {}};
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
        hdr.kind > static_cast<uint8_t>(UdpMessageKind::RecoverySyncSnap)) {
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

Result<std::optional<FieldSlab>> SyncCoordinator::feed_verified_slab_frame(
    const DecodedUdpFrame& frame,
    UtcMs now_utc_ms) {
    return reassembly_table_.insert_verified_fragment(frame, now_utc_ms);
}

Result<std::optional<FieldSlab>> SyncCoordinator::receive_authenticated_slab_datagram(
    std::span<const uint8_t> datagram,
    UtcMs now_utc_ms) {
    auto decoded = verify_and_decode_inbound(datagram, now_utc_ms);
    if (!decoded.ok()) {
        return {std::nullopt, decoded.status};
    }
    return feed_verified_slab_frame(decoded.value, now_utc_ms);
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
        OwnershipLeaseRecord handoff{};
        handoff.bucket_id = bucket_id;
        handoff.owner_node_id = config_.local_node_id;
        handoff.epoch_gen = next_ballot_above(base_gen, config_.local_node_id);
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

BucketId SyncCoordinator::confirmed_gc_watermark() const noexcept {
    return confirmed_gc_watermark_;
}

void SyncCoordinator::advance_confirmed_gc_watermark(BucketId new_watermark) noexcept {
    if (new_watermark <= confirmed_gc_watermark_) {
        return;
    }
    confirmed_gc_watermark_ = new_watermark;
    for (auto it = bucket_leases_.begin(); it != bucket_leases_.end();) {
        if (it->first <= confirmed_gc_watermark_) {
            it = bucket_leases_.erase(it);
        } else {
            ++it;
        }
    }
}

uint64_t SyncCoordinator::peer_boot_id(NodeId peer_id) const noexcept {
    const auto it = peers_.find(peer_id);
    if (it == peers_.end()) {
        return 0ULL;
    }
    return std::max(it->second.replay_window.peer_boot_id, it->second.bound_boot_id);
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

void OriginBootTable::note_wal_slab_present(const FieldSlab& slab) {
    if (slab.header.origin_node_id == kInvalidNodeId) {
        return;
    }
    if ((slab.header.flags & (kSlabFlagFullStateSnapshot | kSlabFlagRecoveryPrefixChunk)) != 0U) {
        return;
    }
    auto& counts = wal_counts_[slab.header.origin_node_id];
    if (slab.header.lane_id == static_cast<uint8_t>(HorizonLane::Far)) {
        ++counts.far_count;
    } else {
        ++counts.near_count;
    }
}

void OriginBootTable::mark_unverified_disk(NodeId origin_node_id) {
    if (origin_node_id == kInvalidNodeId) {
        return;
    }
    auto& entry = entries_[origin_node_id];
    if (entry.source == OriginBootSource::None) {
        entry.source = OriginBootSource::UnverifiedDisk;
        entry.boot_id = 0ULL;
        entry.wal_floor = VerifiedBootWalFloor{};
    }
}

void OriginBootTable::reset_boots_preserve_wal_counts() {
    entries_.clear();
}

OriginBootObservation OriginBootTable::observe_boot(NodeId origin_node_id,
                                                    uint64_t boot_id,
                                                    bool is_direct) {
    OriginBootObservation obs{};
    if (origin_node_id == kInvalidNodeId || boot_id == 0ULL) {
        return obs;
    }
    const auto wcit = wal_counts_.find(origin_node_id);
    const OriginWalCounts counts =
        (wcit != wal_counts_.end()) ? wcit->second : OriginWalCounts{};
    auto& entry = entries_[origin_node_id];

    if (is_direct) {
        if (entry.source == OriginBootSource::None) {
            entry.source = OriginBootSource::Direct;
            entry.boot_id = boot_id;
            entry.wal_floor = VerifiedBootWalFloor{boot_id, counts.near_count, counts.far_count};
            obs.accepted = true;
            obs.state_reset_required = false;
        } else if (entry.source == OriginBootSource::UnverifiedDisk) {
            entry.source = OriginBootSource::Direct;
            entry.boot_id = boot_id;
            entry.wal_floor = VerifiedBootWalFloor{boot_id, counts.near_count, counts.far_count};
            obs.accepted = true;
            obs.state_reset_required = true;
        } else if (entry.source == OriginBootSource::Relayed) {
            if (boot_id == entry.boot_id) {
                entry.source = OriginBootSource::Direct;
                obs.accepted = true;
                obs.state_reset_required = false;
            } else {
                entry.source = OriginBootSource::Direct;
                entry.boot_id = boot_id;
                entry.wal_floor =
                    VerifiedBootWalFloor{boot_id, counts.near_count, counts.far_count};
                obs.accepted = true;
                obs.state_reset_required = true;
            }
        } else {
            // entry.source == OriginBootSource::Direct
            if (boot_id == entry.boot_id) {
                obs.accepted = true;
                obs.state_reset_required = false;
            } else if (boot_id > entry.boot_id) {
                entry.boot_id = boot_id;
                entry.wal_floor =
                    VerifiedBootWalFloor{boot_id, counts.near_count, counts.far_count};
                obs.accepted = true;
                obs.state_reset_required = true;
            } else {
                obs.accepted = false;
                obs.state_reset_required = false;
            }
        }
    } else {
        if (entry.source == OriginBootSource::None) {
            entry.source = OriginBootSource::Relayed;
            entry.boot_id = boot_id;
            entry.wal_floor = VerifiedBootWalFloor{boot_id, counts.near_count, counts.far_count};
            obs.accepted = true;
            obs.state_reset_required = false;
        } else if (entry.source == OriginBootSource::UnverifiedDisk) {
            entry.source = OriginBootSource::Relayed;
            entry.boot_id = boot_id;
            entry.wal_floor = VerifiedBootWalFloor{boot_id, counts.near_count, counts.far_count};
            obs.accepted = true;
            obs.state_reset_required = true;
        } else if (entry.source == OriginBootSource::Relayed) {
            if (boot_id == entry.boot_id) {
                obs.accepted = true;
                obs.state_reset_required = false;
            } else if (boot_id > entry.boot_id) {
                entry.boot_id = boot_id;
                entry.wal_floor =
                    VerifiedBootWalFloor{boot_id, counts.near_count, counts.far_count};
                obs.accepted = true;
                obs.state_reset_required = true;
            } else {
                obs.accepted = false;
                obs.state_reset_required = false;
            }
        } else {
            // entry.source == OriginBootSource::Direct
            obs.accepted = (boot_id == entry.boot_id);
            obs.state_reset_required = false;
        }
    }

    obs.active_boot_id = entry.boot_id;
    obs.source = entry.source;
    return obs;
}

uint64_t OriginBootTable::verified_boot_for(NodeId origin_node_id) const noexcept {
    const auto it = entries_.find(origin_node_id);
    if (it == entries_.end()) {
        return 0ULL;
    }
    if (it->second.source != OriginBootSource::Relayed &&
        it->second.source != OriginBootSource::Direct) {
        return 0ULL;
    }
    return it->second.boot_id;
}

bool OriginBootTable::has_verified_boot(NodeId origin_node_id) const noexcept {
    return verified_boot_for(origin_node_id) != 0ULL;
}

OriginBootSource OriginBootTable::source_for(NodeId origin_node_id) const noexcept {
    const auto it = entries_.find(origin_node_id);
    return (it == entries_.end()) ? OriginBootSource::None : it->second.source;
}

std::optional<VerifiedBootWalFloor> OriginBootTable::wal_floor_for(
    NodeId origin_node_id,
    uint64_t requested_boot_id) const noexcept {
    const auto it = entries_.find(origin_node_id);
    if (it == entries_.end()) {
        return std::nullopt;
    }
    const auto& entry = it->second;
    if (entry.source != OriginBootSource::Relayed && entry.source != OriginBootSource::Direct) {
        return std::nullopt;
    }
    if (entry.boot_id == 0ULL) {
        return std::nullopt;
    }
    if (requested_boot_id != 0ULL && requested_boot_id != entry.boot_id) {
        return std::nullopt;
    }
    return entry.wal_floor;
}

std::vector<FieldSlab> select_verified_wal_pull_slabs(
    std::vector<FieldSlab>& scanned_slabs,
    NodeId origin_node_id,
    const VerifiedBootWalFloor& wal_floor,
    SlabSeq from_slab_seq,
    SlabSeq to_slab_seq,
    uint32_t max_slabs) {
    if (origin_node_id == kInvalidNodeId || max_slabs == 0U) {
        return {};
    }
    std::size_t near_seen = 0U;
    std::size_t far_seen = 0U;
    std::map<SlabSeq, FieldSlab> disk_hits;

    for (auto& s : scanned_slabs) {
        if (s.header.origin_node_id != origin_node_id) {
            continue;
        }
        if ((s.header.flags & (kSlabFlagFullStateSnapshot | kSlabFlagRecoveryPrefixChunk)) != 0U) {
            continue;
        }
        const bool is_far = (s.header.lane_id == static_cast<uint8_t>(HorizonLane::Far));
        const std::size_t lane_idx = is_far ? far_seen++ : near_seen++;
        const std::size_t lane_floor =
            is_far ? wal_floor.far_wal_index : wal_floor.near_wal_index;
        if (lane_idx < lane_floor) {
            continue;
        }
        if (s.header.slab_seq < from_slab_seq ||
            (to_slab_seq != 0ULL && s.header.slab_seq > to_slab_seq)) {
            continue;
        }
        if (disk_hits.size() < max_slabs) {
            disk_hits.emplace(s.header.slab_seq, std::move(s));
        } else if (s.header.slab_seq < disk_hits.rbegin()->first) {
            disk_hits.erase(std::prev(disk_hits.end()));
            disk_hits.emplace(s.header.slab_seq, std::move(s));
        }
    }

    if (disk_hits.empty() || disk_hits.begin()->first != from_slab_seq) {
        return {};
    }
    std::vector<FieldSlab> out;
    out.reserve(disk_hits.size());
    for (auto& [_, ds] : disk_hits) {
        out.push_back(std::move(ds));
    }
    return out;
}

}  // namespace field_engine
