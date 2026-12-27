#include "field_engine/field_slab.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "field_engine/crypto_crc.hpp"

namespace field_engine {
namespace {

inline constexpr std::size_t kSlabHeaderBytes = 64U;
inline constexpr std::size_t kHeaderCrcOffset = 48U;
inline constexpr std::size_t kTlvPrefixBytes = 5U;

void append_u8(std::vector<uint8_t>& out, uint8_t value) {
    out.push_back(value);
}

void append_u32_le(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value & 0xFFU));
    out.push_back(static_cast<uint8_t>((value >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((value >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((value >> 24U) & 0xFFU));
}

void append_u64_le(std::vector<uint8_t>& out, uint64_t value) {
    for (unsigned i = 0U; i < 8U; ++i) {
        out.push_back(static_cast<uint8_t>((value >> (i * 8U)) & 0xFFULL));
    }
}

void append_i64_le(std::vector<uint8_t>& out, int64_t value) {
    append_u64_le(out, static_cast<uint64_t>(value));
}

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

bool read_u8(std::span<const uint8_t> buf, std::size_t& offset, uint8_t& out) noexcept {
    if (buf.size() - offset < 1U) {
        return false;
    }
    out = buf[offset++];
    return true;
}

bool read_u16_le(std::span<const uint8_t> buf, std::size_t& offset, uint16_t& out) noexcept {
    if (buf.size() - offset < 2U) {
        return false;
    }
    out = static_cast<uint16_t>(buf[offset]) |
          static_cast<uint16_t>(static_cast<uint16_t>(buf[offset + 1U]) << 8U);
    offset += 2U;
    return true;
}

bool read_u32_le(std::span<const uint8_t> buf, std::size_t& offset, uint32_t& out) noexcept {
    if (buf.size() - offset < 4U) {
        return false;
    }
    out = static_cast<uint32_t>(buf[offset]) |
          (static_cast<uint32_t>(buf[offset + 1U]) << 8U) |
          (static_cast<uint32_t>(buf[offset + 2U]) << 16U) |
          (static_cast<uint32_t>(buf[offset + 3U]) << 24U);
    offset += 4U;
    return true;
}

bool read_u64_le(std::span<const uint8_t> buf, std::size_t& offset, uint64_t& out) noexcept {
    if (buf.size() - offset < 8U) {
        return false;
    }
    uint64_t value = 0ULL;
    for (unsigned i = 0U; i < 8U; ++i) {
        value |= static_cast<uint64_t>(buf[offset + i]) << (i * 8U);
    }
    out = value;
    offset += 8U;
    return true;
}

bool read_i64_le(std::span<const uint8_t> buf, std::size_t& offset, int64_t& out) noexcept {
    uint64_t raw = 0ULL;
    if (!read_u64_le(buf, offset, raw)) {
        return false;
    }
    out = static_cast<int64_t>(raw);
    return true;
}

void serialize_header_into(const FieldSlabHeader& hdr,
                           std::array<uint8_t, kSlabHeaderBytes>& out) noexcept {
    std::memcpy(out.data(), hdr.magic.data(), 4U);
    write_u16_le(out.data() + 4U, hdr.version);
    write_u16_le(out.data() + 6U, hdr.flags);
    write_u32_le(out.data() + 8U, hdr.origin_node_id);
    out[12] = hdr.lane_id;
    out[13] = hdr.reserved0[0];
    out[14] = hdr.reserved0[1];
    out[15] = hdr.reserved0[2];
    write_u64_le(out.data() + 16U, hdr.slab_seq);
    write_u64_le(out.data() + 24U, hdr.min_due_bucket);
    write_u64_le(out.data() + 32U, hdr.max_due_bucket);
    write_u32_le(out.data() + 40U, hdr.record_count);
    write_u32_le(out.data() + 44U, hdr.payload_bytes);
    write_u32_le(out.data() + 48U, hdr.header_crc32c);
    write_u32_le(out.data() + 52U, hdr.payload_crc32c);
    write_u64_le(out.data() + 56U, static_cast<uint64_t>(hdr.created_utc_ms));
}

bool validate_task_record(const TaskRecord& task) noexcept {
    return task.seq != 0ULL &&
           task.due_bucket != 0ULL &&
           static_cast<uint8_t>(task.channel) <= static_cast<uint8_t>(ChannelKind::PeriodicUtc);
}

bool validate_revoke_record(const RevokeTombstoneRecord& revoke) noexcept {
    return revoke.target_seq != 0ULL &&
           revoke.target_due_bucket != 0ULL &&
           static_cast<uint32_t>(revoke.reason) <=
               static_cast<uint32_t>(RevokeReason::SupersededByCoalesce);
}

bool validate_ownership_lease(const OwnershipLeaseRecord& lease) noexcept {
    if (lease.owner_node_id == kInvalidNodeId) {
        return lease.epoch_gen == 0ULL && lease.bucket_id == 0ULL;
    }
    return lease.bucket_id != 0ULL &&
           is_valid_ballot_node_id(lease.owner_node_id) &&
           ballot_owner(lease.epoch_gen) == lease.owner_node_id;
}

bool validate_permit_flux(const PermitFluxRecord& flux) noexcept {
    if (!is_valid_ballot_node_id(flux.to_node_id) ||
        !is_valid_ballot_node_id(flux.from_node_id)) {
        return false;
    }
    return ballot_owner(flux.slot_gen) == flux.to_node_id;
}

constexpr bool is_permanent_revoke(RevokeReason reason) noexcept {
    return reason == RevokeReason::Unspecified || reason == RevokeReason::ExplicitCancel;
}

RevokeTombstoneRecord normalize_permanent_revoke(RevokeTombstoneRecord revoke) noexcept {
    revoke.superseded_coalesce_version = 0ULL;
    revoke.superseded_coalescing_key = 0ULL;
    return revoke;
}

// Permanent revocations (Unspecified rank 1, ExplicitCancel rank 2) merge purely
// component-wise and strictly dominate TaskRecord and SupersededByCoalesce with
// zero field leakage.
RevokeTombstoneRecord merge_permanent_revoke(const RevokeTombstoneRecord& lhs,
                                             const RevokeTombstoneRecord& rhs) noexcept {
    RevokeTombstoneRecord merged{};
    merged.entity_id = lhs.entity_id;
    merged.target_seq = lhs.target_seq;
    merged.target_task_id = std::max(lhs.target_task_id, rhs.target_task_id);
    merged.target_due_bucket = std::max(lhs.target_due_bucket, rhs.target_due_bucket);
    merged.revoked_at_utc_ms = std::max(lhs.revoked_at_utc_ms, rhs.revoked_at_utc_ms);
    merged.reason = (lhs.reason == RevokeReason::ExplicitCancel ||
                     rhs.reason == RevokeReason::ExplicitCancel)
                        ? RevokeReason::ExplicitCancel
                        : RevokeReason::Unspecified;
    merged.superseded_coalesce_version = 0ULL;
    merged.superseded_coalescing_key = 0ULL;
    return merged;
}

RevokeTombstoneRecord make_superseded_from_task(const TaskRecord& task) noexcept {
    return RevokeTombstoneRecord{
        task.entity_id,
        task.seq,
        task.task_id,
        task.due_bucket,
        0LL,  // Deterministic timestamp for byte-identical cross-node joins.
        RevokeReason::SupersededByCoalesce,
        task.coalesce_version,
        task.coalescing_key,
    };
}

RevokeTombstoneRecord normalize_superseded_revoke(RevokeTombstoneRecord revoke) noexcept {
    revoke.revoked_at_utc_ms = 0LL;
    revoke.reason = RevokeReason::SupersededByCoalesce;
    return revoke;
}

struct NonPermanentEntry {
    bool is_superseded{false};
    TaskRecord task{};
    RevokeTombstoneRecord superseded{};
};

// Strict total order over non-permanent entries:
//   (due, cv, tid, ck, is_superseded ? 1 : 0, channel, payload)
// Placing due_bucket first guarantees bucket watermark projection P_W commutes with
// join_slabs: P_W(x join y) == P_W(x) join P_W(y) for every GC watermark W.
// Because is_superseded follows (due, cv, tid, ck), the inflationary closure Phi_WM
// (which maps a superseded TaskRecord to SupersededByCoalesce with the same
// (due, cv, tid, ck)) remains strictly monotone and idempotent with respect to max().
bool non_permanent_precedes(const NonPermanentEntry& lhs,
                            const NonPermanentEntry& rhs) noexcept {
    const BucketId l_due =
        lhs.is_superseded ? lhs.superseded.target_due_bucket : lhs.task.due_bucket;
    const BucketId r_due =
        rhs.is_superseded ? rhs.superseded.target_due_bucket : rhs.task.due_bucket;
    if (l_due != r_due) {
        return l_due < r_due;
    }
    const uint64_t l_cv =
        lhs.is_superseded ? lhs.superseded.superseded_coalesce_version : lhs.task.coalesce_version;
    const uint64_t r_cv =
        rhs.is_superseded ? rhs.superseded.superseded_coalesce_version : rhs.task.coalesce_version;
    if (l_cv != r_cv) {
        return l_cv < r_cv;
    }
    const TaskId l_tid = lhs.is_superseded ? lhs.superseded.target_task_id : lhs.task.task_id;
    const TaskId r_tid = rhs.is_superseded ? rhs.superseded.target_task_id : rhs.task.task_id;
    if (l_tid != r_tid) {
        return l_tid < r_tid;
    }
    const CoalescingKey l_ck =
        lhs.is_superseded ? lhs.superseded.superseded_coalescing_key : lhs.task.coalescing_key;
    const CoalescingKey r_ck =
        rhs.is_superseded ? rhs.superseded.superseded_coalescing_key : rhs.task.coalescing_key;
    if (l_ck != r_ck) {
        return l_ck < r_ck;
    }
    if (lhs.is_superseded != rhs.is_superseded) {
        return !lhs.is_superseded && rhs.is_superseded;
    }
    if (lhs.is_superseded) {
        return false;
    }
    if (lhs.task.channel != rhs.task.channel) {
        return static_cast<uint8_t>(lhs.task.channel) < static_cast<uint8_t>(rhs.task.channel);
    }
    return lhs.task.payload < rhs.task.payload;
}

EntityCursorRecord merge_cursor(const EntityCursorRecord& lhs,
                                const EntityCursorRecord& rhs) noexcept {
    EntityCursorRecord merged{};
    merged.entity_id = lhs.entity_id;
    merged.settled_seq = std::max(lhs.settled_seq, rhs.settled_seq);
    merged.closed = lhs.closed || rhs.closed;
    merged.closed_at_utc_ms = std::max(lhs.closed_at_utc_ms, rhs.closed_at_utc_ms);
    merged.retire_after_utc_ms = std::max(lhs.retire_after_utc_ms, rhs.retire_after_utc_ms);
    return merged;
}

OwnershipLeaseRecord merge_lease(const OwnershipLeaseRecord& lhs,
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

    // Unconditionally merge known_seq_vector component-wise via max() across ALL generations.
    std::map<EntityId, SeqNo> merged_known;
    for (const auto& item : lhs.known_seq_vector) {
        auto [it, inserted] = merged_known.emplace(item.entity_id, item.known_seq);
        if (!inserted && item.known_seq > it->second) {
            it->second = item.known_seq;
        }
    }
    for (const auto& item : rhs.known_seq_vector) {
        auto [it, inserted] = merged_known.emplace(item.entity_id, item.known_seq);
        if (!inserted && item.known_seq > it->second) {
            it->second = item.known_seq;
        }
    }
    merged.known_seq_vector.reserve(merged_known.size());
    for (const auto& [entity_id, seq] : merged_known) {
        merged.known_seq_vector.push_back(EntityKnownSeq{entity_id, seq});
    }
    return merged;
}

PermitFluxRecord merge_permit_flux(const PermitFluxRecord& lhs,
                                   const PermitFluxRecord& rhs) noexcept {
    const auto lhs_key = std::tie(lhs.slot_gen,
                                  lhs.slot_handoff_seq,
                                  lhs.to_node_id,
                                  lhs.from_node_id,
                                  lhs.local_permit_turn);
    const auto rhs_key = std::tie(rhs.slot_gen,
                                  rhs.slot_handoff_seq,
                                  rhs.to_node_id,
                                  rhs.from_node_id,
                                  rhs.local_permit_turn);
    return (lhs_key < rhs_key) ? rhs : lhs;
}

CoalesceWatermarkRecord project_watermark(const TaskRecord& task) noexcept {
    return CoalesceWatermarkRecord{
        task.entity_id,
        task.coalescing_key,
        task.coalesce_version,
        task.seq,
        task.task_id,
    };
}

}  // namespace

Result<std::vector<uint8_t>> encode_slab(const FieldSlab& slab) {
    if (!is_valid_ballot_node_id(slab.header.origin_node_id)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (slab.header.lane_id > static_cast<uint8_t>(HorizonLane::Far)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (slab.records.size() > std::numeric_limits<uint32_t>::max()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    std::vector<uint8_t> payload;
    payload.reserve(slab.records.size() * 64U);

    bool has_bucket = false;
    BucketId min_bucket = std::numeric_limits<BucketId>::max();
    BucketId max_bucket = 0ULL;
    auto track_bucket = [&](BucketId b) {
        has_bucket = true;
        min_bucket = std::min(min_bucket, b);
        max_bucket = std::max(max_bucket, b);
    };

    for (const auto& record : slab.records) {
        std::vector<uint8_t> body;
        SlabRecordType type = SlabRecordType::Task;

        if (const auto* task = std::get_if<TaskRecord>(&record)) {
            if (!validate_task_record(*task)) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            if (task->payload.size() > std::numeric_limits<uint32_t>::max()) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            track_bucket(task->due_bucket);
            type = SlabRecordType::Task;
            body.reserve(53U + task->payload.size());
            append_u64_le(body, task->entity_id);
            append_u64_le(body, task->seq);
            append_u64_le(body, task->task_id);
            append_u64_le(body, task->coalescing_key);
            append_u64_le(body, task->due_bucket);
            append_u8(body, static_cast<uint8_t>(task->channel));
            append_u64_le(body, task->coalesce_version);
            append_u32_le(body, static_cast<uint32_t>(task->payload.size()));
            body.insert(body.end(), task->payload.begin(), task->payload.end());
        } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
            if (!validate_revoke_record(*revoke)) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            track_bucket(revoke->target_due_bucket);
            type = SlabRecordType::RevokeTombstone;
            body.reserve(60U);
            append_u64_le(body, revoke->entity_id);
            append_u64_le(body, revoke->target_seq);
            append_u64_le(body, revoke->target_task_id);
            append_u64_le(body, revoke->target_due_bucket);
            append_i64_le(body, revoke->revoked_at_utc_ms);
            append_u32_le(body, static_cast<uint32_t>(revoke->reason));
            append_u64_le(body, revoke->superseded_coalesce_version);
            append_u64_le(body, revoke->superseded_coalescing_key);
        } else if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
            type = SlabRecordType::EntityCursor;
            body.reserve(33U);
            append_u64_le(body, cursor->entity_id);
            append_u64_le(body, cursor->settled_seq);
            append_u8(body, cursor->closed ? 1U : 0U);
            append_i64_le(body, cursor->closed_at_utc_ms);
            append_i64_le(body, cursor->retire_after_utc_ms);
        } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            if (!validate_ownership_lease(*lease)) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            if (lease->known_seq_vector.size() > std::numeric_limits<uint32_t>::max()) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            if (lease->owner_node_id != kInvalidNodeId) {
                track_bucket(lease->bucket_id);
            }
            type = SlabRecordType::OwnershipLease;
            body.reserve(24U + lease->known_seq_vector.size() * 16U);
            append_u64_le(body, lease->bucket_id);
            append_u32_le(body, lease->owner_node_id);
            append_u64_le(body, lease->epoch_gen);
            append_u32_le(body, static_cast<uint32_t>(lease->known_seq_vector.size()));
            for (const auto& entry : lease->known_seq_vector) {
                append_u64_le(body, entry.entity_id);
                append_u64_le(body, entry.known_seq);
            }
        } else if (const auto* flux = std::get_if<PermitFluxRecord>(&record)) {
            if (!validate_permit_flux(*flux)) {
                return {{}, Status::Error(StatusCode::InvalidArgument)};
            }
            type = SlabRecordType::PermitFlux;
            body.reserve(36U);
            append_u32_le(body, flux->from_node_id);
            append_u32_le(body, flux->to_node_id);
            append_u32_le(body, flux->slot_id);
            append_u64_le(body, flux->slot_gen);
            append_u64_le(body, flux->slot_handoff_seq);
            append_u64_le(body, flux->local_permit_turn);
        } else if (const auto* wm = std::get_if<CoalesceWatermarkRecord>(&record)) {
            type = SlabRecordType::CoalesceWatermark;
            body.reserve(40U);
            append_u64_le(body, wm->entity_id);
            append_u64_le(body, wm->coalescing_key);
            append_u64_le(body, wm->max_coalesce_version);
            append_u64_le(body, wm->max_seq);
            append_u64_le(body, wm->max_task_id);
        }

        if (body.size() > std::numeric_limits<uint32_t>::max()) {
            return {{}, Status::Error(StatusCode::InvalidArgument)};
        }
        append_u8(payload, static_cast<uint8_t>(type));
        append_u32_le(payload, static_cast<uint32_t>(body.size()));
        payload.insert(payload.end(), body.begin(), body.end());
    }

    if (payload.size() > std::numeric_limits<uint32_t>::max()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    FieldSlabHeader hdr = slab.header;
    hdr.magic = kFieldSlabMagic;
    hdr.version = kFieldSlabFormatVersion;
    hdr.reserved0 = {0U, 0U, 0U};
    if (has_bucket) {
        hdr.min_due_bucket = min_bucket;
        hdr.max_due_bucket = max_bucket;
    }
    hdr.record_count = static_cast<uint32_t>(slab.records.size());
    hdr.payload_bytes = static_cast<uint32_t>(payload.size());
    hdr.header_crc32c = 0U;
    hdr.payload_crc32c = crc32c(payload);

    std::array<uint8_t, kSlabHeaderBytes> raw_header{};
    serialize_header_into(hdr, raw_header);
    hdr.header_crc32c = crc32c(raw_header);
    write_u32_le(raw_header.data() + kHeaderCrcOffset, hdr.header_crc32c);

    std::vector<uint8_t> frame;
    frame.reserve(kSlabHeaderBytes + payload.size());
    frame.insert(frame.end(), raw_header.begin(), raw_header.end());
    frame.insert(frame.end(), payload.begin(), payload.end());
    return {std::move(frame), Status::Ok()};
}

Result<FieldSlab> decode_slab(std::span<const uint8_t> bytes) {
    if (bytes.size() < kSlabHeaderBytes) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    FieldSlab slab{};
    std::memcpy(slab.header.magic.data(), bytes.data(), 4U);
    if (slab.header.magic != kFieldSlabMagic) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    std::size_t offset = 4U;
    if (!read_u16_le(bytes, offset, slab.header.version) ||
        !read_u16_le(bytes, offset, slab.header.flags) ||
        !read_u32_le(bytes, offset, slab.header.origin_node_id) ||
        !read_u8(bytes, offset, slab.header.lane_id) ||
        !read_u8(bytes, offset, slab.header.reserved0[0]) ||
        !read_u8(bytes, offset, slab.header.reserved0[1]) ||
        !read_u8(bytes, offset, slab.header.reserved0[2]) ||
        !read_u64_le(bytes, offset, slab.header.slab_seq) ||
        !read_u64_le(bytes, offset, slab.header.min_due_bucket) ||
        !read_u64_le(bytes, offset, slab.header.max_due_bucket) ||
        !read_u32_le(bytes, offset, slab.header.record_count) ||
        !read_u32_le(bytes, offset, slab.header.payload_bytes) ||
        !read_u32_le(bytes, offset, slab.header.header_crc32c) ||
        !read_u32_le(bytes, offset, slab.header.payload_crc32c) ||
        !read_i64_le(bytes, offset, slab.header.created_utc_ms)) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    if (slab.header.version != kFieldSlabFormatVersion ||
        slab.header.lane_id > static_cast<uint8_t>(HorizonLane::Far) ||
        slab.header.reserved0 != std::array<uint8_t, 3U>{0U, 0U, 0U}) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    std::array<uint8_t, kSlabHeaderBytes> header_for_crc{};
    std::memcpy(header_for_crc.data(), bytes.data(), kSlabHeaderBytes);
    std::memset(header_for_crc.data() + kHeaderCrcOffset, 0, 4U);
    const uint32_t expected_header_crc = crc32c(header_for_crc);
    if (expected_header_crc != slab.header.header_crc32c) {
        return {{}, Status::Error(StatusCode::ChecksumMismatch)};
    }

    if (!is_valid_ballot_node_id(slab.header.origin_node_id)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    const uint64_t expected_total_u64 =
        static_cast<uint64_t>(kSlabHeaderBytes) + static_cast<uint64_t>(slab.header.payload_bytes);
    if (static_cast<uint64_t>(bytes.size()) != expected_total_u64) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    const std::span<const uint8_t> payload_span =
        bytes.subspan(kSlabHeaderBytes, slab.header.payload_bytes);
    const uint32_t expected_payload_crc = crc32c(payload_span);
    if (expected_payload_crc != slab.header.payload_crc32c) {
        return {{}, Status::Error(StatusCode::ChecksumMismatch)};
    }

    // Bound record_count before reserving memory so crafted headers cannot trigger OOM.
    if (static_cast<uint64_t>(slab.header.record_count) >
        static_cast<uint64_t>(payload_span.size()) / static_cast<uint64_t>(kTlvPrefixBytes)) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    slab.records.reserve(slab.header.record_count);
    std::size_t pos = 0U;
    for (uint32_t i = 0U; i < slab.header.record_count; ++i) {
        if (payload_span.size() - pos < kTlvPrefixBytes) {
            return {{}, Status::Error(StatusCode::CorruptedFrame)};
        }
        uint8_t raw_type = 0U;
        uint32_t body_len = 0U;
        if (!read_u8(payload_span, pos, raw_type) || !read_u32_le(payload_span, pos, body_len)) {
            return {{}, Status::Error(StatusCode::CorruptedFrame)};
        }
        if (payload_span.size() - pos < static_cast<std::size_t>(body_len)) {
            return {{}, Status::Error(StatusCode::CorruptedFrame)};
        }
        const std::span<const uint8_t> body = payload_span.subspan(pos, body_len);
        pos += body_len;

        std::size_t bpos = 0U;
        switch (static_cast<SlabRecordType>(raw_type)) {
            case SlabRecordType::Task: {
                TaskRecord task{};
                uint8_t raw_channel = 0U;
                uint32_t task_payload_len = 0U;
                if (!read_u64_le(body, bpos, task.entity_id) ||
                    !read_u64_le(body, bpos, task.seq) ||
                    !read_u64_le(body, bpos, task.task_id) ||
                    !read_u64_le(body, bpos, task.coalescing_key) ||
                    !read_u64_le(body, bpos, task.due_bucket) ||
                    !read_u8(body, bpos, raw_channel) ||
                    !read_u64_le(body, bpos, task.coalesce_version) ||
                    !read_u32_le(body, bpos, task_payload_len)) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                if (task.seq == 0ULL || task.due_bucket == 0ULL ||
                    raw_channel > static_cast<uint8_t>(ChannelKind::PeriodicUtc) ||
                    body.size() - bpos != static_cast<std::size_t>(task_payload_len)) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                task.channel = static_cast<ChannelKind>(raw_channel);
                task.payload.assign(body.begin() + static_cast<std::ptrdiff_t>(bpos), body.end());
                slab.records.emplace_back(std::move(task));
                break;
            }
            case SlabRecordType::RevokeTombstone: {
                RevokeTombstoneRecord revoke{};
                uint32_t raw_reason = 0U;
                if (!read_u64_le(body, bpos, revoke.entity_id) ||
                    !read_u64_le(body, bpos, revoke.target_seq) ||
                    !read_u64_le(body, bpos, revoke.target_task_id) ||
                    !read_u64_le(body, bpos, revoke.target_due_bucket) ||
                    !read_i64_le(body, bpos, revoke.revoked_at_utc_ms) ||
                    !read_u32_le(body, bpos, raw_reason) ||
                    !read_u64_le(body, bpos, revoke.superseded_coalesce_version) ||
                    !read_u64_le(body, bpos, revoke.superseded_coalescing_key) ||
                    bpos != body.size() ||
                    revoke.target_seq == 0ULL ||
                    revoke.target_due_bucket == 0ULL ||
                    raw_reason > static_cast<uint32_t>(RevokeReason::SupersededByCoalesce)) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                revoke.reason = static_cast<RevokeReason>(raw_reason);
                slab.records.emplace_back(revoke);
                break;
            }
            case SlabRecordType::EntityCursor: {
                EntityCursorRecord cursor{};
                uint8_t raw_closed = 0U;
                if (!read_u64_le(body, bpos, cursor.entity_id) ||
                    !read_u64_le(body, bpos, cursor.settled_seq) ||
                    !read_u8(body, bpos, raw_closed) ||
                    !read_i64_le(body, bpos, cursor.closed_at_utc_ms) ||
                    !read_i64_le(body, bpos, cursor.retire_after_utc_ms) ||
                    bpos != body.size() ||
                    raw_closed > 1U) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                cursor.closed = (raw_closed == 1U);
                slab.records.emplace_back(cursor);
                break;
            }
            case SlabRecordType::OwnershipLease: {
                OwnershipLeaseRecord lease{};
                uint32_t vec_len = 0U;
                if (!read_u64_le(body, bpos, lease.bucket_id) ||
                    !read_u32_le(body, bpos, lease.owner_node_id) ||
                    !read_u64_le(body, bpos, lease.epoch_gen) ||
                    !read_u32_le(body, bpos, vec_len)) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                if (!validate_ownership_lease(lease)) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                if (static_cast<uint64_t>(body.size() - bpos) !=
                    static_cast<uint64_t>(vec_len) * 16ULL) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                lease.known_seq_vector.reserve(vec_len);
                for (uint32_t j = 0U; j < vec_len; ++j) {
                    EntityKnownSeq item{};
                    if (!read_u64_le(body, bpos, item.entity_id) ||
                        !read_u64_le(body, bpos, item.known_seq)) {
                        return {{}, Status::Error(StatusCode::CorruptedFrame)};
                    }
                    lease.known_seq_vector.push_back(item);
                }
                slab.records.emplace_back(std::move(lease));
                break;
            }
            case SlabRecordType::PermitFlux: {
                PermitFluxRecord flux{};
                if (!read_u32_le(body, bpos, flux.from_node_id) ||
                    !read_u32_le(body, bpos, flux.to_node_id) ||
                    !read_u32_le(body, bpos, flux.slot_id) ||
                    !read_u64_le(body, bpos, flux.slot_gen) ||
                    !read_u64_le(body, bpos, flux.slot_handoff_seq) ||
                    !read_u64_le(body, bpos, flux.local_permit_turn) ||
                    bpos != body.size() ||
                    !validate_permit_flux(flux)) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                slab.records.emplace_back(flux);
                break;
            }
            case SlabRecordType::CoalesceWatermark: {
                CoalesceWatermarkRecord wm{};
                if (!read_u64_le(body, bpos, wm.entity_id) ||
                    !read_u64_le(body, bpos, wm.coalescing_key) ||
                    !read_u64_le(body, bpos, wm.max_coalesce_version) ||
                    !read_u64_le(body, bpos, wm.max_seq) ||
                    !read_u64_le(body, bpos, wm.max_task_id) ||
                    bpos != body.size()) {
                    return {{}, Status::Error(StatusCode::CorruptedFrame)};
                }
                slab.records.emplace_back(wm);
                break;
            }
            default:
                return {{}, Status::Error(StatusCode::CorruptedFrame)};
        }
    }

    if (pos != payload_span.size()) {
        return {{}, Status::Error(StatusCode::CorruptedFrame)};
    }

    return {std::move(slab), Status::Ok()};
}

Result<FieldSlab> join_slabs(const FieldSlab& lhs, const FieldSlab& rhs) {
    std::map<EntitySeqKey, RevokeTombstoneRecord> permanent_revokes;
    std::map<EntitySeqKey, std::vector<NonPermanentEntry>> non_permanent_candidates;
    std::map<EntityId, EntityCursorRecord> cursors;
    std::map<BucketId, OwnershipLeaseRecord> leases;
    std::map<SlotId, PermitFluxRecord> fluxes;
    std::map<CoalesceGroupKey, CoalesceWatermarkRecord> watermarks;

    // Pass 1: validate every record, collect watermarks, permanent revokes, and
    // non-permanent candidates so watermark closure Phi_WM runs over the full join watermark.
    auto absorb_records = [&](const std::vector<SlabRecord>& records) -> Status {
        for (const auto& record : records) {
            if (const auto* task = std::get_if<TaskRecord>(&record)) {
                if (!validate_task_record(*task)) {
                    return Status::Error(StatusCode::InvalidArgument);
                }
                if (task->coalescing_key != 0ULL) {
                    const CoalesceGroupKey gkey{task->entity_id, task->coalescing_key};
                    const CoalesceWatermarkRecord projected = project_watermark(*task);
                    auto [it, inserted] = watermarks.emplace(gkey, projected);
                    if (!inserted) {
                        it->second = merge_coalesce_watermark(it->second, projected);
                    }
                }
                const EntitySeqKey key{task->entity_id, task->seq};
                non_permanent_candidates[key].push_back(NonPermanentEntry{false, *task, {}});
            } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
                if (!validate_revoke_record(*revoke)) {
                    return Status::Error(StatusCode::InvalidArgument);
                }
                const EntitySeqKey key{revoke->entity_id, revoke->target_seq};
                if (is_permanent_revoke(revoke->reason)) {
                    const RevokeTombstoneRecord norm = normalize_permanent_revoke(*revoke);
                    auto [it, inserted] = permanent_revokes.emplace(key, norm);
                    if (!inserted) {
                        it->second = merge_permanent_revoke(it->second, norm);
                    }
                } else {
                    non_permanent_candidates[key].push_back(
                        NonPermanentEntry{true, {}, normalize_superseded_revoke(*revoke)});
                }
            } else if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
                auto [it, inserted] = cursors.emplace(cursor->entity_id, *cursor);
                if (!inserted) {
                    it->second = merge_cursor(it->second, *cursor);
                }
            } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
                if (!validate_ownership_lease(*lease)) {
                    return Status::Error(StatusCode::InvalidArgument);
                }
                auto [it, inserted] = leases.emplace(lease->bucket_id, merge_lease(*lease, *lease));
                if (!inserted) {
                    it->second = merge_lease(it->second, *lease);
                }
            } else if (const auto* flux = std::get_if<PermitFluxRecord>(&record)) {
                if (!validate_permit_flux(*flux)) {
                    return Status::Error(StatusCode::InvalidArgument);
                }
                auto [it, inserted] = fluxes.emplace(flux->slot_id, *flux);
                if (!inserted) {
                    it->second = merge_permit_flux(it->second, *flux);
                }
            } else if (const auto* wm = std::get_if<CoalesceWatermarkRecord>(&record)) {
                const CoalesceGroupKey gkey{wm->entity_id, wm->coalescing_key};
                auto [it, inserted] = watermarks.emplace(gkey, *wm);
                if (!inserted) {
                    it->second = merge_coalesce_watermark(it->second, *wm);
                }
            }
        }
        return Status::Ok();
    };

    if (const Status st = absorb_records(lhs.records); !st.ok()) {
        return {{}, st};
    }
    if (const Status st = absorb_records(rhs.records); !st.ok()) {
        return {{}, st};
    }

    // Pass 2: resolve each (entity_id, seq) key via strict semilattice law:
    //   - Permanent revokes strictly dominate non-permanent entries with zero leakage.
    //   - Otherwise apply monotone idempotent inflationary closure Phi_WM and take
    //     the unique maximum under non_permanent_precedes.
    std::map<EntitySeqKey, TaskRecord> final_tasks;
    std::map<EntitySeqKey, RevokeTombstoneRecord> final_revokes = std::move(permanent_revokes);

    for (auto& [key, candidates] : non_permanent_candidates) {
        if (final_revokes.find(key) != final_revokes.end()) {
            continue;
        }
        NonPermanentEntry best{};
        bool has_best = false;
        for (auto& entry : candidates) {
            if (!entry.is_superseded && entry.task.coalescing_key != 0ULL) {
                const CoalesceGroupKey gkey{entry.task.entity_id, entry.task.coalescing_key};
                const auto wm_it = watermarks.find(gkey);
                if (wm_it != watermarks.end() &&
                    coalesce_watermark_precedes(project_watermark(entry.task), wm_it->second)) {
                    entry = NonPermanentEntry{true, {}, make_superseded_from_task(entry.task)};
                }
            }
            if (!has_best || non_permanent_precedes(best, entry)) {
                best = std::move(entry);
                has_best = true;
            }
        }
        if (has_best) {
            if (best.is_superseded) {
                final_revokes.emplace(key, best.superseded);
            } else {
                final_tasks.emplace(key, std::move(best.task));
            }
        }
    }

    FieldSlab out{};
    out.header.magic = kFieldSlabMagic;
    out.header.version = kFieldSlabFormatVersion;
    out.header.flags = static_cast<uint16_t>(lhs.header.flags | rhs.header.flags);
    out.header.origin_node_id = std::max(lhs.header.origin_node_id, rhs.header.origin_node_id);
    out.header.lane_id = std::max(lhs.header.lane_id, rhs.header.lane_id);
    out.header.reserved0 = {0U, 0U, 0U};
    out.header.slab_seq = std::max(lhs.header.slab_seq, rhs.header.slab_seq);
    out.header.created_utc_ms = std::max(lhs.header.created_utc_ms, rhs.header.created_utc_ms);

    bool has_bucket = false;
    BucketId min_bucket = std::numeric_limits<BucketId>::max();
    BucketId max_bucket = 0ULL;
    auto track_bucket = [&](BucketId b) {
        has_bucket = true;
        min_bucket = std::min(min_bucket, b);
        max_bucket = std::max(max_bucket, b);
    };

    out.records.reserve(final_tasks.size() + final_revokes.size() + cursors.size() +
                        leases.size() + fluxes.size() + watermarks.size());
    for (auto& [key, task] : final_tasks) {
        (void)key;
        track_bucket(task.due_bucket);
        out.records.emplace_back(std::move(task));
    }
    for (auto& [key, revoke] : final_revokes) {
        (void)key;
        track_bucket(revoke.target_due_bucket);
        out.records.emplace_back(revoke);
    }
    for (auto& [entity_id, cursor] : cursors) {
        (void)entity_id;
        out.records.emplace_back(cursor);
    }
    for (auto& [bucket_id, lease] : leases) {
        (void)bucket_id;
        if (lease.owner_node_id != kInvalidNodeId) {
            track_bucket(lease.bucket_id);
        }
        out.records.emplace_back(std::move(lease));
    }
    for (auto& [slot_id, flux] : fluxes) {
        (void)slot_id;
        out.records.emplace_back(flux);
    }
    for (auto& [gkey, wm] : watermarks) {
        (void)gkey;
        out.records.emplace_back(wm);
    }

    out.header.min_due_bucket = has_bucket ? min_bucket : 0ULL;
    out.header.max_due_bucket = has_bucket ? max_bucket : 0ULL;
    out.header.record_count = static_cast<uint32_t>(out.records.size());
    return {std::move(out), Status::Ok()};
}

}  // namespace field_engine
