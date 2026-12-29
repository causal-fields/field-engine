#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>
#include <type_traits>
#include <variant>
#include <vector>

#include "field_engine/types.hpp"

namespace field_engine {

// Endian-safe literal wire magic bytes ("FSLB") — zero byte-order reversal.
inline constexpr std::array<uint8_t, 4> kFieldSlabMagic{'F', 'S', 'L', 'B'};
inline constexpr uint16_t kFieldSlabFormatVersion = 2U;

enum class SlabRecordType : uint8_t {
    Task = 1,
    RevokeTombstone = 2,
    EntityCursor = 3,
    OwnershipLease = 4,
    PermitFlux = 5,
    CoalesceWatermark = 6,
};

// Fixed 64-byte header shared identically across RAM snapshots, append-only
// disk segments, and UDP peer replication.
// Wire encoding: magic bytes are literal wire order {'F','S','L','B'}; all
// multi-byte integers are serialized in canonical little-endian order.
// header_crc32c covers the 64-byte serialized header with header_crc32c ([48..51])
// zero-filled. payload_crc32c covers the packed TLV record array ([0..payload_bytes-1]).
// origin_node_id must satisfy is_valid_ballot_node_id() ([1, 0xFFFF]) on encoded slabs.
struct FieldSlabHeader {
    std::array<uint8_t, 4> magic{kFieldSlabMagic};
    uint16_t version{kFieldSlabFormatVersion};
    uint16_t flags{0};
    NodeId origin_node_id{kInvalidNodeId};
    uint8_t lane_id{static_cast<uint8_t>(HorizonLane::Near)};
    std::array<uint8_t, 3> reserved0{0, 0, 0};
    SlabSeq slab_seq{0};
    BucketId min_due_bucket{0};
    BucketId max_due_bucket{0};
    uint32_t record_count{0};
    uint32_t payload_bytes{0};
    uint32_t header_crc32c{0};
    uint32_t payload_crc32c{0};
    UtcMs created_utc_ms{0};
};

static_assert(std::is_standard_layout_v<FieldSlabHeader>,
              "FieldSlabHeader must be standard-layout");
static_assert(sizeof(FieldSlabHeader) == 64U,
              "FieldSlabHeader must remain exactly 64 bytes");
static_assert(offsetof(FieldSlabHeader, magic) == 0U);
static_assert(offsetof(FieldSlabHeader, origin_node_id) == 8U);
static_assert(offsetof(FieldSlabHeader, slab_seq) == 16U);
static_assert(offsetof(FieldSlabHeader, record_count) == 40U);
static_assert(offsetof(FieldSlabHeader, header_crc32c) == 48U);
static_assert(offsetof(FieldSlabHeader, payload_crc32c) == 52U);
static_assert(offsetof(FieldSlabHeader, created_utc_ms) == 56U);

// Native causal / delayed-bucket / UTC-periodic task intent.
// Indexed in 3D product-semilattice coordinates (entity_id, seq, due_bucket).
struct TaskRecord {
    EntityId entity_id{0};
    SeqNo seq{0};
    TaskId task_id{0};
    CoalescingKey coalescing_key{0};
    BucketId due_bucket{0};
    ChannelKind channel{ChannelKind::Immediate};
    uint64_t coalesce_version{0};
    std::vector<uint8_t> payload{};
};

// Monotone revocation tombstone targeting (entity_id, target_seq) in target_due_bucket.
// Lazily materialized RevokeReason::SupersededByCoalesce tombstones set deterministic
// revoked_at_utc_ms = 0 and retain superseded_coalesce_version / superseded_coalescing_key.
struct RevokeTombstoneRecord {
    EntityId entity_id{0};
    SeqNo target_seq{0};
    TaskId target_task_id{0};
    BucketId target_due_bucket{0};
    UtcMs revoked_at_utc_ms{0};
    RevokeReason reason{RevokeReason::ExplicitCancel};
    uint64_t superseded_coalesce_version{0};
    CoalescingKey superseded_coalescing_key{0};
};

// Entity-scoped (bucket = +infinity) cursor record (33 bytes on wire).
// Retired strictly on TTL expiry during prune_settled_buckets, never stripped by bucket GC.
struct EntityCursorRecord {
    EntityId entity_id{0};
    SeqNo settled_seq{0};
    bool closed{false};
    UtcMs closed_at_utc_ms{0};
    UtcMs retire_after_utc_ms{0};

    [[nodiscard]] constexpr bool operator==(const EntityCursorRecord&) const noexcept = default;
};

[[nodiscard]] constexpr bool is_trivial_cursor(const EntityCursorRecord& cursor) noexcept {
    return cursor.settled_seq == 0ULL && !cursor.closed && cursor.closed_at_utc_ms == 0LL &&
           cursor.retire_after_utc_ms == 0LL;
}

[[nodiscard]] constexpr EntityCursorRecord merge_cursor(
    const EntityCursorRecord& lhs,
    const EntityCursorRecord& rhs) noexcept {
    EntityCursorRecord merged{};
    merged.entity_id = lhs.entity_id;
    merged.settled_seq = (lhs.settled_seq < rhs.settled_seq) ? rhs.settled_seq : lhs.settled_seq;
    merged.closed = lhs.closed || rhs.closed;
    merged.closed_at_utc_ms =
        (lhs.closed_at_utc_ms < rhs.closed_at_utc_ms) ? rhs.closed_at_utc_ms : lhs.closed_at_utc_ms;
    merged.retire_after_utc_ms = (lhs.retire_after_utc_ms < rhs.retire_after_utc_ms)
                                     ? rhs.retire_after_utc_ms
                                     : lhs.retire_after_utc_ms;
    return merged;
}

struct EntityKnownSeq {
    EntityId entity_id{0};
    SeqNo known_seq{0};
};

// Per-bucket ownership lease carrying a strictly totally ordered node-disjoint
// ballot epoch_gen = (round << 16) | owner_node_id (1 <= owner_node_id <= 0xFFFF;
// kInvalidNodeId = 0 is reserved strictly as unassigned sentinel).
// Join rule: ownership takes max(epoch_gen); known_seq_vector merges component-wise
// via max() UNCONDITIONALLY across ALL generations.
struct OwnershipLeaseRecord {
    BucketId bucket_id{0};
    NodeId owner_node_id{kInvalidNodeId};
    EpochGen epoch_gen{0};
    std::vector<EntityKnownSeq> known_seq_vector{};
};

// Per-slot conserved permit transfer/reclaim record.
// slot_gen encodes (round << 16) | to_node_id (1 <= to_node_id <= 0xFFFF).
// slot_handoff_seq is strictly incremented by the current slot holder prior to
// durable flush and transfer. Join merges strictly by lexicographic max of
// (slot_gen, slot_handoff_seq).
struct PermitFluxRecord {
    NodeId from_node_id{kInvalidNodeId};
    NodeId to_node_id{kInvalidNodeId};
    SlotId slot_id{0};
    SlotGen slot_gen{0};
    uint64_t slot_handoff_seq{0};
    PermitTurn local_permit_turn{0};
};

// Bucket-scoped monotone hot-key watermark record (48 bytes on wire).
// Indexed in 3D product-semilattice coordinates (entity_id, coalescing_key, witness_due_bucket)
// and merged by lexicographic max of (max_coalesce_version, max_task_id, max_seq).
struct CoalesceWatermarkRecord {
    EntityId entity_id{0};
    CoalescingKey coalescing_key{0};
    uint64_t max_coalesce_version{0};
    SeqNo max_seq{0};
    TaskId max_task_id{0};
    BucketId witness_due_bucket{0};

    [[nodiscard]] constexpr bool operator==(const CoalesceWatermarkRecord&) const noexcept =
        default;
};

[[nodiscard]] constexpr bool coalesce_watermark_precedes(
    const CoalesceWatermarkRecord& lhs,
    const CoalesceWatermarkRecord& rhs) noexcept {
    return std::tie(lhs.max_coalesce_version, lhs.max_task_id, lhs.max_seq) <
           std::tie(rhs.max_coalesce_version, rhs.max_task_id, rhs.max_seq);
}

[[nodiscard]] constexpr CoalesceWatermarkRecord merge_coalesce_watermark(
    const CoalesceWatermarkRecord& lhs,
    const CoalesceWatermarkRecord& rhs) noexcept {
    if (coalesce_watermark_precedes(lhs, rhs)) {
        return rhs;
    }
    if (coalesce_watermark_precedes(rhs, lhs)) {
        return lhs;
    }
    CoalesceWatermarkRecord merged = lhs;
    merged.witness_due_bucket = (lhs.witness_due_bucket < rhs.witness_due_bucket)
                                    ? rhs.witness_due_bucket
                                    : lhs.witness_due_bucket;
    return merged;
}

[[nodiscard]] constexpr bool is_permanent_revoke(RevokeReason reason) noexcept {
    return reason == RevokeReason::Unspecified || reason == RevokeReason::ExplicitCancel;
}

[[nodiscard]] constexpr bool is_superseded_revoke(RevokeReason reason) noexcept {
    return reason == RevokeReason::SupersededByCoalesce;
}

[[nodiscard]] constexpr RevokeTombstoneRecord normalize_permanent_revoke(
    RevokeTombstoneRecord revoke) noexcept {
    revoke.superseded_coalesce_version = 0ULL;
    revoke.superseded_coalescing_key = 0ULL;
    return revoke;
}

// Permanent revocations (Unspecified rank 1, ExplicitCancel rank 2) within the same
// 3D StepBucketKey slot merge purely component-wise and strictly dominate non-permanent
// entries with zero field leakage (preserving strict associativity).
[[nodiscard]] constexpr RevokeTombstoneRecord merge_permanent_revoke(
    const RevokeTombstoneRecord& lhs,
    const RevokeTombstoneRecord& rhs) noexcept {
    RevokeTombstoneRecord merged{};
    merged.entity_id = lhs.entity_id;
    merged.target_seq = lhs.target_seq;
    merged.target_task_id =
        (lhs.target_task_id < rhs.target_task_id) ? rhs.target_task_id : lhs.target_task_id;
    merged.target_due_bucket = (lhs.target_due_bucket < rhs.target_due_bucket)
                                   ? rhs.target_due_bucket
                                   : lhs.target_due_bucket;
    merged.revoked_at_utc_ms = (lhs.revoked_at_utc_ms < rhs.revoked_at_utc_ms)
                                   ? rhs.revoked_at_utc_ms
                                   : lhs.revoked_at_utc_ms;
    merged.reason = (lhs.reason == RevokeReason::ExplicitCancel ||
                     rhs.reason == RevokeReason::ExplicitCancel)
                        ? RevokeReason::ExplicitCancel
                        : RevokeReason::Unspecified;
    merged.superseded_coalesce_version = 0ULL;
    merged.superseded_coalescing_key = 0ULL;
    return merged;
}

[[nodiscard]] constexpr RevokeTombstoneRecord make_superseded_from_task(
    const TaskRecord& task) noexcept {
    return RevokeTombstoneRecord{
        task.entity_id,
        task.seq,
        task.task_id,
        task.due_bucket,
        0LL,  // Deterministic timestamp for byte-identical cross-node settlement.
        RevokeReason::SupersededByCoalesce,
        task.coalesce_version,
        task.coalescing_key,
    };
}

[[nodiscard]] constexpr RevokeTombstoneRecord normalize_superseded_revoke(
    RevokeTombstoneRecord revoke) noexcept {
    revoke.revoked_at_utc_ms = 0LL;
    revoke.reason = RevokeReason::SupersededByCoalesce;
    return revoke;
}

struct NonPermanentEntry {
    bool is_superseded{false};
    TaskRecord task{};
    RevokeTombstoneRecord superseded{};
};

struct NonPermanentEntryView {
    const TaskRecord* task{nullptr};
    const RevokeTombstoneRecord* superseded{nullptr};

    [[nodiscard]] constexpr bool is_superseded() const noexcept { return superseded != nullptr; }
};

// Shared version-first strict total order over non-permanent entries:
//   (coalesce_version, task_id, due_bucket, coalescing_key, is_superseded ? 1 : 0, channel, payload)
// Combined with 3D StepBucketKey and CoalesceBucketKey coordinates, bucket projection P_W
// commutes strictly with join_slabs: P_W(A join B) == P_W(A) join P_W(B).
[[nodiscard]] inline bool non_permanent_precedes(const NonPermanentEntryView& lhs,
                                                 const NonPermanentEntryView& rhs) noexcept {
    const bool l_sup = lhs.is_superseded();
    const bool r_sup = rhs.is_superseded();
    const uint64_t l_cv =
        l_sup ? lhs.superseded->superseded_coalesce_version : lhs.task->coalesce_version;
    const uint64_t r_cv =
        r_sup ? rhs.superseded->superseded_coalesce_version : rhs.task->coalesce_version;
    if (l_cv != r_cv) {
        return l_cv < r_cv;
    }
    const TaskId l_tid = l_sup ? lhs.superseded->target_task_id : lhs.task->task_id;
    const TaskId r_tid = r_sup ? rhs.superseded->target_task_id : rhs.task->task_id;
    if (l_tid != r_tid) {
        return l_tid < r_tid;
    }
    const BucketId l_due = l_sup ? lhs.superseded->target_due_bucket : lhs.task->due_bucket;
    const BucketId r_due = r_sup ? rhs.superseded->target_due_bucket : rhs.task->due_bucket;
    if (l_due != r_due) {
        return l_due < r_due;
    }
    const CoalescingKey l_ck =
        l_sup ? lhs.superseded->superseded_coalescing_key : lhs.task->coalescing_key;
    const CoalescingKey r_ck =
        r_sup ? rhs.superseded->superseded_coalescing_key : rhs.task->coalescing_key;
    if (l_ck != r_ck) {
        return l_ck < r_ck;
    }
    if (l_sup != r_sup) {
        return !l_sup && r_sup;
    }
    if (l_sup) {
        return false;
    }
    if (lhs.task->channel != rhs.task->channel) {
        return static_cast<uint8_t>(lhs.task->channel) < static_cast<uint8_t>(rhs.task->channel);
    }
    return lhs.task->payload < rhs.task->payload;
}

[[nodiscard]] inline bool non_permanent_precedes(const NonPermanentEntry& lhs,
                                                 const NonPermanentEntry& rhs) noexcept {
    const NonPermanentEntryView lview = lhs.is_superseded
                                            ? NonPermanentEntryView{nullptr, &lhs.superseded}
                                            : NonPermanentEntryView{&lhs.task, nullptr};
    const NonPermanentEntryView rview = rhs.is_superseded
                                            ? NonPermanentEntryView{nullptr, &rhs.superseded}
                                            : NonPermanentEntryView{&rhs.task, nullptr};
    return non_permanent_precedes(lview, rview);
}

using SlabRecord = std::variant<
    TaskRecord,
    RevokeTombstoneRecord,
    EntityCursorRecord,
    OwnershipLeaseRecord,
    PermitFluxRecord,
    CoalesceWatermarkRecord>;

static_assert(std::variant_size_v<SlabRecord> == 6U,
              "SlabRecord must carry all 6 canonical FieldSlab record types");

struct FieldSlab {
    FieldSlabHeader header{};
    std::vector<SlabRecord> records{};
};

// Serialize a FieldSlab into its canonical binary frame with dual CRC32C.
[[nodiscard]] Result<std::vector<uint8_t>> encode_slab(const FieldSlab& slab);

// Parse and verify CRC32C checksums of a binary FieldSlab frame.
[[nodiscard]] Result<FieldSlab> decode_slab(std::span<const uint8_t> bytes);

// Unified monotone semilattice join operator (lhs U rhs) with optional uniform horizon
// projection (drop bucket-scoped records <= gc_watermark when gc_watermark > 0).
[[nodiscard]] Result<FieldSlab> join_slabs(const FieldSlab& lhs,
                                           const FieldSlab& rhs,
                                           BucketId gc_watermark = 0ULL);

}  // namespace field_engine
