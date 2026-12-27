#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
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
// Indexed primarily by (entity_id, seq); ties broken deterministically by
// lexicographic max of (due_bucket, coalesce_version, task_id).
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
// Note: auto-generated RevokeReason::SupersededByCoalesce tombstones MUST set deterministic
// revoked_at_utc_ms = 0 and retain superseded_coalesce_version / superseded_coalescing_key
// so independent coalescing across nodes satisfies strict semilattice associativity without
// leaking fields into permanent revocations (Unspecified / ExplicitCancel).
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

struct EntityCursorRecord {
    EntityId entity_id{0};
    SeqNo settled_seq{0};
    bool closed{false};
    UtcMs closed_at_utc_ms{0};
    UtcMs retire_after_utc_ms{0};
};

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

// Monotone per-(entity_id, coalescing_key) watermark record carried directly inside
// FieldSlab so join_slabs preserves strict associativity (A U B) U C == A U (B U C)
// even when an intermediate TaskRecord B is explicitly revoked by C, and so crash
// recovery / GC residue re-absorption never lose hot-key coalescing history.
// Join rule: lexicographic max of (max_coalesce_version, max_seq, max_task_id).
struct CoalesceWatermarkRecord {
    EntityId entity_id{0};
    CoalescingKey coalescing_key{0};
    uint64_t max_coalesce_version{0};
    SeqNo max_seq{0};
    TaskId max_task_id{0};

    [[nodiscard]] constexpr bool operator==(const CoalesceWatermarkRecord&) const noexcept =
        default;
};

[[nodiscard]] constexpr bool coalesce_watermark_precedes(
    const CoalesceWatermarkRecord& lhs,
    const CoalesceWatermarkRecord& rhs) noexcept {
    if (lhs.max_coalesce_version != rhs.max_coalesce_version) {
        return lhs.max_coalesce_version < rhs.max_coalesce_version;
    }
    if (lhs.max_seq != rhs.max_seq) {
        return lhs.max_seq < rhs.max_seq;
    }
    return lhs.max_task_id < rhs.max_task_id;
}

[[nodiscard]] constexpr CoalesceWatermarkRecord merge_coalesce_watermark(
    const CoalesceWatermarkRecord& lhs,
    const CoalesceWatermarkRecord& rhs) noexcept {
    return coalesce_watermark_precedes(lhs, rhs) ? rhs : lhs;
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

// Unified monotone semilattice join operator (lhs U rhs) used identically by
// RAM state merges, crash recovery replay, and peer replication.
[[nodiscard]] Result<FieldSlab> join_slabs(const FieldSlab& lhs, const FieldSlab& rhs);

}  // namespace field_engine
