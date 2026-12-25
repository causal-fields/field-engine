#pragma once

#include <cstdint>
#include <span>
#include <variant>
#include <vector>

#include "field_engine/types.hpp"

namespace field_engine {

inline constexpr uint32_t kFieldSlabMagic = 0x46534C42U;  // "FSLB"
inline constexpr uint16_t kFieldSlabFormatVersion = 1U;

enum class SlabRecordType : uint8_t {
    Task = 1,
    RevokeTombstone = 2,
    EntityCursor = 3,
    OwnershipLease = 4,
    PermitFlux = 5,
};

// Fixed 64-byte little-endian header shared identically across RAM snapshots,
// append-only disk segments, and UDP peer replication.
struct FieldSlabHeader {
    uint32_t magic{kFieldSlabMagic};
    uint16_t version{kFieldSlabFormatVersion};
    uint16_t flags{0};
    NodeId origin_node_id{0};
    uint8_t lane_id{static_cast<uint8_t>(HorizonLane::Near)};
    uint8_t reserved0[3]{0, 0, 0};
    SlabSeq slab_seq{0};
    BucketId min_due_bucket{0};
    BucketId max_due_bucket{0};
    uint32_t record_count{0};
    uint32_t payload_bytes{0};
    uint32_t header_crc32c{0};
    uint32_t payload_crc32c{0};
    UtcMs created_utc_ms{0};
};

static_assert(sizeof(FieldSlabHeader) == 64U, "FieldSlabHeader must remain exactly 64 bytes");

struct TaskRecord {
    EntityId entity_id{0};
    SeqNo seq{0};
    TaskId task_id{0};
    CoalescingKey coalescing_key{0};
    BucketId due_bucket{0};
    ChannelKind channel{ChannelKind::Immediate};
    TimeWindowBound time_bound{};
    uint64_t coalesce_version{0};
    std::vector<uint8_t> payload{};
};

struct RevokeTombstoneRecord {
    EntityId entity_id{0};
    TaskId target_task_id{0};
    SeqNo target_seq{0};
    UtcMs revoked_at_utc_ms{0};
    uint32_t reason_code{0};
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

struct OwnershipLeaseRecord {
    BucketId bucket_id{0};
    NodeId owner_node_id{0};
    EpochGen epoch_gen{0};
    std::vector<EntityKnownSeq> known_seq_vector{};
};

struct PermitFluxRecord {
    NodeId from_node_id{0};
    NodeId to_node_id{0};
    SlotId slot_id{0};
    SlotGen slot_gen{0};
    uint64_t sent_total{0};
    PermitTurn local_permit_turn{0};
};

using SlabRecord = std::variant<
    TaskRecord,
    RevokeTombstoneRecord,
    EntityCursorRecord,
    OwnershipLeaseRecord,
    PermitFluxRecord>;

struct FieldSlab {
    FieldSlabHeader header{};
    std::vector<SlabRecord> records{};
};

// Serialize a FieldSlab into its canonical little-endian binary frame with dual CRC32C.
[[nodiscard]] Result<std::vector<uint8_t>> encode_slab(const FieldSlab& slab);

// Parse and verify CRC32C checksums of a binary FieldSlab frame.
[[nodiscard]] Result<FieldSlab> decode_slab(std::span<const uint8_t> bytes);

// Unified monotone semilattice join operator (lhs U rhs) used identically by
// RAM state merges, crash recovery replay, and peer replication.
[[nodiscard]] Result<FieldSlab> join_slabs(const FieldSlab& lhs, const FieldSlab& rhs);

}  // namespace field_engine
