#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>

namespace field_engine {

using NodeId = uint32_t;
using EntityId = uint64_t;
using SeqNo = uint64_t;
using TaskId = uint64_t;
using CoalescingKey = uint64_t;
using BucketId = uint64_t;
using EpochGen = uint64_t;
using SlotId = uint32_t;
using SlotGen = uint64_t;
using SlabSeq = uint64_t;
using SegmentId = uint64_t;
using PermitTurn = uint64_t;
using UtcMs = int64_t;

// Strictly totally ordered node-disjoint ballot encoding for EpochGen and SlotGen:
//   ballot = (round << 16) | owner_node_id
// Valid owner_node_id range is [1, 0xFFFF]; kInvalidNodeId (0) is reserved strictly
// as the unclaimed/unassigned sentinel so valid node IDs never collide with an
// unclaimed sink slot sentinel {owner_node_id = 0, slot_gen = 0}.
// Distinct valid nodes can never produce an equal ballot at the same round (zero ties),
// and any ballot for a valid node is guaranteed strictly non-zero even at round 0.
inline constexpr NodeId kInvalidNodeId = 0U;
inline constexpr unsigned kBallotOwnerShift = 16U;
inline constexpr uint64_t kBallotOwnerMask = 0xFFFFULL;
inline constexpr NodeId kMaxBallotNodeId = 0xFFFFU;
inline constexpr uint64_t kMaxBallotRound = 0x0000FFFFFFFFFFFFULL;

[[nodiscard]] constexpr bool is_valid_ballot_node_id(NodeId owner_node_id) noexcept {
    return owner_node_id >= 1U && owner_node_id <= kMaxBallotNodeId;
}

[[nodiscard]] constexpr uint64_t make_ballot(uint64_t round, NodeId owner_node_id) noexcept {
    return ((round & kMaxBallotRound) << kBallotOwnerShift) |
           (static_cast<uint64_t>(owner_node_id) & kBallotOwnerMask);
}

static_assert(!is_valid_ballot_node_id(kInvalidNodeId));
static_assert(is_valid_ballot_node_id(1U));
static_assert(is_valid_ballot_node_id(kMaxBallotNodeId));
static_assert(!is_valid_ballot_node_id(kMaxBallotNodeId + 1U));
static_assert(make_ballot(0ULL, 1U) != 0ULL);

[[nodiscard]] constexpr uint64_t ballot_round(uint64_t ballot) noexcept {
    return ballot >> kBallotOwnerShift;
}

[[nodiscard]] constexpr NodeId ballot_owner(uint64_t ballot) noexcept {
    return static_cast<NodeId>(ballot & kBallotOwnerMask);
}

[[nodiscard]] constexpr bool can_advance_ballot(uint64_t current_ballot) noexcept {
    return ballot_round(current_ballot) < kMaxBallotRound;
}

[[nodiscard]] constexpr uint64_t next_ballot_above(uint64_t current_ballot,
                                                   NodeId new_owner_node_id) noexcept {
    return make_ballot(ballot_round(current_ballot) + 1ULL, new_owner_node_id);
}

[[nodiscard]] constexpr EpochGen make_epoch_gen(uint64_t round, NodeId owner_node_id) noexcept {
    return make_ballot(round, owner_node_id);
}

[[nodiscard]] constexpr SlotGen make_slot_gen(uint64_t round, NodeId owner_node_id) noexcept {
    return make_ballot(round, owner_node_id);
}

// Default bounded clock-skew seal margin (|delta_t| < delta_seal).
inline constexpr int64_t kDefaultClockSkewSealMs = 250LL;

// Mass-1 ownership rebalancing hysteresis threshold (+2).
inline constexpr std::size_t kRebalanceHysteresisDelta = 2U;

enum class HorizonLane : uint8_t {
    Near = 0,
    Far = 1,
};

enum class ChannelKind : uint8_t {
    Immediate = 0,
    Delayed = 1,
    PeriodicUtc = 2,
};

enum class RevokeReason : uint32_t {
    Unspecified = 0,
    ExplicitCancel = 1,
    SupersededByCoalesce = 2,
};

enum class StatusCode : uint8_t {
    Ok = 0,
    InvalidArgument,
    Corruption,
    CorruptedFrame,
    ChecksumMismatch,
    AuthFailed,
    ReplayDetected,
    StaleGeneration,
    BelowGcWatermark,
    PredecessorUnsettled,
    AlreadySettled,
    ConflictRevoked,
    ConflictExecuted,
    InFlightConflict,
    SlotClaimConflict,
    NoPermitAvailable,
    ObserverColdStart,
    FragmentBufferFull,
    IoError,
    NotImplemented,
};

struct Status {
    StatusCode code{StatusCode::Ok};

    [[nodiscard]] constexpr bool ok() const noexcept {
        return code == StatusCode::Ok;
    }

    [[nodiscard]] static constexpr Status Ok() noexcept {
        return Status{StatusCode::Ok};
    }

    [[nodiscard]] static constexpr Status Error(StatusCode err) noexcept {
        return Status{err};
    }
};

template <typename T>
struct Result {
    T value{};
    Status status{};

    [[nodiscard]] constexpr bool ok() const noexcept {
        return status.ok();
    }
};

// Primary causal identity key indexing both StateField and SinkInterface.
// Valid entity sequence numbers are 1-based (seq >= 1); initial settled_seq is 0.
struct EntitySeqKey {
    EntityId entity_id{0};
    SeqNo seq{0};

    [[nodiscard]] constexpr auto operator<=>(const EntitySeqKey&) const noexcept = default;
};

struct EntitySeqKeyHash {
    [[nodiscard]] constexpr std::size_t operator()(const EntitySeqKey& key) const noexcept {
        uint64_t h = key.entity_id ^ (key.seq * 0x9E3779B97F4A7C15ULL);
        h ^= h >> 30U;
        h *= 0xBF58476D1CE4E5B9ULL;
        h ^= h >> 27U;
        h *= 0x94D049BB133111EBULL;
        h ^= h >> 31U;
        return static_cast<std::size_t>(h);
    }
};

// Hot-key coalescing group key within an entity.
struct CoalesceGroupKey {
    EntityId entity_id{0};
    CoalescingKey coalescing_key{0};

    [[nodiscard]] constexpr auto operator<=>(const CoalesceGroupKey&) const noexcept = default;
};

struct CoalesceGroupKeyHash {
    [[nodiscard]] constexpr std::size_t operator()(const CoalesceGroupKey& key) const noexcept {
        uint64_t h = key.entity_id ^ (key.coalescing_key * 0x9E3779B97F4A7C15ULL);
        h ^= h >> 30U;
        h *= 0xBF58476D1CE4E5B9ULL;
        h ^= h >> 27U;
        h *= 0x94D049BB133111EBULL;
        h ^= h >> 31U;
        return static_cast<std::size_t>(h);
    }
};

}  // namespace field_engine
