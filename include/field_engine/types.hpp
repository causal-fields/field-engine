#pragma once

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
using PermitTurn = uint64_t;
using UtcMs = int64_t;

// Hard UTC calendar date-time boundaries (milliseconds since 1970-01-01T00:00:00Z).
// Default valid range: 2020-01-01T00:00:00Z .. 2100-01-01T00:00:00Z.
inline constexpr UtcMs kDefaultMinValidUtcMs = 1577836800000LL;
inline constexpr UtcMs kDefaultMaxValidUtcMs = 4102444800000LL;

// Default hard upper cap on future scheduling horizon (366 days in ms).
inline constexpr int64_t kDefaultMaxHorizonMs = 366LL * 24LL * 3600LL * 1000LL;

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

enum class StatusCode : uint8_t {
    Ok = 0,
    InvalidArgument,
    OutOfTimeBounds,
    HorizonExceeded,
    Expired,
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
    NoPermitAvailable,
    ObserverColdStart,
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

// Per-task hard execution window in pure UTC milliseconds (DST-free).
// hard_deadline_utc_ms == 0 means no explicit deadline beyond cluster horizon.
struct TimeWindowBound {
    UtcMs not_before_utc_ms{0};
    UtcMs hard_deadline_utc_ms{0};

    [[nodiscard]] constexpr bool is_valid(UtcMs min_utc_ms = kDefaultMinValidUtcMs,
                                          UtcMs max_utc_ms = kDefaultMaxValidUtcMs) const noexcept {
        if (not_before_utc_ms < min_utc_ms || not_before_utc_ms > max_utc_ms) {
            return false;
        }
        if (hard_deadline_utc_ms != 0) {
            if (hard_deadline_utc_ms < not_before_utc_ms || hard_deadline_utc_ms > max_utc_ms) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] constexpr bool is_ready(UtcMs now_utc_ms) const noexcept {
        return now_utc_ms >= not_before_utc_ms;
    }

    [[nodiscard]] constexpr bool is_expired(UtcMs now_utc_ms) const noexcept {
        return hard_deadline_utc_ms != 0 && now_utc_ms >= hard_deadline_utc_ms;
    }
};

// Hard UTC calendar date-time validity window for periodic UTC slot schedules.
struct DateRangeBound {
    UtcMs valid_from_utc_ms{0};
    UtcMs valid_until_utc_ms{0};

    [[nodiscard]] constexpr bool is_valid(UtcMs min_utc_ms = kDefaultMinValidUtcMs,
                                          UtcMs max_utc_ms = kDefaultMaxValidUtcMs) const noexcept {
        return valid_from_utc_ms >= min_utc_ms &&
               valid_until_utc_ms <= max_utc_ms &&
               valid_from_utc_ms < valid_until_utc_ms;
    }

    [[nodiscard]] constexpr bool contains(UtcMs slot_utc_ms) const noexcept {
        return slot_utc_ms >= valid_from_utc_ms && slot_utc_ms < valid_until_utc_ms;
    }
};

}  // namespace field_engine
