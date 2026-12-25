#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

struct StorageRecoveryReport {
    std::size_t slabs_loaded{0};
    std::size_t corrupted_tail_bytes_ignored{0};
    std::size_t near_segments{0};
    std::size_t far_segments{0};
    bool recovered_from_disk{false};
};

// Abstract storage contract allowing zero-algorithm-change toggle between
// InMemoryBackend and SlabFileBackend.
class StorageBackend {
public:
    virtual ~StorageBackend() = default;

    // Append an immutable FieldSlab into the active horizon lane.
    [[nodiscard]] virtual Status append_slab(const FieldSlab& slab) = 0;

    // Durability barrier used by fsync-before-send prior to transmitting
    // ownership handoffs, permit transfers, or fence notices.
    // macOS SlabFileBackend uses F_FULLFSYNC; Linux uses fdatasync.
    [[nodiscard]] virtual Status flush_and_sync() = 0;

    // Order-independent crash recovery: scans all checksum-valid FieldSlabs
    // and feeds each into the caller's monotone join callback.
    [[nodiscard]] virtual Result<StorageRecoveryReport> recover(
        const std::function<Status(const FieldSlab&)>& on_slab) = 0;

    // Idempotently re-absorb sparse live residue into a new slab, fsync it,
    // and unlink the obsolete segment file as a single whole unit.
    [[nodiscard]] virtual Status reabsorb_and_unlink(
        HorizonLane lane,
        uint64_t segment_id,
        const std::vector<SlabRecord>& live_residue) = 0;

    // True when a cold-started node has no local durable epoch/watermark state
    // and must run the Cold-Start Observer Guard before participating in writes.
    [[nodiscard]] virtual bool requires_cold_start_observer_guard() const noexcept = 0;
};

struct InMemoryBackendConfig {
    bool enable_peer_replication_durability{true};
    bool enforce_cold_start_observer_guard{true};
    std::size_t max_retained_slabs{4096U};
};

class InMemoryBackend final : public StorageBackend {
public:
    explicit InMemoryBackend(InMemoryBackendConfig config = {});
    ~InMemoryBackend() override = default;

    [[nodiscard]] Status append_slab(const FieldSlab& slab) override;
    [[nodiscard]] Status flush_and_sync() override;
    [[nodiscard]] Result<StorageRecoveryReport> recover(
        const std::function<Status(const FieldSlab&)>& on_slab) override;
    [[nodiscard]] Status reabsorb_and_unlink(
        HorizonLane lane,
        uint64_t segment_id,
        const std::vector<SlabRecord>& live_residue) override;
    [[nodiscard]] bool requires_cold_start_observer_guard() const noexcept override;

private:
    InMemoryBackendConfig config_{};
    std::vector<FieldSlab> slabs_{};
};

struct SlabFileBackendConfig {
    std::string data_dir{};
    int64_t near_horizon_threshold_ms{300000LL};  // 5 minutes default split between Near and Far
    std::size_t segment_target_bytes{64U * 1024U * 1024U};
    bool use_full_fsync{true};  // F_FULLFSYNC on macOS; fdatasync on Linux
    std::size_t group_commit_max_batch{64U};
    int64_t group_commit_max_wait_us{1000LL};
};

class SlabFileBackend final : public StorageBackend {
public:
    explicit SlabFileBackend(SlabFileBackendConfig config);
    ~SlabFileBackend() override;

    SlabFileBackend(const SlabFileBackend&) = delete;
    SlabFileBackend& operator=(const SlabFileBackend&) = delete;

    [[nodiscard]] Status append_slab(const FieldSlab& slab) override;
    [[nodiscard]] Status flush_and_sync() override;
    [[nodiscard]] Result<StorageRecoveryReport> recover(
        const std::function<Status(const FieldSlab&)>& on_slab) override;
    [[nodiscard]] Status reabsorb_and_unlink(
        HorizonLane lane,
        uint64_t segment_id,
        const std::vector<SlabRecord>& live_residue) override;
    [[nodiscard]] bool requires_cold_start_observer_guard() const noexcept override;

private:
    SlabFileBackendConfig config_{};
    int near_fd_{-1};
    int far_fd_{-1};
    uint64_t near_segment_id_{0};
    uint64_t far_segment_id_{0};
};

}  // namespace field_engine
