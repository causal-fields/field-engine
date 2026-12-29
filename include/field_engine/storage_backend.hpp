#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

struct SegmentDescriptor {
    SegmentId segment_id{0};
    HorizonLane lane{HorizonLane::Near};
    std::size_t byte_size{0};
    bool sealed{false};
};

struct StorageRecoveryReport {
    std::size_t slabs_loaded{0};
    std::size_t torn_tail_bytes_truncated{0};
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

    // Durability barrier invoked unconditionally by fsync-before-send prior to
    // transmitting ownership handoffs, permit transfers, or fence notices.
    // macOS SlabFileBackend uses F_FULLFSYNC; Linux uses fdatasync.
    [[nodiscard]] virtual Status flush_and_sync() = 0;

    // List sealed segments eligible for residue inspection and reclamation.
    [[nodiscard]] virtual Result<std::vector<SegmentDescriptor>> list_sealed_segments() const = 0;

    // Scan and decode all FieldSlabs inside a specific segment.
    // Mid-segment CRC/length mismatch returns hard StatusCode::Corruption.
    [[nodiscard]] virtual Result<std::vector<FieldSlab>> scan_segment(
        SegmentId segment_id) const = 0;

    // Strictly read-only, non-mutating full integrity scan of all segments.
    // Validates every sealed and active segment before returning; any corruption
    // or I/O error returns immediately with zero partial slabs.
    [[nodiscard]] virtual Result<std::vector<FieldSlab>> scan_slabs_readonly() const = 0;

    // Order-independent crash recovery: scans all checksum-valid FieldSlabs
    // and feeds each into the caller's monotone join callback.
    // Corruption semantics:
    //   - Torn-tail frame at the end of an active segment: truncated to the last
    //     valid slab boundary before appending (or rotated to a fresh segment).
    //   - Mid-segment magic/length/CRC32C corruption: returns hard StatusCode::Corruption
    //     and NEVER silently skips corrupted frames.
    [[nodiscard]] virtual Result<StorageRecoveryReport> recover(
        const std::function<Status(const FieldSlab&)>& on_slab) = 0;

    // Crash-safe idempotent residue re-absorption and whole-segment unlink:
    //   1. If residue_slab is present, write the framed slab into the new/active segment;
    //   2. F_FULLFSYNC (macOS) / fdatasync (Linux) on the new/active segment fd;
    //   3. fsync(parent_dir_fd) so the new segment entry is durable;
    //   4. unlink(old_segment);
    //   5. fsync(parent_dir_fd) so the unlink is durable.
    [[nodiscard]] virtual Status reabsorb_and_unlink(
        SegmentId segment_id,
        std::optional<FieldSlab> residue_slab) = 0;

    // True when a cold-started node has no local durable epoch/watermark state
    // and MUST run the Cold-Start Observer Guard before participating in writes.
    // Non-bypassable invariant.
    [[nodiscard]] virtual bool requires_cold_start_observer_guard() const noexcept = 0;
};

struct InMemoryBackendConfig {
    bool enable_peer_replication_durability{true};
    std::size_t max_retained_slabs{4096U};
    std::size_t slabs_per_segment{64U};
};

// Pure in-memory backend. Cold-Start Observer Guard is unconditionally enforced
// (requires_cold_start_observer_guard() is always true; zero bypass switches).
class InMemoryBackend final : public StorageBackend {
public:
    explicit InMemoryBackend(InMemoryBackendConfig config = {});
    ~InMemoryBackend() override = default;

    [[nodiscard]] Status append_slab(const FieldSlab& slab) override;
    [[nodiscard]] Status flush_and_sync() override;
    [[nodiscard]] Result<std::vector<SegmentDescriptor>> list_sealed_segments() const override;
    [[nodiscard]] Result<std::vector<FieldSlab>> scan_segment(
        SegmentId segment_id) const override;
    [[nodiscard]] Result<std::vector<FieldSlab>> scan_slabs_readonly() const override;
    [[nodiscard]] Result<StorageRecoveryReport> recover(
        const std::function<Status(const FieldSlab&)>& on_slab) override;
    [[nodiscard]] Status reabsorb_and_unlink(
        SegmentId segment_id,
        std::optional<FieldSlab> residue_slab) override;
    [[nodiscard]] bool requires_cold_start_observer_guard() const noexcept override;

private:
    struct MemorySegment {
        SegmentDescriptor descriptor{};
        std::vector<FieldSlab> slabs{};
    };

    InMemoryBackendConfig config_{};
    SegmentId next_segment_id_{1U};
    std::array<SegmentId, 2U> active_segment_ids_{0U, 0U};
    std::unordered_map<SegmentId, MemorySegment> segments_{};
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
    [[nodiscard]] Result<std::vector<SegmentDescriptor>> list_sealed_segments() const override;
    [[nodiscard]] Result<std::vector<FieldSlab>> scan_segment(
        SegmentId segment_id) const override;
    [[nodiscard]] Result<std::vector<FieldSlab>> scan_slabs_readonly() const override;
    [[nodiscard]] Result<StorageRecoveryReport> recover(
        const std::function<Status(const FieldSlab&)>& on_slab) override;
    [[nodiscard]] Status reabsorb_and_unlink(
        SegmentId segment_id,
        std::optional<FieldSlab> residue_slab) override;
    [[nodiscard]] bool requires_cold_start_observer_guard() const noexcept override;

private:
    [[nodiscard]] Status ensure_directory_scanned();

    SlabFileBackendConfig config_{};
    int data_dir_fd_{-1};
    int near_fd_{-1};
    int far_fd_{-1};
    SegmentId next_segment_id_{1U};
    SegmentId near_segment_id_{0U};
    SegmentId far_segment_id_{0U};
    std::array<std::size_t, 2U> active_segment_bytes_{0U, 0U};
    std::array<uint64_t, 2U> active_slab_counts_{0U, 0U};
    std::array<bool, 2U> active_has_records_{false, false};
    std::array<bool, 2U> lane_dirty_error_{false, false};
    std::vector<SegmentDescriptor> sealed_segments_{};
    std::vector<std::string> pending_recovery_sync_paths_{};
    bool pending_dir_sync_{false};
    bool has_durable_state_{false};
    bool dir_scanned_{false};
};

}  // namespace field_engine
