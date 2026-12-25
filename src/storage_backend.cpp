#include "field_engine/storage_backend.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <limits>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <vector>

#include "field_engine/crypto_crc.hpp"

namespace field_engine {
namespace {

inline constexpr std::size_t kSlabHeaderBytes = 64U;
inline constexpr std::size_t kHeaderCrcOffset = 48U;

std::size_t lane_to_index(HorizonLane lane) noexcept {
    return (lane == HorizonLane::Far) ? 1U : 0U;
}

HorizonLane slab_lane(const FieldSlab& slab) noexcept {
    return (slab.header.lane_id == static_cast<uint8_t>(HorizonLane::Far)) ? HorizonLane::Far
                                                                           : HorizonLane::Near;
}

uint16_t read_u16_le_raw(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8U);
}

uint32_t read_u32_le_raw(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) | (static_cast<uint32_t>(p[3]) << 24U);
}

std::string format_segment_filename(HorizonLane lane, SegmentId segment_id, bool sealed) {
    char buf[64];
    const char* prefix = (lane == HorizonLane::Far) ? "far" : "near";
    const char* ext = sealed ? ".slab" : ".active";
    std::snprintf(buf, sizeof(buf), "%s_%016" PRIu64 "%s", prefix, segment_id, ext);
    return std::string(buf);
}

std::string join_path(const std::string& dir, const std::string& name) {
    if (dir.empty()) {
        return name;
    }
    if (dir.back() == '/') {
        return dir + name;
    }
    return dir + "/" + name;
}

bool parse_segment_filename(const std::string& name,
                            HorizonLane& lane_out,
                            SegmentId& id_out,
                            bool& is_sealed_out) {
    std::size_t prefix_len = 0U;
    if (name.size() > 5U + 16U && name.compare(0U, 5U, "near_") == 0) {
        lane_out = HorizonLane::Near;
        prefix_len = 5U;
    } else if (name.size() > 4U + 16U && name.compare(0U, 4U, "far_") == 0) {
        lane_out = HorizonLane::Far;
        prefix_len = 4U;
    } else {
        return false;
    }

    const std::size_t ext_pos = prefix_len + 16U;
    const std::size_t ext_len = name.size() - ext_pos;
    if (ext_len == 5U && name.compare(ext_pos, 5U, ".slab") == 0) {
        is_sealed_out = true;
    } else if (ext_len == 7U && name.compare(ext_pos, 7U, ".active") == 0) {
        is_sealed_out = false;
    } else {
        return false;
    }

    uint64_t parsed = 0ULL;
    for (std::size_t i = 0U; i < 16U; ++i) {
        const char ch = name[prefix_len + i];
        if (ch < '0' || ch > '9') {
            return false;
        }
        const uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (parsed > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
            return false;
        }
        parsed = parsed * 10ULL + digit;
    }
    if (parsed == 0ULL) {
        return false;
    }
    id_out = parsed;
    return true;
}

Status sync_file_fd(int fd, bool use_full_fsync) noexcept {
    if (fd < 0) {
        return Status::Ok();
    }
#if defined(__APPLE__)
    if (use_full_fsync) {
        return (::fcntl(fd, F_FULLFSYNC) == 0) ? Status::Ok() : Status::Error(StatusCode::IoError);
    }
    return (::fsync(fd) == 0) ? Status::Ok() : Status::Error(StatusCode::IoError);
#else
    (void)use_full_fsync;
    return (::fdatasync(fd) == 0) ? Status::Ok() : Status::Error(StatusCode::IoError);
#endif
}

Status sync_dir_fd(int dir_fd) noexcept {
    if (dir_fd < 0) {
        return Status::Error(StatusCode::IoError);
    }
    return (::fsync(dir_fd) == 0) ? Status::Ok() : Status::Error(StatusCode::IoError);
}

Status write_all_fd(int fd, std::span<const uint8_t> data) noexcept {
    std::size_t written = 0U;
    while (written < data.size()) {
        const ssize_t rc = ::write(fd, data.data() + written, data.size() - written);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return Status::Error(StatusCode::IoError);
        }
        if (rc == 0) {
            return Status::Error(StatusCode::IoError);
        }
        written += static_cast<std::size_t>(rc);
    }
    return Status::Ok();
}

Result<std::vector<uint8_t>> read_entire_file(const std::string& path) {
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        return {{}, Status::Error(StatusCode::IoError)};
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 0) {
        ::close(fd);
        return {{}, Status::Error(StatusCode::IoError)};
    }
    const std::size_t total_size = static_cast<std::size_t>(st.st_size);
    std::vector<uint8_t> buf(total_size);
    std::size_t offset = 0U;
    while (offset < total_size) {
        const ssize_t rc = ::read(fd, buf.data() + offset, total_size - offset);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            return {{}, Status::Error(StatusCode::IoError)};
        }
        if (rc == 0) {
            buf.resize(offset);
            break;
        }
        offset += static_cast<std::size_t>(rc);
    }
    ::close(fd);
    return {std::move(buf), Status::Ok()};
}

struct SegmentScanResult {
    std::vector<FieldSlab> slabs{};
    std::size_t valid_end_offset{0U};
    std::size_t torn_tail_bytes{0U};
};

Result<SegmentScanResult> scan_segment_bytes(std::span<const uint8_t> data, bool allow_torn_tail) {
    SegmentScanResult out{};
    std::size_t offset = 0U;

    while (offset < data.size()) {
        const std::size_t remaining = data.size() - offset;
        if (remaining < kSlabHeaderBytes) {
            if (allow_torn_tail) {
                out.valid_end_offset = offset;
                out.torn_tail_bytes = remaining;
                return {std::move(out), Status::Ok()};
            }
            return {{}, Status::Error(StatusCode::Corruption)};
        }

        const std::span<const uint8_t> hdr_span = data.subspan(offset, kSlabHeaderBytes);
        std::array<uint8_t, 4U> magic{};
        std::memcpy(magic.data(), hdr_span.data(), 4U);
        const uint16_t version = read_u16_le_raw(hdr_span.data() + 4U);
        const uint8_t lane_id = hdr_span[12];
        const bool reserved_ok = (hdr_span[13] == 0U && hdr_span[14] == 0U && hdr_span[15] == 0U);
        const uint32_t payload_bytes = read_u32_le_raw(hdr_span.data() + 44U);
        const uint32_t stored_hdr_crc = read_u32_le_raw(hdr_span.data() + kHeaderCrcOffset);

        std::array<uint8_t, kSlabHeaderBytes> hdr_copy{};
        std::memcpy(hdr_copy.data(), hdr_span.data(), kSlabHeaderBytes);
        std::memset(hdr_copy.data() + kHeaderCrcOffset, 0, 4U);
        const uint32_t computed_hdr_crc = crc32c(hdr_copy);

        if (magic != kFieldSlabMagic || version != kFieldSlabFormatVersion ||
            lane_id > static_cast<uint8_t>(HorizonLane::Far) || !reserved_ok ||
            computed_hdr_crc != stored_hdr_crc) {
            return {{}, Status::Error(StatusCode::Corruption)};
        }

        const uint64_t frame_bytes_u64 =
            static_cast<uint64_t>(kSlabHeaderBytes) + static_cast<uint64_t>(payload_bytes);
        if (frame_bytes_u64 > static_cast<uint64_t>(remaining)) {
            if (allow_torn_tail) {
                out.valid_end_offset = offset;
                out.torn_tail_bytes = remaining;
                return {std::move(out), Status::Ok()};
            }
            return {{}, Status::Error(StatusCode::Corruption)};
        }

        const std::size_t frame_bytes = static_cast<std::size_t>(frame_bytes_u64);
        auto decoded = decode_slab(data.subspan(offset, frame_bytes));
        if (!decoded.ok()) {
            return {{}, Status::Error(StatusCode::Corruption)};
        }
        out.slabs.push_back(std::move(decoded.value));
        offset += frame_bytes;
    }

    out.valid_end_offset = offset;
    out.torn_tail_bytes = 0U;
    return {std::move(out), Status::Ok()};
}

Status ensure_directory_exists(const std::string& dir) {
    if (dir.empty()) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    struct stat st{};
    if (::stat(dir.c_str(), &st) == 0) {
        return S_ISDIR(st.st_mode) ? Status::Ok() : Status::Error(StatusCode::IoError);
    }
    if (::mkdir(dir.c_str(), 0755) == 0 || errno == EEXIST) {
        return Status::Ok();
    }
    return Status::Error(StatusCode::IoError);
}

}  // namespace

// ============================================================================
// InMemoryBackend
// ============================================================================

InMemoryBackend::InMemoryBackend(InMemoryBackendConfig config) : config_(config) {}

Status InMemoryBackend::append_slab(const FieldSlab& slab) {
    auto encoded = encode_slab(slab);
    if (!encoded.ok()) {
        return encoded.status;
    }

    const HorizonLane lane = slab_lane(slab);
    const std::size_t idx = lane_to_index(lane);

    if (active_segment_ids_[idx] == 0U) {
        const SegmentId seg_id = next_segment_id_++;
        MemorySegment seg{};
        seg.descriptor = SegmentDescriptor{seg_id, lane, 0U, false};
        segments_.emplace(seg_id, std::move(seg));
        active_segment_ids_[idx] = seg_id;
    }

    MemorySegment& seg = segments_.at(active_segment_ids_[idx]);
    seg.slabs.push_back(slab);
    seg.descriptor.byte_size += encoded.value.size();

    if (config_.slabs_per_segment > 0U && seg.slabs.size() >= config_.slabs_per_segment) {
        seg.descriptor.sealed = true;
        active_segment_ids_[idx] = 0U;
    }

    // Enforce bounded retention (max_retained_slabs): evict oldest sealed segments first,
    // then oldest slab from the oldest active segment if still over budget.
    if (config_.max_retained_slabs > 0U) {
        auto count_total_slabs = [&]() -> std::size_t {
            std::size_t total = 0U;
            for (const auto& [sid, s] : segments_) {
                (void)sid;
                total += s.slabs.size();
            }
            return total;
        };

        while (count_total_slabs() > config_.max_retained_slabs) {
            SegmentId oldest_sealed = 0U;
            for (const auto& [sid, s] : segments_) {
                if (s.descriptor.sealed && (oldest_sealed == 0U || sid < oldest_sealed)) {
                    oldest_sealed = sid;
                }
            }
            if (oldest_sealed != 0U) {
                segments_.erase(oldest_sealed);
                continue;
            }

            SegmentId oldest_active = 0U;
            for (const auto& [sid, s] : segments_) {
                if (!s.slabs.empty() && (oldest_active == 0U || sid < oldest_active)) {
                    oldest_active = sid;
                }
            }
            if (oldest_active == 0U) {
                break;
            }
            auto& active_seg = segments_.at(oldest_active);
            const auto evicted_enc = encode_slab(active_seg.slabs.front());
            if (evicted_enc.ok() && active_seg.descriptor.byte_size >= evicted_enc.value.size()) {
                active_seg.descriptor.byte_size -= evicted_enc.value.size();
            }
            active_seg.slabs.erase(active_seg.slabs.begin());
            if (active_seg.slabs.empty()) {
                for (std::size_t i = 0U; i < active_segment_ids_.size(); ++i) {
                    if (active_segment_ids_[i] == oldest_active) {
                        active_segment_ids_[i] = 0U;
                    }
                }
                segments_.erase(oldest_active);
            }
        }
    }

    return Status::Ok();
}

Status InMemoryBackend::flush_and_sync() {
    return Status::Ok();
}

Result<std::vector<SegmentDescriptor>> InMemoryBackend::list_sealed_segments() const {
    std::vector<SegmentDescriptor> sealed;
    for (const auto& [seg_id, seg] : segments_) {
        (void)seg_id;
        if (seg.descriptor.sealed) {
            sealed.push_back(seg.descriptor);
        }
    }
    std::sort(sealed.begin(), sealed.end(),
              [](const SegmentDescriptor& lhs, const SegmentDescriptor& rhs) {
                  return lhs.segment_id < rhs.segment_id;
              });
    return {std::move(sealed), Status::Ok()};
}

Result<std::vector<FieldSlab>> InMemoryBackend::scan_segment(SegmentId segment_id) const {
    const auto it = segments_.find(segment_id);
    if (it == segments_.end()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    return {it->second.slabs, Status::Ok()};
}

Result<StorageRecoveryReport> InMemoryBackend::recover(
    const std::function<Status(const FieldSlab&)>& on_slab) {
    StorageRecoveryReport report{};
    std::vector<SegmentId> ids;
    ids.reserve(segments_.size());
    for (const auto& [seg_id, seg] : segments_) {
        ids.push_back(seg_id);
        if (seg.descriptor.lane == HorizonLane::Far) {
            ++report.far_segments;
        } else {
            ++report.near_segments;
        }
    }
    std::sort(ids.begin(), ids.end());

    for (SegmentId seg_id : ids) {
        const auto& seg = segments_.at(seg_id);
        for (const auto& slab : seg.slabs) {
            if (on_slab) {
                if (const Status st = on_slab(slab); !st.ok()) {
                    return {report, st};
                }
            }
            ++report.slabs_loaded;
        }
    }
    report.recovered_from_disk = false;
    return {report, Status::Ok()};
}

Status InMemoryBackend::reabsorb_and_unlink(SegmentId segment_id,
                                            std::optional<FieldSlab> residue_slab) {
    const auto it = segments_.find(segment_id);
    if (it == segments_.end() || !it->second.descriptor.sealed) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (residue_slab.has_value()) {
        if (const Status st = append_slab(*residue_slab); !st.ok()) {
            return st;
        }
    }
    segments_.erase(segment_id);
    return Status::Ok();
}

bool InMemoryBackend::requires_cold_start_observer_guard() const noexcept {
    // Non-bypassable invariant for pure in-memory storage.
    return true;
}

// ============================================================================
// SlabFileBackend
// ============================================================================

SlabFileBackend::SlabFileBackend(SlabFileBackendConfig config) : config_(std::move(config)) {
    if (ensure_directory_exists(config_.data_dir).ok()) {
        data_dir_fd_ = ::open(config_.data_dir.c_str(), O_RDONLY | O_DIRECTORY);
    }
}

SlabFileBackend::~SlabFileBackend() {
    if (near_fd_ >= 0) {
        ::close(near_fd_);
        near_fd_ = -1;
    }
    if (far_fd_ >= 0) {
        ::close(far_fd_);
        far_fd_ = -1;
    }
    if (data_dir_fd_ >= 0) {
        ::close(data_dir_fd_);
        data_dir_fd_ = -1;
    }
}

Status SlabFileBackend::append_slab(const FieldSlab& slab) {
    if (data_dir_fd_ < 0) {
        if (const Status st = ensure_directory_exists(config_.data_dir); !st.ok()) {
            return st;
        }
        data_dir_fd_ = ::open(config_.data_dir.c_str(), O_RDONLY | O_DIRECTORY);
        if (data_dir_fd_ < 0) {
            return Status::Error(StatusCode::IoError);
        }
    }

    auto encoded = encode_slab(slab);
    if (!encoded.ok()) {
        return encoded.status;
    }

    const HorizonLane lane = slab_lane(slab);
    const std::size_t idx = lane_to_index(lane);
    if (lane_dirty_error_[idx]) {
        return Status::Error(StatusCode::IoError);
    }

    int& active_fd = (lane == HorizonLane::Far) ? far_fd_ : near_fd_;
    SegmentId& active_seg_id = (lane == HorizonLane::Far) ? far_segment_id_ : near_segment_id_;

    if (active_fd < 0) {
        const SegmentId new_seg_id = next_segment_id_++;
        const std::string path =
            join_path(config_.data_dir, format_segment_filename(lane, new_seg_id, false));
        const int fd = ::open(path.c_str(), O_CREAT | O_RDWR | O_APPEND, 0644);
        if (fd < 0) {
            return Status::Error(StatusCode::IoError);
        }
        if (const Status dir_st = sync_dir_fd(data_dir_fd_); !dir_st.ok()) {
            ::close(fd);
            return dir_st;
        }
        active_fd = fd;
        active_seg_id = new_seg_id;
        active_segment_bytes_[idx] = 0U;
        active_has_records_[idx] = false;
    }

    const std::size_t pre_write_bytes = active_segment_bytes_[idx];
    if (const Status wr_st = write_all_fd(active_fd, encoded.value); !wr_st.ok()) {
        // Roll back any partial bytes written so no mid-segment corruption can form
        // on subsequent appends. If rollback fails, taint the lane until recover().
        const bool trunc_ok = (::ftruncate(active_fd, static_cast<off_t>(pre_write_bytes)) == 0);
        const bool seek_ok = (::lseek(active_fd, static_cast<off_t>(pre_write_bytes), SEEK_SET) ==
                              static_cast<off_t>(pre_write_bytes));
        const Status sync_st = trunc_ok ? sync_file_fd(active_fd, config_.use_full_fsync)
                                        : Status::Error(StatusCode::IoError);
        if (!trunc_ok || !seek_ok || !sync_st.ok()) {
            ::close(active_fd);
            active_fd = -1;
            active_seg_id = 0U;
            active_segment_bytes_[idx] = 0U;
            active_has_records_[idx] = false;
            lane_dirty_error_[idx] = true;
        }
        return wr_st;
    }

    active_segment_bytes_[idx] += encoded.value.size();
    if (!slab.records.empty()) {
        active_has_records_[idx] = true;
    }

    if (config_.segment_target_bytes > 0U &&
        active_segment_bytes_[idx] >= config_.segment_target_bytes) {
        if (const Status sync_st = sync_file_fd(active_fd, config_.use_full_fsync); !sync_st.ok()) {
            return sync_st;
        }
        const std::string active_path =
            join_path(config_.data_dir, format_segment_filename(lane, active_seg_id, false));
        const std::string sealed_path =
            join_path(config_.data_dir, format_segment_filename(lane, active_seg_id, true));
        ::close(active_fd);
        active_fd = -1;

        if (::rename(active_path.c_str(), sealed_path.c_str()) != 0) {
            lane_dirty_error_[idx] = true;
            return Status::Error(StatusCode::IoError);
        }
        if (const Status dir_st = sync_dir_fd(data_dir_fd_); !dir_st.ok()) {
            lane_dirty_error_[idx] = true;
            return dir_st;
        }
        sealed_segments_.push_back(
            SegmentDescriptor{active_seg_id, lane, active_segment_bytes_[idx], true});
        if (active_has_records_[idx]) {
            has_durable_state_ = true;
        }
        active_seg_id = 0U;
        active_segment_bytes_[idx] = 0U;
        active_has_records_[idx] = false;
    }

    return Status::Ok();
}

Status SlabFileBackend::flush_and_sync() {
    if (lane_dirty_error_[0U] || lane_dirty_error_[1U]) {
        return Status::Error(StatusCode::IoError);
    }
    if (near_fd_ >= 0) {
        if (const Status st = sync_file_fd(near_fd_, config_.use_full_fsync); !st.ok()) {
            return st;
        }
        if (active_has_records_[0U]) {
            has_durable_state_ = true;
        }
    }
    if (far_fd_ >= 0) {
        if (const Status st = sync_file_fd(far_fd_, config_.use_full_fsync); !st.ok()) {
            return st;
        }
        if (active_has_records_[1U]) {
            has_durable_state_ = true;
        }
    }
    return Status::Ok();
}

Result<std::vector<SegmentDescriptor>> SlabFileBackend::list_sealed_segments() const {
    std::vector<SegmentDescriptor> result = sealed_segments_;
    std::sort(result.begin(), result.end(),
              [](const SegmentDescriptor& lhs, const SegmentDescriptor& rhs) {
                  return lhs.segment_id < rhs.segment_id;
              });
    return {std::move(result), Status::Ok()};
}

Result<std::vector<FieldSlab>> SlabFileBackend::scan_segment(SegmentId segment_id) const {
    std::optional<std::string> found_path;
    if (segment_id == near_segment_id_ && near_segment_id_ != 0U) {
        found_path =
            join_path(config_.data_dir, format_segment_filename(HorizonLane::Near, segment_id, false));
    } else if (segment_id == far_segment_id_ && far_segment_id_ != 0U) {
        found_path =
            join_path(config_.data_dir, format_segment_filename(HorizonLane::Far, segment_id, false));
    } else {
        for (const auto& desc : sealed_segments_) {
            if (desc.segment_id == segment_id) {
                found_path =
                    join_path(config_.data_dir, format_segment_filename(desc.lane, segment_id, true));
                break;
            }
        }
    }

    if (!found_path.has_value() && segment_id != 0U && !config_.data_dir.empty()) {
        struct stat st {};
        const std::array<std::pair<HorizonLane, bool>, 4U> candidates{{
            {HorizonLane::Near, true},
            {HorizonLane::Far, true},
            {HorizonLane::Near, false},
            {HorizonLane::Far, false},
        }};
        for (const auto& [lane, sealed] : candidates) {
            const std::string p =
                join_path(config_.data_dir, format_segment_filename(lane, segment_id, sealed));
            if (::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
                found_path = p;
                break;
            }
        }
    }

    if (!found_path.has_value()) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    auto bytes_res = read_entire_file(*found_path);
    if (!bytes_res.ok()) {
        return {{}, bytes_res.status};
    }

    auto scan_res = scan_segment_bytes(bytes_res.value, false);
    if (!scan_res.ok()) {
        return {{}, scan_res.status};
    }
    return {std::move(scan_res.value.slabs), Status::Ok()};
}

Result<StorageRecoveryReport> SlabFileBackend::recover(
    const std::function<Status(const FieldSlab&)>& on_slab) {
    if (near_fd_ >= 0) {
        ::close(near_fd_);
        near_fd_ = -1;
    }
    if (far_fd_ >= 0) {
        ::close(far_fd_);
        far_fd_ = -1;
    }
    near_segment_id_ = 0U;
    far_segment_id_ = 0U;
    active_segment_bytes_ = {0U, 0U};
    active_has_records_ = {false, false};
    lane_dirty_error_ = {false, false};
    sealed_segments_.clear();
    has_durable_state_ = false;

    if (data_dir_fd_ < 0) {
        if (const Status st = ensure_directory_exists(config_.data_dir); !st.ok()) {
            return {{}, st};
        }
        data_dir_fd_ = ::open(config_.data_dir.c_str(), O_RDONLY | O_DIRECTORY);
        if (data_dir_fd_ < 0) {
            return {{}, Status::Error(StatusCode::IoError)};
        }
    }

    DIR* dir = ::opendir(config_.data_dir.c_str());
    if (dir == nullptr) {
        return {{}, Status::Error(StatusCode::IoError)};
    }

    struct DiscoveredFile {
        SegmentId id{0U};
        HorizonLane lane{HorizonLane::Near};
        bool is_sealed{false};
        std::string path{};
    };
    std::vector<DiscoveredFile> near_files;
    std::vector<DiscoveredFile> far_files;
    SegmentId max_seen_id = 0U;

    for (;;) {
        errno = 0;
        const struct dirent* ent = ::readdir(dir);
        if (ent == nullptr) {
            if (errno != 0) {
                ::closedir(dir);
                return {{}, Status::Error(StatusCode::IoError)};
            }
            break;
        }
        const std::string name(ent->d_name);
        HorizonLane lane = HorizonLane::Near;
        SegmentId seg_id = 0U;
        bool is_sealed = false;
        if (!parse_segment_filename(name, lane, seg_id, is_sealed)) {
            continue;
        }
        max_seen_id = std::max(max_seen_id, seg_id);
        DiscoveredFile item{seg_id, lane, is_sealed, join_path(config_.data_dir, name)};
        if (lane == HorizonLane::Far) {
            far_files.push_back(std::move(item));
        } else {
            near_files.push_back(std::move(item));
        }
    }
    ::closedir(dir);

    auto by_id = [](const DiscoveredFile& lhs, const DiscoveredFile& rhs) {
        if (lhs.id != rhs.id) {
            return lhs.id < rhs.id;
        }
        return lhs.is_sealed && !rhs.is_sealed;
    };
    std::sort(near_files.begin(), near_files.end(), by_id);
    std::sort(far_files.begin(), far_files.end(), by_id);
    next_segment_id_ = max_seen_id + 1U;

    StorageRecoveryReport report{};
    report.near_segments = near_files.size();
    report.far_segments = far_files.size();
    std::size_t total_records_loaded = 0U;

    auto recover_lane = [&](const std::vector<DiscoveredFile>& files, HorizonLane lane) -> Status {
        const std::size_t idx = lane_to_index(lane);
        for (std::size_t i = 0U; i < files.size(); ++i) {
            const auto& file = files[i];
            const bool is_last_file = (i + 1U == files.size());
            // Torn-tail truncation is strictly permitted ONLY on unsealed .active files.
            // Sealed .slab files are immutable and MUST fail with Corruption on any truncation.
            const bool allow_torn_tail = !file.is_sealed;

            auto raw_res = read_entire_file(file.path);
            if (!raw_res.ok()) {
                return raw_res.status;
            }

            auto scan_res = scan_segment_bytes(raw_res.value, allow_torn_tail);
            if (!scan_res.ok()) {
                return scan_res.status;
            }

            if (allow_torn_tail && scan_res.value.torn_tail_bytes > 0U) {
                const int trunc_fd = ::open(file.path.c_str(), O_RDWR);
                if (trunc_fd < 0) {
                    return Status::Error(StatusCode::IoError);
                }
                if (::ftruncate(trunc_fd, static_cast<off_t>(scan_res.value.valid_end_offset)) != 0) {
                    ::close(trunc_fd);
                    return Status::Error(StatusCode::IoError);
                }
                const Status sync_st = sync_file_fd(trunc_fd, config_.use_full_fsync);
                ::close(trunc_fd);
                if (!sync_st.ok()) {
                    return sync_st;
                }
                report.torn_tail_bytes_truncated += scan_res.value.torn_tail_bytes;
            }

            bool file_has_records = false;
            for (const auto& slab : scan_res.value.slabs) {
                if (on_slab) {
                    if (const Status cb_st = on_slab(slab); !cb_st.ok()) {
                        return cb_st;
                    }
                }
                if (!slab.records.empty()) {
                    file_has_records = true;
                    total_records_loaded += slab.records.size();
                }
                ++report.slabs_loaded;
            }

            if (!file.is_sealed && is_last_file) {
                const int active_fd = ::open(file.path.c_str(), O_RDWR | O_APPEND);
                if (active_fd < 0) {
                    return Status::Error(StatusCode::IoError);
                }
                if (lane == HorizonLane::Far) {
                    far_fd_ = active_fd;
                    far_segment_id_ = file.id;
                } else {
                    near_fd_ = active_fd;
                    near_segment_id_ = file.id;
                }
                active_segment_bytes_[idx] = scan_res.value.valid_end_offset;
                active_has_records_[idx] = file_has_records;
            } else {
                if (!file.is_sealed) {
                    // Promote any non-tail orphaned .active file cleanly to .slab.
                    const std::string sealed_path =
                        join_path(config_.data_dir, format_segment_filename(lane, file.id, true));
                    if (::rename(file.path.c_str(), sealed_path.c_str()) != 0) {
                        return Status::Error(StatusCode::IoError);
                    }
                    if (const Status dir_st = sync_dir_fd(data_dir_fd_); !dir_st.ok()) {
                        return dir_st;
                    }
                }
                sealed_segments_.push_back(
                    SegmentDescriptor{file.id, lane, scan_res.value.valid_end_offset, true});
            }
        }
        return Status::Ok();
    };

    if (const Status st = recover_lane(near_files, HorizonLane::Near); !st.ok()) {
        return {report, st};
    }
    if (const Status st = recover_lane(far_files, HorizonLane::Far); !st.ok()) {
        return {report, st};
    }

    has_durable_state_ = (total_records_loaded > 0U);
    report.recovered_from_disk = has_durable_state_;
    return {report, Status::Ok()};
}

Status SlabFileBackend::reabsorb_and_unlink(SegmentId segment_id,
                                            std::optional<FieldSlab> residue_slab) {
    if (data_dir_fd_ < 0) {
        return Status::Error(StatusCode::IoError);
    }

    auto it = std::find_if(sealed_segments_.begin(), sealed_segments_.end(),
                           [segment_id](const SegmentDescriptor& desc) {
                               return desc.segment_id == segment_id;
                           });
    if (it == sealed_segments_.end()) {
        return Status::Error(StatusCode::InvalidArgument);
    }

    const HorizonLane old_lane = it->lane;
    const std::string old_path =
        join_path(config_.data_dir, format_segment_filename(old_lane, segment_id, true));

    // Crash-safe 5-step sequence (sync barrier runs unconditionally even when residue_slab
    // is empty so any previously appended active slabs/cursors are durable before unlink):
    //   1. Write optional live residue slab into active/new segment
    //   2. F_FULLFSYNC (macOS) / fdatasync (Linux) on active segment fd(s)
    //   3. fsync(parent_dir_fd) so active/new segment entries are durable
    //   4. unlink(old_segment) (ENOENT treated idempotently)
    //   5. fsync(parent_dir_fd) so unlink is durable
    if (residue_slab.has_value()) {
        if (const Status app_st = append_slab(*residue_slab); !app_st.ok()) {
            return app_st;
        }
    }
    if (const Status sync_st = flush_and_sync(); !sync_st.ok()) {
        return sync_st;
    }
    if (const Status dir_st = sync_dir_fd(data_dir_fd_); !dir_st.ok()) {
        return dir_st;
    }

    if (::unlink(old_path.c_str()) != 0 && errno != ENOENT) {
        return Status::Error(StatusCode::IoError);
    }
    if (const Status dir_st = sync_dir_fd(data_dir_fd_); !dir_st.ok()) {
        return dir_st;
    }

    // Re-locate in case append_slab rotated a segment and reallocated sealed_segments_.
    sealed_segments_.erase(
        std::remove_if(sealed_segments_.begin(), sealed_segments_.end(),
                       [segment_id](const SegmentDescriptor& desc) {
                           return desc.segment_id == segment_id;
                       }),
        sealed_segments_.end());
    return Status::Ok();
}

bool SlabFileBackend::requires_cold_start_observer_guard() const noexcept {
    return !has_durable_state_;
}

}  // namespace field_engine
