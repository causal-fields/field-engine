#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "field_engine/crypto_crc.hpp"
#include "field_engine/field_slab.hpp"
#include "field_engine/outcome_verifier.hpp"
#include "field_engine/permit_field.hpp"
#include "field_engine/sink_interface.hpp"
#include "field_engine/state_field.hpp"
#include "field_engine/storage_backend.hpp"
#include "field_engine/sync_protocol.hpp"
#include "field_engine/types.hpp"

namespace {

using namespace field_engine;
namespace fs = std::filesystem;

double now_us() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return static_cast<double>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()) / 1000.0;
}

int64_t now_mono_ms() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

double percentile_us(std::vector<double> samples, double pct) {
    if (samples.empty()) {
        return 0.0;
    }
    std::sort(samples.begin(), samples.end());
    const double idx_f = (pct / 100.0) * static_cast<double>(samples.size() - 1U);
    const std::size_t idx = static_cast<std::size_t>(idx_f);
    return samples[std::min(idx, samples.size() - 1U)];
}

struct ScopedTempDir {
    fs::path path{};

    explicit ScopedTempDir(const std::string& tag) {
        const std::string name =
            "fe_" + tag + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(now_mono_ms());
        path = fs::temp_directory_path() / name;
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path, ec);
    }

    ~ScopedTempDir() {
        if (!path.empty()) {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    }

    ScopedTempDir(const ScopedTempDir&) = delete;
    ScopedTempDir& operator=(const ScopedTempDir&) = delete;
};

uint64_t dir_total_bytes(const fs::path& dir) {
    uint64_t total = 0ULL;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (entry.is_regular_file(ec)) {
            total += static_cast<uint64_t>(entry.file_size(ec));
        }
    }
    return total;
}

#define BENCH_CHECK(cond, msg)                                                                     \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "[FAIL] " << (msg) << " (line " << __LINE__ << ")\n";                     \
            return false;                                                                          \
        }                                                                                          \
    } while (false)

// ============================================================================
// Benchmark 1: Unified FieldSlab Storage & Coalescing Throughput
// ============================================================================

bool run_bench_1(bool small_scale) {
    std::cout << "\n=== Bench 1: Unified FieldSlab Storage & Coalescing Throughput ===\n";

    const std::size_t records_per_slab = 100U;
    const std::size_t mem_slabs = small_scale ? 40U : 200U;
    const std::size_t file_slabs = small_scale ? 15U : 60U;
    const std::size_t coalesce_groups = small_scale ? 20U : 50U;
    const std::size_t versions_per_group = small_scale ? 40U : 100U;

    const UtcMs base_utc = 1'700'000'000'000LL;

    // Pre-build realistic multi-record slabs (each task has a 64-byte payload).
    auto make_slab = [&](SlabSeq slab_seq, EntityId base_entity) {
        FieldSlab slab{};
        slab.header.origin_node_id = 1U;
        slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
        slab.header.slab_seq = slab_seq;
        slab.header.created_utc_ms = base_utc;
        slab.records.reserve(records_per_slab);
        for (std::size_t i = 0U; i < records_per_slab; ++i) {
            TaskRecord t{};
            t.entity_id = base_entity + static_cast<EntityId>(i);
            t.seq = static_cast<SeqNo>(slab_seq);
            t.task_id = (t.entity_id << 16U) ^ t.seq;
            t.coalescing_key = 0ULL;
            t.due_bucket = 100ULL + (slab_seq % 20ULL);
            t.channel = ChannelKind::Immediate;
            t.coalesce_version = 1ULL;
            t.payload.assign(64U, static_cast<uint8_t>((i + slab_seq) & 0xFFU));
            slab.records.emplace_back(std::move(t));
        }
        return slab;
    };

    std::vector<FieldSlab> slabs;
    slabs.reserve(mem_slabs);
    for (std::size_t s = 1U; s <= mem_slabs; ++s) {
        slabs.push_back(make_slab(static_cast<SlabSeq>(s), 1000ULL));
    }

    // 1A: Encode + Decode + Dual CRC32C throughput.
    std::vector<std::vector<uint8_t>> encoded_frames;
    encoded_frames.reserve(mem_slabs);
    uint64_t total_encoded_bytes = 0ULL;

    const double enc_t0 = now_us();
    for (const auto& slab : slabs) {
        auto res = encode_slab(slab);
        BENCH_CHECK(res.ok(), "encode_slab failed");
        total_encoded_bytes += static_cast<uint64_t>(res.value.size());
        encoded_frames.push_back(std::move(res.value));
    }
    const double enc_us = std::max(1.0, now_us() - enc_t0);

    const double dec_t0 = now_us();
    for (const auto& frame : encoded_frames) {
        auto res = decode_slab(frame);
        BENCH_CHECK(res.ok() && res.value.records.size() == records_per_slab,
                    "decode_slab verification failed");
    }
    const double dec_us = std::max(1.0, now_us() - dec_t0);

    const uint64_t total_mem_records = static_cast<uint64_t>(mem_slabs * records_per_slab);
    const double bytes_per_record =
        static_cast<double>(total_encoded_bytes) / static_cast<double>(total_mem_records);

    // 1B: StateField::join_slab absorption throughput.
    StateField join_state;
    const double join_t0 = now_us();
    for (const auto& slab : slabs) {
        BENCH_CHECK(join_state.join_slab(slab).ok(), "StateField::join_slab failed");
    }
    const double join_us = std::max(1.0, now_us() - join_t0);
    BENCH_CHECK(join_state.unsettled_tasks().size() == total_mem_records,
                "StateField::join_slab record count mismatch");

    // 1C: InMemoryBackend append + flush_and_sync latency & throughput.
    InMemoryBackend mem_backend;
    std::vector<double> mem_lat_us;
    mem_lat_us.reserve(mem_slabs);
    const double mem_t0 = now_us();
    for (const auto& slab : slabs) {
        const double t0 = now_us();
        BENCH_CHECK(mem_backend.append_slab(slab).ok(), "InMemoryBackend::append_slab failed");
        BENCH_CHECK(mem_backend.flush_and_sync().ok(), "InMemoryBackend::flush_and_sync failed");
        mem_lat_us.push_back(now_us() - t0);
    }
    const double mem_total_us = std::max(1.0, now_us() - mem_t0);

    // 1D: SlabFileBackend (real F_FULLFSYNC / fdatasync) append + flush_and_sync.
    ScopedTempDir tmp_dir("bench1");
    SlabFileBackendConfig sfb_cfg{};
    sfb_cfg.data_dir = tmp_dir.path.string();
    sfb_cfg.segment_target_bytes = 4U * 1024U * 1024U;
    sfb_cfg.use_full_fsync = true;
    SlabFileBackend file_backend(sfb_cfg);

    std::vector<double> file_append_us;
    std::vector<double> file_fsync_us;
    file_append_us.reserve(file_slabs);
    file_fsync_us.reserve(file_slabs);

    const double file_t0 = now_us();
    for (std::size_t i = 0U; i < file_slabs; ++i) {
        const double a0 = now_us();
        BENCH_CHECK(file_backend.append_slab(slabs[i]).ok(), "SlabFileBackend::append_slab failed");
        const double a1 = now_us();
        BENCH_CHECK(file_backend.flush_and_sync().ok(), "SlabFileBackend::flush_and_sync failed");
        const double a2 = now_us();
        file_append_us.push_back(a1 - a0);
        file_fsync_us.push_back(a2 - a1);
    }
    const double file_total_us = std::max(1.0, now_us() - file_t0);
    const uint64_t total_file_records = static_cast<uint64_t>(file_slabs * records_per_slab);

    // 1E: Hot-key coalescing (SupersededByCoalesce causal settlement & bounded live footprint).
    StateFieldConfig coal_cfg{};
    coal_cfg.bucket_width_ms = 1000LL;
    coal_cfg.clock_skew_seal_ms = 250LL;
    StateField coal_state(coal_cfg);
    InMemoryLinearizableSink coal_sink;

    const NodeId owner = 1U;
    const EpochGen epoch = make_epoch_gen(1ULL, owner);
    const SlotGen slot_gen = make_slot_gen(1ULL, owner);
    BENCH_CHECK(coal_sink.try_claim_slot(0U, slot_gen, owner).status.ok(),
                "Bench 1E slot claim failed");

    const BucketId coal_bucket = coal_state.bucket_for_utc_ms(base_utc);
    const double coal_t0 = now_us();
    uint64_t total_coal_submissions = 0ULL;
    for (std::size_t g = 0U; g < coalesce_groups; ++g) {
        const EntityId eid = 50000ULL + static_cast<EntityId>(g);
        const CoalescingKey ckey = 70000ULL + static_cast<CoalescingKey>(g);
        for (std::size_t v = 1U; v <= versions_per_group; ++v) {
            TaskRecord t{};
            t.entity_id = eid;
            t.seq = static_cast<SeqNo>(v);
            t.task_id = (eid << 16U) ^ static_cast<TaskId>(v);
            t.coalescing_key = ckey;
            t.due_bucket = coal_bucket;
            t.channel = ChannelKind::Immediate;
            t.coalesce_version = static_cast<uint64_t>(v);
            t.payload.assign(32U, static_cast<uint8_t>(v & 0xFFU));
            BENCH_CHECK(coal_state.submit_task(t, base_utc).ok(), "coalescing submit_task failed");
            ++total_coal_submissions;
        }
    }
    const double coal_submit_us = std::max(1.0, now_us() - coal_t0);

    // Under lazy coalescing dominance, ingestion preserves raw tasks plus one watermark per
    // coalescing group (zero eager task-to-revoke mutation), and settlement synthesizes
    // deterministic SupersededByCoalesce tombstones with revoked_at_utc_ms == 0 in causal order.
    const uint64_t expected_superseded =
        static_cast<uint64_t>(coalesce_groups * (versions_per_group - 1U));
    BENCH_CHECK(coal_state.unsettled_revokes().empty(),
                "Lazy coalescing must not eagerly mutate tasks into revokes on ingestion");
    BENCH_CHECK(coal_state.coalesce_watermark_count() == coalesce_groups,
                "Expected one active coalesce watermark per coalescing group");

    const UtcMs settled_utc = base_utc + 2000LL;
    uint64_t settled_revokes = 0ULL;
    uint64_t settled_execs = 0ULL;
    SinkFenceToken fence{owner, epoch, coal_bucket, 0U, slot_gen};

    for (;;) {
        const auto ready_revs = coal_state.collect_settleable_revokes(settled_utc, 512U);
        const auto ready_tasks = coal_state.collect_due_tasks(settled_utc, 512U);
        if (ready_revs.empty() && ready_tasks.empty()) {
            break;
        }
        for (const auto& rev : ready_revs) {
            BENCH_CHECK(rev.reason == RevokeReason::SupersededByCoalesce &&
                            rev.revoked_at_utc_ms == 0LL,
                        "SupersededByCoalesce must have deterministic revoked_at_utc_ms == 0");
            const auto r = coal_sink.try_revoke(rev, fence, settled_utc);
            BENCH_CHECK(r.status.ok(), "coalesced revoke settlement failed");
            BENCH_CHECK(coal_state.record_settlement(rev.entity_id, rev.target_seq, settled_utc).ok(),
                        "record_settlement for coalesced revoke failed");
            ++settled_revokes;
        }
        for (const auto& t : ready_tasks) {
            const auto r = coal_sink.try_execute(t, fence, settled_utc);
            BENCH_CHECK(r.status.ok(), "winning coalesced task execution failed");
            BENCH_CHECK(coal_state.record_settlement(t.entity_id, t.seq, settled_utc).ok(),
                        "record_settlement for winning task failed");
            ++settled_execs;
        }
    }

    BENCH_CHECK(settled_revokes == expected_superseded, "Not all superseded versions settled");
    BENCH_CHECK(settled_execs == coalesce_groups, "Not all winning coalesced versions executed");
    BENCH_CHECK(coal_state.unsettled_tasks().empty() && coal_state.unsettled_revokes().empty(),
                "Live coalesced footprint must drain to zero after settlement");

    std::cout << std::fixed << std::setprecision(1)
              << "  encode_crc32c_rec_per_sec="
              << (static_cast<double>(total_mem_records) * 1e6 / enc_us)
              << " decode_crc32c_rec_per_sec="
              << (static_cast<double>(total_mem_records) * 1e6 / dec_us)
              << " bytes_per_record=" << bytes_per_record << '\n'
              << "  state_join_rec_per_sec="
              << (static_cast<double>(total_mem_records) * 1e6 / join_us) << '\n'
              << "  in_memory_rec_per_sec="
              << (static_cast<double>(total_mem_records) * 1e6 / mem_total_us)
              << " slab_p50_us=" << percentile_us(mem_lat_us, 50.0)
              << " slab_p99_us=" << percentile_us(mem_lat_us, 99.0) << '\n'
              << "  slab_file_rec_per_sec="
              << (static_cast<double>(total_file_records) * 1e6 / file_total_us)
              << " append_p50_us=" << percentile_us(file_append_us, 50.0)
              << " append_p99_us=" << percentile_us(file_append_us, 99.0)
              << " fsync_p50_us=" << percentile_us(file_fsync_us, 50.0)
              << " fsync_p99_us=" << percentile_us(file_fsync_us, 99.0) << '\n'
              << "  coalescing_submissions=" << total_coal_submissions
              << " superseded_settled=" << settled_revokes
              << " winners_executed=" << settled_execs
              << " submit_rec_per_sec="
              << (static_cast<double>(total_coal_submissions) * 1e6 / coal_submit_us) << '\n'
              << "BENCH_1_RESULT=PASS\n";
    return true;
}

// ============================================================================
// Benchmark 2: Near/Far Horizon Lane Isolation, Residue Re-absorption & GC Gate
// ============================================================================

bool run_bench_2(bool small_scale) {
    std::cout << "\n=== Bench 2: Near/Far Lane Isolation, Residue Re-absorption & GC Gate ===\n";

    ScopedTempDir tmp_dir("bench2");
    SlabFileBackendConfig sfb_cfg{};
    sfb_cfg.data_dir = tmp_dir.path.string();
    sfb_cfg.segment_target_bytes = 8U * 1024U;  // Small segment size to force multiple sealed Near files
    sfb_cfg.use_full_fsync = true;

    const UtcMs base_utc = 1'700'000'000'000LL;
    const NodeId local_id = 1U;
    const EpochGen epoch = make_epoch_gen(1ULL, local_id);
    const SlotGen slot_gen = make_slot_gen(1ULL, local_id);

    const std::size_t near_settled_batches = small_scale ? 8U : 20U;
    const std::size_t tasks_per_batch = 15U;
    const std::size_t near_residue_tasks = 4U;
    const std::size_t far_tasks = 36U;

    StateField state;
    InMemoryLinearizableSink sink;
    BENCH_CHECK(sink.try_claim_slot(0U, slot_gen, local_id).status.ok(), "Bench 2 slot claim failed");

    uint64_t disk_bytes_before_gc = 0ULL;
    uint64_t disk_bytes_after_gc = 0ULL;
    std::size_t unlinked_near_segments = 0U;
    std::size_t far_segments_untouched = 0U;
    std::set<EntitySeqKey> expected_live_keys;

    {
        SlabFileBackend storage(sfb_cfg);
        SlabSeq slab_seq = 1ULL;

        // 1. Write Far-lane long-horizon tasks (buckets 10000..10003) into HorizonLane::Far.
        {
            FieldSlab far_slab{};
            far_slab.header.origin_node_id = local_id;
            far_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Far);
            far_slab.header.slab_seq = slab_seq++;
            far_slab.header.created_utc_ms = base_utc;
            for (std::size_t i = 0U; i < far_tasks; ++i) {
                TaskRecord t{};
                t.entity_id = 90000ULL + static_cast<EntityId>(i);
                t.seq = 1ULL;
                t.task_id = 900000ULL + static_cast<TaskId>(i);
                t.due_bucket = 10000ULL + static_cast<BucketId>(i % 4U);
                t.channel = ChannelKind::Delayed;
                t.payload.assign(256U, 0xFAU);
                far_slab.records.emplace_back(t);
                expected_live_keys.insert(EntitySeqKey{t.entity_id, t.seq});
            }
            BENCH_CHECK(state.join_slab(far_slab).ok(), "join far_slab failed");
            BENCH_CHECK(storage.append_slab(far_slab).ok(), "append far_slab failed");
        }

        // 2. Write high-volume Near-lane tasks across buckets 10..29, plus 4 live residue tasks
        //    in bucket 30 embedded inside an early Near segment so re-absorption is genuinely exercised!
        EntityId next_entity = 1000ULL;
        for (std::size_t b = 0U; b < near_settled_batches; ++b) {
            FieldSlab near_slab{};
            near_slab.header.origin_node_id = local_id;
            near_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
            near_slab.header.slab_seq = slab_seq++;
            near_slab.header.created_utc_ms = base_utc;

            const BucketId bucket = 10ULL + static_cast<BucketId>(b % 20U);
            for (std::size_t i = 0U; i < tasks_per_batch; ++i) {
                TaskRecord t{};
                t.entity_id = next_entity++;
                t.seq = 1ULL;
                t.task_id = t.entity_id * 10ULL + 1ULL;
                t.due_bucket = bucket;
                t.channel = ChannelKind::Delayed;
                t.payload.assign(256U, static_cast<uint8_t>(b & 0xFFU));
                near_slab.records.emplace_back(std::move(t));
            }
            if (b == 1U) {
                for (std::size_t r = 0U; r < near_residue_tasks; ++r) {
                    TaskRecord res_t{};
                    res_t.entity_id = 80000ULL + static_cast<EntityId>(r);
                    res_t.seq = 1ULL;
                    res_t.task_id = 800000ULL + static_cast<TaskId>(r);
                    res_t.due_bucket = 30ULL;  // Unsettled residue above GC watermark 29
                    res_t.channel = ChannelKind::Delayed;
                    res_t.payload.assign(128U, 0x5AU);
                    near_slab.records.emplace_back(res_t);
                    expected_live_keys.insert(EntitySeqKey{res_t.entity_id, res_t.seq});
                }
            }
            BENCH_CHECK(state.join_slab(near_slab).ok(), "join near_slab failed");
            BENCH_CHECK(storage.append_slab(near_slab).ok(), "append near_slab failed");
        }
        BENCH_CHECK(storage.flush_and_sync().ok(), "flush_and_sync failed");

        // 3. Settle all Near tasks in buckets 10..29 via LinearizableSink + StateField.
        FieldSlab cursor_slab{};
        cursor_slab.header.origin_node_id = local_id;
        cursor_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
        cursor_slab.header.slab_seq = slab_seq++;
        cursor_slab.header.created_utc_ms = base_utc + 5000LL;

        const auto all_unsettled = state.unsettled_tasks();
        for (const auto& t : all_unsettled) {
            if (t.due_bucket <= 29ULL) {
                SinkFenceToken fence{local_id, epoch, t.due_bucket, 0U, slot_gen};
                const auto er = sink.try_execute(t, fence, base_utc + 5000LL);
                BENCH_CHECK(er.status.ok(), "Bench 2 task execution failed");
                const auto cr = state.record_settlement(t.entity_id, t.seq, base_utc + 5000LL);
                BENCH_CHECK(cr.ok(), "Bench 2 record_settlement failed");
                cursor_slab.records.emplace_back(cr.value);
            }
        }
        BENCH_CHECK(storage.append_slab(cursor_slab).ok(), "append cursor_slab failed");
        BENCH_CHECK(storage.flush_and_sync().ok(), "flush cursor_slab failed");

        // Local min_unsettled_bucket must now be 30 (from the 4 live Near residue tasks).
        BENCH_CHECK(state.min_unsettled_bucket().has_value() && *state.min_unsettled_bucket() == 30ULL,
                    "Expected local min_unsettled_bucket == 30");

        // 4. Verify Contiguous Peer GC Gate (SyncCoordinator).
        SyncProtocolConfig sync_cfg{};
        sync_cfg.local_node_id = local_id;
        sync_cfg.local_boot_id = 10ULL;
        sync_cfg.cluster_members = {1U, 2U, 3U};
        SyncCoordinator sync(sync_cfg, /*start_as_observer=*/true);
        BENCH_CHECK(sync.bootstrap_initial_cluster(0ULL).ok(), "bootstrap_initial_cluster failed");

        // Before peers report, GC MUST be blocked.
        BENCH_CHECK(!sync.compute_contiguous_gc_watermark(state, 35ULL).has_value(),
                    "GC must be blocked before peers report unsettled bounds");

        // Peer 2 reports 30, Peer 3 reports 20 -> contiguous watermark capped at 19.
        sync.record_peer_unsettled_bound(
            2U, PeerUnsettledBoundReport{100ULL, 1ULL, 35ULL, BucketId{30ULL}, base_utc + 5000LL});
        sync.record_peer_unsettled_bound(
            3U, PeerUnsettledBoundReport{200ULL, 1ULL, 35ULL, BucketId{20ULL}, base_utc + 5000LL});
        auto wm1 = sync.compute_contiguous_gc_watermark(state, 35ULL);
        BENCH_CHECK(wm1.has_value() && *wm1 == 19ULL,
                    "GC watermark must cap at peer 3 min_unsettled_bucket - 1 (19)");

        // Peer 3 reboots with higher boot_id -> GC MUST immediately block until fresh report!
        BENCH_CHECK(sync.confirm_peer_rejoin(3U, 201ULL, base_utc + 6000LL).ok(),
                    "confirm_peer_rejoin failed");
        BENCH_CHECK(!sync.compute_contiguous_gc_watermark(state, 35ULL).has_value(),
                    "Rebooted peer must block GC until fresh report arrives");

        // Fresh report from Peer 3 at boot_id 201 with min_unsettled_bucket = 30 -> watermark advances to 29.
        sync.record_peer_unsettled_bound(
            3U, PeerUnsettledBoundReport{201ULL, 1ULL, 35ULL, BucketId{30ULL}, base_utc + 6100LL});
        auto wm2 = sync.compute_contiguous_gc_watermark(state, 35ULL);
        BENCH_CHECK(wm2.has_value() && *wm2 == 29ULL,
                    "GC watermark must advance to 29 after fresh report");

        const BucketId gc_wm = *wm2;
        BENCH_CHECK(sink.advance_gc_watermark(gc_wm, epoch).ok(), "sink advance_gc_watermark failed");
        (void)state.prune_settled_buckets(gc_wm, base_utc + 6200LL);

        // 5. Inspect sealed Near segments, re-absorb small live residue, and unlink whole segments.
        disk_bytes_before_gc = dir_total_bytes(tmp_dir.path);
        const auto sealed_res = storage.list_sealed_segments();
        BENCH_CHECK(sealed_res.ok() && !sealed_res.value.empty(),
                    "Expected sealed Near segments before reclamation");

        for (const auto& seg : sealed_res.value) {
            if (seg.lane == HorizonLane::Far) {
                ++far_segments_untouched;
                continue;
            }
            const auto seg_slabs = storage.scan_segment(seg.segment_id);
            BENCH_CHECK(seg_slabs.ok(), "scan_segment failed");

            FieldSlab residue{};
            residue.header.origin_node_id = local_id;
            residue.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
            residue.header.slab_seq = slab_seq++;
            residue.header.created_utc_ms = base_utc + 6300LL;

            for (const auto& s : seg_slabs.value) {
                for (const auto& rec : s.records) {
                    if (const auto* t = std::get_if<TaskRecord>(&rec)) {
                        if (t->due_bucket > gc_wm) {
                            residue.records.emplace_back(*t);
                        }
                    } else if (const auto* r = std::get_if<RevokeTombstoneRecord>(&rec)) {
                        if (r->target_due_bucket > gc_wm) {
                            residue.records.emplace_back(*r);
                        }
                    } else if (const auto* c = std::get_if<EntityCursorRecord>(&rec)) {
                        residue.records.emplace_back(*c);
                    }
                }
            }

            std::optional<FieldSlab> opt_res = std::nullopt;
            if (!residue.records.empty()) {
                opt_res = std::move(residue);
            }
            BENCH_CHECK(storage.reabsorb_and_unlink(seg.segment_id, std::move(opt_res)).ok(),
                        "reabsorb_and_unlink failed");
            ++unlinked_near_segments;
        }
        BENCH_CHECK(storage.flush_and_sync().ok(), "post-GC flush_and_sync failed");
        disk_bytes_after_gc = dir_total_bytes(tmp_dir.path);
    }

    BENCH_CHECK(unlinked_near_segments > 0U, "Expected >= 1 unlinked Near segment");
    BENCH_CHECK(disk_bytes_after_gc < disk_bytes_before_gc,
                "Disk footprint must decrease after Near segment reclamation");

    // 6. Restart from surviving disk segments and verify 100% live residue recovery & zero resurrection.
    {
        SlabFileBackend restarted_storage(sfb_cfg);
        StateField recovered_state;
        const auto rec_rep = restarted_storage.recover([&](const FieldSlab& slab) -> Status {
            return recovered_state.join_slab_for_recovery(slab);
        });
        BENCH_CHECK(rec_rep.ok() && rec_rep.value.recovered_from_disk,
                    "Post-GC disk recovery failed");
        BENCH_CHECK(recovered_state.finish_recovery_replay(base_utc + 7000LL).ok(),
                    "finish_recovery_replay failed");

        SyncProtocolConfig rec_sync_cfg{};
        rec_sync_cfg.local_node_id = local_id;
        rec_sync_cfg.local_boot_id = 11ULL;
        SyncCoordinator rec_sync(rec_sync_cfg, /*start_as_observer=*/true);
        const auto sink_wm = sink.query_gc_watermark();
        BENCH_CHECK(sink_wm.ok() && sink_wm.value == 29ULL, "Sink GC watermark mismatch");
        BENCH_CHECK(rec_sync.restore_recovered_state(recovered_state, sink_wm.value).ok(),
                    "restore_recovered_state failed after GC");

        const auto recovered_tasks = recovered_state.unsettled_tasks();
        std::set<EntitySeqKey> actual_live_keys;
        for (const auto& t : recovered_tasks) {
            BENCH_CHECK(t.due_bucket > 29ULL, "Resurrected pruned bucket <= 29!");
            actual_live_keys.insert(EntitySeqKey{t.entity_id, t.seq});
        }
        BENCH_CHECK(actual_live_keys == expected_live_keys,
                    "Recovered live residue (Near bucket 30 + Far buckets) must match 100%");
    }

    const uint64_t reclaimed_bytes = disk_bytes_before_gc - disk_bytes_after_gc;
    std::cout << "  unlinked_near_segments=" << unlinked_near_segments
              << " far_segments_untouched=" << far_segments_untouched
              << " disk_before_bytes=" << disk_bytes_before_gc
              << " disk_after_bytes=" << disk_bytes_after_gc
              << " reclaimed_bytes=" << reclaimed_bytes
              << " recovered_live_tasks=" << expected_live_keys.size()
              << " resurrected_pruned=0\n"
              << "BENCH_2_RESULT=PASS\n";
    return true;
}

// ============================================================================
// Benchmark 3: Concurrent Execute-vs-Revoke Race & Fence Handoff Exact-Once
// ============================================================================

bool run_bench_3(bool small_scale) {
    std::cout << "\n=== Bench 3: Concurrent Execute-vs-Revoke Race & Fence Handoff ===\n";

    const std::size_t num_entities = small_scale ? 40U : 100U;
    const SeqNo steps_per_entity = small_scale ? 10ULL : 20ULL;
    const uint32_t c_max = 16U;
    const UtcMs base_utc = 1'700'000'000'000LL;

    InMemoryLinearizableSink sink;

    // Cluster members: Node 1 (executor/revoker), Node 2 (simulated crash -> fenced by Node 1).
    PermitFieldConfig pf_cfg{};
    pf_cfg.local_node_id = 1U;
    pf_cfg.c_max = c_max;
    pf_cfg.initial_member_nodes = {1U, 2U};
    PermitField permits(pf_cfg);

    // Claim initial slots on sink for both Node 1 and Node 2.
    for (const auto& f : permits.snapshot_flux_records()) {
        const auto cr = sink.try_claim_slot(f.slot_id, f.slot_gen, f.to_node_id);
        BENCH_CHECK(cr.status.ok(), "Initial slot claim failed");
        if (f.to_node_id == 1U) {
            BENCH_CHECK(permits.confirm_slot_claim(f.slot_id, f.slot_gen).ok(),
                        "confirm_slot_claim failed");
        }
    }

    // Prepare StateField & SyncCoordinator with buckets 100..119 (even buckets owned by Node 1,
    // odd buckets initially owned by Node 2 so we can exercise live fence handoff!).
    StateField state;
    SyncProtocolConfig sync_cfg{};
    sync_cfg.local_node_id = 1U;
    sync_cfg.local_boot_id = 1ULL;
    sync_cfg.cluster_members = {1U, 2U};
    SyncCoordinator sync(sync_cfg, /*start_as_observer=*/true);
    BENCH_CHECK(sync.bootstrap_initial_cluster(0ULL).ok(), "Bench 3 bootstrap failed");

    FieldSlab init_slab{};
    init_slab.header.origin_node_id = 1U;
    init_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
    init_slab.header.slab_seq = 1ULL;
    init_slab.header.created_utc_ms = base_utc;

    std::vector<BucketId> node2_buckets;
    std::mutex bucket_gen_mu;
    std::unordered_map<BucketId, std::pair<NodeId, EpochGen>> active_bucket_owner;

    for (BucketId b = 100ULL; b < 120ULL; ++b) {
        const NodeId owner = (b % 2ULL == 0ULL) ? 1U : 2U;
        const EpochGen gen = make_epoch_gen(1ULL, owner);
        OwnershipLeaseRecord lease{};
        lease.bucket_id = b;
        lease.owner_node_id = owner;
        lease.epoch_gen = gen;
        init_slab.records.emplace_back(std::move(lease));
        active_bucket_owner[b] = {owner, gen};
        if (owner == 2U) {
            node2_buckets.push_back(b);
        }
    }
    BENCH_CHECK(state.join_slab(init_slab).ok(), "Bench 3 join init_slab failed");
    BENCH_CHECK(sync.absorb_slab_leases(init_slab).ok(), "Bench 3 absorb init leases failed");

    // Record Node 2's pre-fence stale credentials for late stale-owner attack testing.
    std::vector<SlotId> node2_old_slots;
    std::vector<SlotGen> node2_old_slot_gens;
    for (const auto& f : permits.snapshot_flux_records()) {
        if (f.to_node_id == 2U) {
            node2_old_slots.push_back(f.slot_id);
            node2_old_slot_gens.push_back(f.slot_gen);
        }
    }
    const EpochGen node2_stale_epoch = make_epoch_gen(1ULL, 2U);

    // Perform fence handoff of Node 2's buckets & slots to Node 1 concurrently with races.
    const std::vector<NodeId> alive_after_crash = {1U};
    const auto handoff_leases = sync.build_fence_handoff(2U, node2_buckets, state);
    BENCH_CHECK(handoff_leases.size() == node2_buckets.size(),
                "build_fence_handoff must cover all affected Node 2 buckets");
    for (const auto& h : handoff_leases) {
        BENCH_CHECK(sink.fence_bucket(h.bucket_id, h.epoch_gen).ok(), "sink.fence_bucket failed");
        active_bucket_owner[h.bucket_id] = {h.owner_node_id, h.epoch_gen};
    }
    const auto reclaimed_fluxes = permits.fence_failed_node(2U, alive_after_crash, base_utc + 100LL);
    BENCH_CHECK(!reclaimed_fluxes.empty(), "Expected reclaimed permits from failed Node 2");
    for (const auto& rf : reclaimed_fluxes) {
        BENCH_CHECK(rf.slot_handoff_seq >= 1ULL, "Reclaimed slot_handoff_seq must increment");
        const auto cr = sink.try_claim_slot(rf.slot_id, rf.slot_gen, 1U);
        BENCH_CHECK(cr.status.ok(), "Sink takeover try_claim_slot failed");
        BENCH_CHECK(permits.confirm_slot_claim(rf.slot_id, rf.slot_gen).ok(),
                    "confirm_slot_claim for reclaimed slot failed");
    }

    // Shared atomic audit metrics across concurrent race threads.
    std::atomic<uint64_t> exec_wins{0};
    std::atomic<uint64_t> revoke_wins{0};
    std::atomic<uint64_t> duplicate_executions{0};
    std::atomic<uint64_t> dual_outcome_violations{0};
    std::atomic<uint64_t> stale_gen_attempts{0};
    std::atomic<uint64_t> stale_gen_accepted{0};
    std::atomic<uint64_t> causal_order_violations{0};

    std::mutex audit_mu;
    std::unordered_map<EntitySeqKey, TerminalOutcome, EntitySeqKeyHash> observed_outcomes;

    auto record_win = [&](EntityId eid, SeqNo seq, TerminalOutcome outcome, SeqNo obs_settled) {
        if (obs_settled != seq) {
            ++causal_order_violations;
        }
        std::lock_guard<std::mutex> lk(audit_mu);
        const EntitySeqKey key{eid, seq};
        auto [it, ins] = observed_outcomes.emplace(key, outcome);
        if (!ins) {
            if (it->second != outcome) {
                ++dual_outcome_violations;
            } else if (outcome == TerminalOutcome::Executed) {
                ++duplicate_executions;
            }
        }
    };

    // Explicitly verify out-of-order execution (seq=2 before seq=1) is rejected by the causal barrier.
    {
        auto slot_res = permits.try_acquire_slot(base_utc + 150LL);
        BENCH_CHECK(slot_res.ok(), "Bench 3 barrier probe slot acquire failed");
        TaskRecord ooo{};
        ooo.entity_id = 999999ULL;
        ooo.seq = 2ULL;
        ooo.task_id = 9999992ULL;
        ooo.due_bucket = 100ULL;
        SinkFenceToken fence{
            1U, active_bucket_owner[100ULL].second, 100ULL,
            slot_res.value.slot_id, slot_res.value.slot_gen};
        const auto ooo_res = sink.try_execute(ooo, fence, base_utc + 150LL);
        (void)permits.release_slot(slot_res.value);
        BENCH_CHECK(ooo_res.status.code == StatusCode::PredecessorUnsettled,
                    "Out-of-order seq=2 must be rejected with PredecessorUnsettled");
    }

    const double t0 = now_us();

    // Launch 2 executor threads, 2 revoker threads, and 1 stale-owner attacker thread.
    auto exec_worker = [&](std::size_t tid) {
        for (std::size_t e = tid; e < num_entities; e += 2U) {
            const EntityId eid = static_cast<EntityId>(e + 1U);
            for (SeqNo seq = 1ULL; seq <= steps_per_entity; ++seq) {
                const BucketId bucket = 100ULL + ((eid + seq) % 20ULL);
                EpochGen bgen = 0ULL;
                {
                    std::lock_guard<std::mutex> lk(bucket_gen_mu);
                    bgen = active_bucket_owner[bucket].second;
                }
                TaskRecord task{};
                task.entity_id = eid;
                task.seq = seq;
                task.task_id = (eid << 16U) ^ seq;
                task.due_bucket = bucket;
                task.channel = ChannelKind::Immediate;

                for (;;) {
                    auto slot_res = permits.try_acquire_slot(base_utc + 200LL);
                    if (!slot_res.ok()) {
                        std::this_thread::yield();
                        continue;
                    }
                    const PermitSlotLease lease = slot_res.value;
                    SinkFenceToken fence{1U, bgen, bucket, lease.slot_id, lease.slot_gen};
                    const auto res = sink.try_execute(task, fence, base_utc + 200LL);
                    (void)permits.release_slot(lease);

                    if (res.status.ok()) {
                        ++exec_wins;
                        record_win(eid, seq, TerminalOutcome::Executed, res.observed_settled_seq);
                        break;
                    }
                    if (res.terminal_outcome == TerminalOutcome::Executed ||
                        res.terminal_outcome == TerminalOutcome::Revoked) {
                        break;
                    }
                    if (res.status.code == StatusCode::PredecessorUnsettled) {
                        std::this_thread::yield();
                        continue;
                    }
                    break;
                }
            }
        }
    };

    auto revoke_worker = [&](std::size_t tid) {
        for (std::size_t e = tid; e < num_entities; e += 2U) {
            const EntityId eid = static_cast<EntityId>(e + 1U);
            for (SeqNo seq = 1ULL; seq <= steps_per_entity; ++seq) {
                // Race revocations on half of all steps, overlapping directly with exec_worker!
                if ((seq + eid) % 2ULL != 0ULL) {
                    continue;
                }
                const BucketId bucket = 100ULL + ((eid + seq) % 20ULL);
                EpochGen bgen = 0ULL;
                {
                    std::lock_guard<std::mutex> lk(bucket_gen_mu);
                    bgen = active_bucket_owner[bucket].second;
                }
                RevokeTombstoneRecord rev{};
                rev.entity_id = eid;
                rev.target_seq = seq;
                rev.target_task_id = (eid << 16U) ^ seq;
                rev.target_due_bucket = bucket;
                rev.revoked_at_utc_ms = base_utc + 200LL;
                rev.reason = RevokeReason::ExplicitCancel;

                SinkFenceToken fence{1U, bgen, bucket, 0U, 0ULL};
                for (int tries = 0; tries < 200; ++tries) {
                    const auto res = sink.try_revoke(rev, fence, base_utc + 200LL);
                    if (res.status.ok()) {
                        ++revoke_wins;
                        record_win(eid, seq, TerminalOutcome::Revoked, res.observed_settled_seq);
                        break;
                    }
                    if (res.terminal_outcome == TerminalOutcome::Executed ||
                        res.terminal_outcome == TerminalOutcome::Revoked) {
                        break;
                    }
                    if (res.status.code == StatusCode::PredecessorUnsettled ||
                        res.status.code == StatusCode::InFlightConflict) {
                        std::this_thread::yield();
                        continue;
                    }
                    break;
                }
            }
        }
    };

    auto stale_owner_worker = [&]() {
        // Attempt late stale-owner execution & revocation on fenced buckets with old Node 2 gen/slots.
        for (std::size_t i = 0U; i < node2_buckets.size(); ++i) {
            const BucketId b = node2_buckets[i];
            const SlotId old_slot = node2_old_slots[i % node2_old_slots.size()];
            const SlotGen old_sgen = node2_old_slot_gens[i % node2_old_slot_gens.size()];
            for (EntityId eid = 1ULL; eid <= 10ULL; ++eid) {
                TaskRecord t{};
                t.entity_id = eid;
                t.seq = 1ULL;
                t.task_id = (eid << 16U) ^ 1ULL;
                t.due_bucket = b;
                SinkFenceToken stale_fence{2U, node2_stale_epoch, b, old_slot, old_sgen};
                ++stale_gen_attempts;
                const auto er = sink.try_execute(t, stale_fence, base_utc + 250LL);
                if (er.status.ok()) {
                    ++stale_gen_accepted;
                }

                RevokeTombstoneRecord rv{};
                rv.entity_id = eid;
                rv.target_seq = 1ULL;
                rv.target_due_bucket = b;
                ++stale_gen_attempts;
                const auto rr = sink.try_revoke(rv, stale_fence, base_utc + 250LL);
                if (rr.status.ok()) {
                    ++stale_gen_accepted;
                }
            }
        }
    };

    std::thread t_exec0(exec_worker, 0U);
    std::thread t_exec1(exec_worker, 1U);
    std::thread t_rev0(revoke_worker, 0U);
    std::thread t_rev1(revoke_worker, 1U);
    std::thread t_stale(stale_owner_worker);

    t_exec0.join();
    t_exec1.join();
    t_rev0.join();
    t_rev1.join();
    t_stale.join();

    const double elapsed_us = std::max(1.0, now_us() - t0);
    const uint64_t total_expected = static_cast<uint64_t>(num_entities) * steps_per_entity;

    // Cross-check final sink state for every entity & step.
    uint64_t sink_settled_entities = 0ULL;
    for (std::size_t e = 0U; e < num_entities; ++e) {
        const EntityId eid = static_cast<EntityId>(e + 1U);
        BENCH_CHECK(sink.query_settled_seq(eid) == steps_per_entity,
                    "Every entity must settle all causal steps");
        ++sink_settled_entities;
    }

    BENCH_CHECK(exec_wins.load() + revoke_wins.load() == total_expected,
                "exec_wins + revoke_wins must equal total tasks");
    BENCH_CHECK(dual_outcome_violations.load() == 0ULL, "Dual outcome violation detected!");
    BENCH_CHECK(duplicate_executions.load() == 0ULL, "Duplicate execution detected!");
    BENCH_CHECK(stale_gen_accepted.load() == 0ULL, "Stale generation write was accepted!");
    BENCH_CHECK(causal_order_violations.load() == 0ULL, "Causal order violation detected!");
    BENCH_CHECK(permits.conserved_total() == c_max, "Permit conservation violated!");

    std::cout << std::fixed << std::setprecision(1)
              << "  total_tasks=" << total_expected
              << " executed=" << exec_wins.load()
              << " revoked=" << revoke_wins.load()
              << " ops_per_sec=" << (static_cast<double>(total_expected) * 1e6 / elapsed_us)
              << " entities_verified=" << sink_settled_entities << '\n'
              << "  dual_outcome_violations=" << dual_outcome_violations.load()
              << " duplicate_executions=" << duplicate_executions.load()
              << " stale_gen_attempts=" << stale_gen_attempts.load()
              << " stale_gen_accepted=" << stale_gen_accepted.load()
              << " causal_order_violations=" << causal_order_violations.load()
              << " permits_conserved=" << permits.conserved_total() << "/" << c_max << '\n'
              << "BENCH_3_RESULT=PASS\n";
    return true;
}

// ============================================================================
// Benchmark 4: Local Multi-Process Real POSIX UDP 3-Node Fault Cluster
// ============================================================================

struct ChildProcess {
    pid_t pid{-1};

    ChildProcess() = default;
    explicit ChildProcess(pid_t p) : pid(p) {}
    ~ChildProcess() { kill_and_reap(SIGKILL); }

    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    ChildProcess(ChildProcess&& other) noexcept : pid(other.pid) { other.pid = -1; }
    ChildProcess& operator=(ChildProcess&& other) noexcept {
        if (this != &other) {
            kill_and_reap(SIGKILL);
            pid = other.pid;
            other.pid = -1;
        }
        return *this;
    }

    int stop_graceful(int wait_ms = 3000) {
        if (pid <= 0) {
            return 0;
        }
        (void)::kill(pid, SIGTERM);
        const int64_t deadline = now_mono_ms() + wait_ms;
        int status = 0;
        while (now_mono_ms() < deadline) {
            const pid_t r = ::waitpid(pid, &status, WNOHANG);
            if (r == pid) {
                pid = -1;
                return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            }
            ::usleep(20000);
        }
        return kill_and_reap(SIGKILL);
    }

    int kill_and_reap(int sig) {
        if (pid <= 0) {
            return 0;
        }
        (void)::kill(pid, sig);
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        pid = -1;
        return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }
};

pid_t spawn_process(const std::string& bin,
                    const std::vector<std::string>& args,
                    const std::string& log_path) {
    const pid_t pid = ::fork();
    if (pid < 0) {
        return -1;
    }
    if (pid == 0) {
        // Redirect child stdout/stderr to log file so benchmark output stays clean.
        if (!log_path.empty()) {
            const int fd = ::open(log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd >= 0) {
                (void)::dup2(fd, STDOUT_FILENO);
                (void)::dup2(fd, STDERR_FILENO);
                ::close(fd);
            }
        }
        std::vector<char*> argv_ptrs;
        argv_ptrs.reserve(args.size() + 2U);
        argv_ptrs.push_back(const_cast<char*>(bin.c_str()));
        for (const auto& a : args) {
            argv_ptrs.push_back(const_cast<char*>(a.c_str()));
        }
        argv_ptrs.push_back(nullptr);
        ::execv(bin.c_str(), argv_ptrs.data());
        ::_exit(127);
    }
    return pid;
}

uint16_t pick_free_udp_port() {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return 0U;
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(0U);
    (void)::inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0) {
        ::close(fd);
        return 0U;
    }
    socklen_t len = sizeof(sa);
    uint16_t port = 0U;
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0) {
        port = ntohs(sa.sin_port);
    }
    ::close(fd);
    return port;
}

bool wait_for_file(const fs::path& p, int timeout_ms, std::string& content_out) {
    const int64_t deadline = now_mono_ms() + timeout_ms;
    while (now_mono_ms() < deadline) {
        std::ifstream ifs(p);
        if (ifs.good()) {
            std::ostringstream oss;
            oss << ifs.rdbuf();
            content_out = oss.str();
            if (!content_out.empty()) {
                return true;
            }
        }
        ::usleep(20000);
    }
    return false;
}

std::map<std::string, int64_t> parse_kv_file(const fs::path& p) {
    std::map<std::string, int64_t> kv;
    std::ifstream ifs(p);
    std::string line;
    while (std::getline(ifs, line)) {
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos) {
            continue;
        }
        const std::string key = line.substr(0U, eq);
        const std::string val = line.substr(eq + 1U);
        kv[key] = std::strtoll(val.c_str(), nullptr, 10);
    }
    return kv;
}

bool send_sink_tcp_command(const std::string& host_port,
                           const std::string& cmd,
                           std::string& out_line,
                           int timeout_ms = 3000) {
    out_line.clear();
    const std::size_t colon = host_port.rfind(':');
    if (colon == std::string::npos) {
        return false;
    }
    const std::string ip = host_port.substr(0U, colon);
    const uint16_t port =
        static_cast<uint16_t>(std::strtoul(host_port.substr(colon + 1U).c_str(), nullptr, 10));

    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return false;
    }
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (::inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) {
        ::close(fd);
        return false;
    }
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa)) != 0) {
        ::close(fd);
        return false;
    }

    std::size_t sent = 0U;
    while (sent < cmd.size()) {
        const ssize_t n = ::send(fd, cmd.data() + sent, cmd.size() - sent, 0);
        if (n <= 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            return false;
        }
        sent += static_cast<std::size_t>(n);
    }

    const int64_t deadline = now_mono_ms() + timeout_ms;
    char buf[4096];
    for (;;) {
        const int64_t rem = deadline - now_mono_ms();
        if (rem <= 0) {
            ::close(fd);
            return false;
        }
        pollfd pfd{fd, POLLIN, 0};
        const int pr = ::poll(&pfd, 1U, static_cast<int>(std::min<int64_t>(rem, int64_t{500})));
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            return false;
        }
        if (pr == 0) {
            continue;
        }
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            return false;
        }
        if (n == 0) {
            break;
        }
        out_line.append(buf, static_cast<std::size_t>(n));
        const std::size_t nl = out_line.find('\n');
        if (nl != std::string::npos) {
            out_line.resize(nl);
            if (!out_line.empty() && out_line.back() == '\r') {
                out_line.pop_back();
            }
            ::close(fd);
            return true;
        }
    }
    ::close(fd);
    if (!out_line.empty() && out_line.back() == '\r') {
        out_line.pop_back();
    }
    return !out_line.empty();
}

bool query_sink_stats_tcp(const std::string& host_port, std::map<std::string, int64_t>& out) {
    out.clear();
    std::string line;
    if (!send_sink_tcp_command(host_port, "STATS\n", line, 2000)) {
        return false;
    }
    std::istringstream iss(line);
    std::string tok;
    if (!(iss >> tok) || tok != "OK") {
        return false;
    }
    while (iss >> tok) {
        const std::size_t eq = tok.find('=');
        if (eq != std::string::npos) {
            out[tok.substr(0U, eq)] = std::strtoll(tok.substr(eq + 1U).c_str(), nullptr, 10);
        }
    }
    return true;
}

bool has_required_sink_audit_keys(const std::map<std::string, int64_t>& stats) {
    static constexpr const char* kRequiredKeys[] = {
        "executed",
        "revoked",
        "unique_settled",
        "unique_executed",
        "unique_revoked",
        "duplicate_execution_successes",
        "duplicate_revoke_successes",
        "dual_outcome_violations",
    };
    for (const char* key : kRequiredKeys) {
        if (stats.find(key) == stats.end()) {
            return false;
        }
    }
    return true;
}

bool query_sink_settled_keys_tcp(const std::string& host_port,
                                 std::set<std::pair<EntityId, SeqNo>>& out_keys) {
    out_keys.clear();
    std::string line;
    if (!send_sink_tcp_command(host_port, "SETTLED_KEYS\n", line, 3000)) {
        return false;
    }
    std::istringstream iss(line);
    std::string status_tok;
    std::size_t count = 0U;
    if (!(iss >> status_tok >> count) || status_tok != "OK") {
        return false;
    }
    std::string pair_tok;
    while (iss >> pair_tok) {
        const std::size_t colon = pair_tok.find(':');
        if (colon == std::string::npos) {
            return false;
        }
        const EntityId eid = std::strtoull(pair_tok.substr(0U, colon).c_str(), nullptr, 10);
        const SeqNo seq = std::strtoull(pair_tok.substr(colon + 1U).c_str(), nullptr, 10);
        if (!out_keys.emplace(eid, seq).second) {
            return false;
        }
    }
    return out_keys.size() == count;
}

void append_expected_workload_keys(NodeId node_id,
                                   uint64_t entity_offset,
                                   uint64_t entity_count,
                                   uint64_t task_count,
                                   std::set<std::pair<EntityId, SeqNo>>& expected) {
    const uint64_t ec = std::max<uint64_t>(uint64_t{1}, entity_count);
    std::unordered_map<EntityId, SeqNo> seq_map;
    for (uint64_t i = 0ULL; i < task_count; ++i) {
        const EntityId eid =
            static_cast<EntityId>(node_id) * 1000000ULL +
            entity_offset * 10000ULL +
            (i % ec) + 1ULL;
        SeqNo& s = seq_map[eid];
        ++s;
        expected.emplace(eid, s);
    }
}

bool query_sink_settled_outcomes_tcp(const std::string& host_port,
                                     std::vector<ObservedOutcome>& out) {
    out.clear();
    std::string line;
    if (!send_sink_tcp_command(host_port, "SETTLED_OUTCOMES\n", line, 3000)) {
        return false;
    }
    std::istringstream iss(line);
    std::string status_tok;
    std::size_t count = 0U;
    if (!(iss >> status_tok >> count) || status_tok != "OK") {
        return false;
    }
    std::string tok;
    while (iss >> tok) {
        // eid:seq:E|R:due_bucket:settled_at_utc_ms:settle_order:-|X|C
        std::array<std::string, 7> parts{};
        std::size_t start = 0U;
        for (std::size_t p = 0U; p < parts.size(); ++p) {
            const std::size_t colon = tok.find(':', start);
            if ((colon == std::string::npos) != (p + 1U == parts.size())) {
                return false;
            }
            parts[p] = tok.substr(start, colon == std::string::npos ? std::string::npos
                                                                    : colon - start);
            start = colon + 1U;
        }
        if (parts[2].size() != 1U || parts[6].size() != 1U) {
            return false;
        }
        ObservedOutcome o{};
        o.entity_id = std::strtoull(parts[0].c_str(), nullptr, 10);
        o.seq = std::strtoull(parts[1].c_str(), nullptr, 10);
        o.outcome = parts[2][0];
        o.due_bucket = std::strtoull(parts[3].c_str(), nullptr, 10);
        o.settled_at_utc_ms = std::strtoll(parts[4].c_str(), nullptr, 10);
        o.settle_order = std::strtoull(parts[5].c_str(), nullptr, 10);
        o.revoke_kind = parts[6][0];
        out.push_back(o);
    }
    return out.size() == count;
}

bool query_sink_max_concurrent_tcp(const std::string& host_port, int64_t& max_active) {
    std::string line;
    if (!send_sink_tcp_command(host_port, "SINK_ACTIVITY\n", line, 2000)) {
        return false;
    }
    std::istringstream iss(line);
    std::string tok;
    if (!(iss >> tok) || tok != "OK") {
        return false;
    }
    while (iss >> tok) {
        const std::string prefix = "max_concurrent_active=";
        if (tok.rfind(prefix, 0U) == 0U) {
            max_active = std::strtoll(tok.substr(prefix.size()).c_str(), nullptr, 10);
            return true;
        }
    }
    return false;
}

// Node defaults used by every Bench 4 scenario (no --bucket-ms / --c-max overrides).
constexpr int64_t kBench4BucketMs = 250LL;
constexpr int64_t kBench4SealMarginMs = kDefaultClockSkewSealMs;
constexpr int64_t kBench4PermitCapacity = 16LL;

// Independent per-key A1 judge: expectations come only from the workload CLI parameters.
bool judge_a1_outcomes(const std::string& label,
                       const std::vector<WorkloadSpec>& specs,
                       bool got_outcomes,
                       const std::vector<ObservedOutcome>& observed,
                       bool got_activity,
                       int64_t max_concurrent_active,
                       OutcomeVerdict& verdict) {
    BENCH_CHECK(got_outcomes, label + ": final post-stop SETTLED_OUTCOMES query failed");
    BENCH_CHECK(got_activity, label + ": final post-stop SINK_ACTIVITY query failed");
    std::map<OutcomeKey, char> expected;
    for (const WorkloadSpec& s : specs) {
        append_expected_outcomes(s, expected);
    }
    verdict = verify_settled_outcomes(expected, observed, kBench4BucketMs, kBench4SealMarginMs);
    for (const std::string& e : verdict.first_errors) {
        std::cerr << "  " << label << " A1: " << e << '\n';
    }
    BENCH_CHECK(verdict.missing_keys == 0U && verdict.unexpected_keys == 0U,
                label + ": A1 settled key set differs from independent workload truth");
    BENCH_CHECK(verdict.outcome_mismatches == 0U,
                label + ": A1 outcome_mismatches=" + std::to_string(verdict.outcome_mismatches));
    BENCH_CHECK(verdict.dual_outcomes == 0U, label + ": A1 dual terminal outcome");
    BENCH_CHECK(verdict.causal_order_violations == 0U,
                label + ": A1 execution or explicit revoke settled before a lower seq");
    BENCH_CHECK(verdict.immature_executions == 0U,
                label + ": A1 execution settled before its due bucket was sealed");
    BENCH_CHECK(verdict.immature_revokes == 0U,
                label + ": A1 explicit revoke settled before its due bucket was sealed");
    BENCH_CHECK(max_concurrent_active >= 0 && max_concurrent_active <= kBench4PermitCapacity,
                label + ": sink max_concurrent_active exceeds permit capacity");
    return true;
}

bool wait_for_sink_total(const std::string& sink_addr,
                         int64_t expected_total,
                         int timeout_ms,
                         std::map<std::string, int64_t>& last_stats) {
    const int64_t deadline = now_mono_ms() + timeout_ms;
    while (now_mono_ms() < deadline) {
        std::map<std::string, int64_t> st;
        if (query_sink_stats_tcp(sink_addr, st)) {
            last_stats = st;
            if (st["unique_settled"] >= expected_total) {
                return true;
            }
        }
        ::usleep(50000);
    }
    return false;
}

std::string resolve_node_binary(const std::string& argv0, const std::string& override_path) {
    if (!override_path.empty()) {
        return override_path;
    }
    const fs::path p = fs::path(argv0).parent_path() / "field_engine_node";
    return p.string();
}

bool run_bench_4(const std::string& node_bin, bool small_scale) {
    std::cout << "\n=== Bench 4: Local Multi-Process Real POSIX UDP 3-Node Fault Cluster ===\n";
    BENCH_CHECK(fs::exists(node_bin), "field_engine_node binary not found at " + node_bin);

    // ---- Scenario 4a: Steady-state 3-process P2P UDP convergence & MTU-1200 fragmentation ----
    {
        ScopedTempDir dir("bench4a");
        const fs::path sink_ctrl = dir.path / "sink.ready";
        const fs::path sink_stats_file = dir.path / "sink.stats";

        ChildProcess sink_proc(spawn_process(
            node_bin,
            {"--mode", "sink", "--bind", "127.0.0.1:0",
             "--control-file", sink_ctrl.string(),
             "--stats-out", sink_stats_file.string()},
            (dir.path / "sink.log").string()));
        BENCH_CHECK(sink_proc.pid > 0, "4a: failed to spawn sink process");

        std::string ctrl_text;
        BENCH_CHECK(wait_for_file(sink_ctrl, 5000, ctrl_text), "4a: sink did not become ready");
        std::istringstream css(ctrl_text);
        std::string ready_tok;
        std::string sink_addr;
        BENCH_CHECK((css >> ready_tok >> sink_addr) && ready_tok == "READY",
                    "4a: invalid sink control file");

        const uint16_t p1 = pick_free_udp_port();
        const uint16_t p2 = pick_free_udp_port();
        const uint16_t p3 = pick_free_udp_port();
        BENCH_CHECK(p1 > 0U && p2 > 0U && p3 > 0U, "4a: failed to allocate UDP ports");

        const std::string ep1 = "127.0.0.1:" + std::to_string(p1);
        const std::string ep2 = "127.0.0.1:" + std::to_string(p2);
        const std::string ep3 = "127.0.0.1:" + std::to_string(p3);
        const int64_t tasks_per_node = small_scale ? 30LL : 60LL;
        const int64_t expected_total = tasks_per_node * 3LL;

        const int64_t t0 = now_mono_ms();
        ChildProcess n1(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "1", "--bind", ep1,
             "--peer", "2:" + ep2, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n1").string(),
             "--mtu", "1200", "--tasks", std::to_string(tasks_per_node),
             "--entities", "6", "--revoke-pct", "20", "--duration-sec", "20",
             "--bootstrap-initial", "--stats-out", (dir.path / "n1.stats").string()},
            (dir.path / "n1.log").string()));
        ChildProcess n2(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "2", "--bind", ep2,
             "--peer", "1:" + ep1, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n2").string(),
             "--mtu", "1200", "--tasks", std::to_string(tasks_per_node),
             "--entities", "6", "--revoke-pct", "20", "--duration-sec", "20",
             "--bootstrap-initial", "--stats-out", (dir.path / "n2.stats").string()},
            (dir.path / "n2.log").string()));
        ChildProcess n3(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "3", "--bind", ep3,
             "--peer", "1:" + ep1, "--peer", "2:" + ep2,
             "--sink", sink_addr, "--storage", (dir.path / "n3").string(),
             "--mtu", "1200", "--tasks", std::to_string(tasks_per_node),
             "--entities", "6", "--revoke-pct", "20", "--duration-sec", "20",
             "--bootstrap-initial", "--stats-out", (dir.path / "n3.stats").string()},
            (dir.path / "n3.log").string()));

        std::map<std::string, int64_t> pre_stop_stats;
        const bool converged = wait_for_sink_total(sink_addr, expected_total, 15000, pre_stop_stats);
        const int64_t converge_ms = now_mono_ms() - t0;

        n1.stop_graceful();
        n2.stop_graceful();
        n3.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> final_keys;
        const bool got_final_keys = query_sink_settled_keys_tcp(sink_addr, final_keys);
        std::map<std::string, int64_t> final_stats;
        const bool got_final_stats = query_sink_stats_tcp(sink_addr, final_stats);
        std::vector<ObservedOutcome> final_outcomes;
        const bool got_outcomes = query_sink_settled_outcomes_tcp(sink_addr, final_outcomes);
        int64_t max_active = -1;
        const bool got_activity = query_sink_max_concurrent_tcp(sink_addr, max_active);
        sink_proc.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> expected_keys;
        append_expected_workload_keys(1U, 0ULL, 6ULL, static_cast<uint64_t>(tasks_per_node), expected_keys);
        append_expected_workload_keys(2U, 0ULL, 6ULL, static_cast<uint64_t>(tasks_per_node), expected_keys);
        append_expected_workload_keys(3U, 0ULL, 6ULL, static_cast<uint64_t>(tasks_per_node), expected_keys);

        const auto s1 = parse_kv_file(dir.path / "n1.stats");
        const auto s2 = parse_kv_file(dir.path / "n2.stats");
        const auto s3 = parse_kv_file(dir.path / "n3.stats");
        const int64_t total_frag_tx =
            s1.at("udp_tx_fragmented_slabs") + s2.at("udp_tx_fragmented_slabs") +
            s3.at("udp_tx_fragmented_slabs");
        const int64_t total_frag_rx =
            s1.at("udp_rx_fragmented_frames") + s2.at("udp_rx_fragmented_frames") +
            s3.at("udp_rx_fragmented_frames");
        const int64_t total_auth_fail =
            s1.at("udp_auth_failures") + s2.at("udp_auth_failures") + s3.at("udp_auth_failures");

        BENCH_CHECK(converged, "4a: cluster did not converge within timeout");
        BENCH_CHECK(got_final_keys, "4a: final post-stop SETTLED_KEYS query failed");
        BENCH_CHECK(got_final_stats, "4a: final post-stop STATS query failed");
        BENCH_CHECK(has_required_sink_audit_keys(final_stats),
                    "4a: final post-stop STATS missing required audit keys");
        BENCH_CHECK(final_stats.at("unique_executed") + final_stats.at("unique_revoked") ==
                        expected_total,
                    "4a: unique_executed + unique_revoked mismatch");
        BENCH_CHECK(final_stats.at("unique_settled") == expected_total,
                    "4a: unique_settled count mismatch");
        BENCH_CHECK(final_stats.at("executed") == final_stats.at("unique_executed") &&
                        final_stats.at("revoked") == final_stats.at("unique_revoked"),
                    "4a: raw sink counters diverged from independent unique audit");
        BENCH_CHECK(final_stats.at("duplicate_execution_successes") == 0,
                    "4a: duplicate execution success detected by independent sink audit");
        BENCH_CHECK(final_stats.at("duplicate_revoke_successes") == 0,
                    "4a: duplicate revoke success detected by independent sink audit");
        BENCH_CHECK(final_stats.at("dual_outcome_violations") == 0, "4a: dual outcome violation");
        BENCH_CHECK(final_keys == expected_keys,
                    "4a: settled task key set mismatch against expected workload keys");
        BENCH_CHECK(total_frag_tx > 0 && total_frag_rx > 0,
                    "4a: expected real MTU-1200 UDP fragmentation & reassembly");
        BENCH_CHECK(total_auth_fail == 0, "4a: unexpected HMAC auth failures");
        const uint64_t tpn = static_cast<uint64_t>(tasks_per_node);
        OutcomeVerdict a1{};
        if (!judge_a1_outcomes("4a",
                               {WorkloadSpec{1U, 0U, 6U, tpn, 20U}, WorkloadSpec{2U, 0U, 6U, tpn, 20U},
                                WorkloadSpec{3U, 0U, 6U, tpn, 20U}},
                               got_outcomes, final_outcomes, got_activity, max_active, a1)) {
            return false;
        }

        std::cout << "  4a_steady_state: unique_settled="
                  << final_stats.at("unique_settled") << "/" << expected_total
                  << " unique_executed=" << final_stats.at("unique_executed")
                  << " unique_revoked=" << final_stats.at("unique_revoked")
                  << " dup_exec=0 dup_rev=0 keys_exact=1"
                  << " converge_ms=" << converge_ms
                  << " frag_tx_slabs=" << total_frag_tx
                  << " frag_rx_frames=" << total_frag_rx
                  << " dual_violations=0 auth_fail=0"
                  << " a1_keys=" << a1.observed_keys << "/" << a1.expected_keys
                  << " outcome_mismatches=0 max_concurrent_active=" << max_active << " -> PASS\n";
    }

    // ---- Scenario 4b: Real SIGKILL of SlabFileBackend node + disk crash recovery ----
    {
        ScopedTempDir dir("bench4b");
        const fs::path sink_ctrl = dir.path / "sink.ready";
        ChildProcess sink_proc(spawn_process(
            node_bin,
            {"--mode", "sink", "--bind", "127.0.0.1:0",
             "--control-file", sink_ctrl.string()},
            (dir.path / "sink.log").string()));
        BENCH_CHECK(sink_proc.pid > 0, "4b: failed to spawn sink");

        std::string ctrl_text;
        BENCH_CHECK(wait_for_file(sink_ctrl, 5000, ctrl_text), "4b: sink not ready");
        std::istringstream css(ctrl_text);
        std::string ready_tok;
        std::string sink_addr;
        BENCH_CHECK((css >> ready_tok >> sink_addr) && ready_tok == "READY",
                    "4b: invalid sink control file");

        const uint16_t p1 = pick_free_udp_port();
        const uint16_t p2 = pick_free_udp_port();
        const uint16_t p3 = pick_free_udp_port();
        const std::string ep1 = "127.0.0.1:" + std::to_string(p1);
        const std::string ep2 = "127.0.0.1:" + std::to_string(p2);
        const std::string ep3 = "127.0.0.1:" + std::to_string(p3);
        const int64_t tasks_per_node = small_scale ? 24LL : 48LL;
        const int64_t expected_total = tasks_per_node * 3LL;

        const fs::path n3_dir = dir.path / "n3";
        const fs::path n3_ready = dir.path / "n3.ready";

        ChildProcess n1(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "1", "--bind", ep1,
             "--peer", "2:" + ep2, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n1").string(),
             "--mtu", "1200", "--tasks", std::to_string(tasks_per_node),
             "--entities", "6", "--revoke-pct", "15", "--delay-ms", "1000",
             "--duration-sec", "25", "--bootstrap-initial",
             "--stats-out", (dir.path / "n1.stats").string()},
            (dir.path / "n1.log").string()));
        ChildProcess n2(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "2", "--bind", ep2,
             "--peer", "1:" + ep1, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n2").string(),
             "--mtu", "1200", "--tasks", std::to_string(tasks_per_node),
             "--entities", "6", "--revoke-pct", "15", "--delay-ms", "1000",
             "--duration-sec", "25", "--bootstrap-initial",
             "--stats-out", (dir.path / "n2.stats").string()},
            (dir.path / "n2.log").string()));
        ChildProcess n3_first(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "3", "--bind", ep3,
             "--peer", "1:" + ep1, "--peer", "2:" + ep2,
             "--sink", sink_addr, "--storage", n3_dir.string(),
             "--mtu", "1200", "--tasks", std::to_string(tasks_per_node),
             "--entities", "6", "--revoke-pct", "15", "--delay-ms", "1000",
             "--duration-sec", "25", "--bootstrap-initial",
             "--ready-file", n3_ready.string()},
            (dir.path / "n3_first.log").string()));

        std::string n3_ready_txt;
        BENCH_CHECK(wait_for_file(n3_ready, 5000, n3_ready_txt),
                    "4b: node 3 did not finish initial persistence before SIGKILL");

        // Real abrupt OS crash (SIGKILL)!
        n3_first.kill_and_reap(SIGKILL);
        ::usleep(300000);

        // Restart Node 3 on the exact same storage dir WITHOUT --bootstrap-initial.
        const int64_t restart_t0 = now_mono_ms();
        ChildProcess n3_restarted(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "3", "--bind", ep3,
             "--peer", "1:" + ep1, "--peer", "2:" + ep2,
             "--sink", sink_addr, "--storage", n3_dir.string(),
             "--mtu", "1200", "--tasks", "0", "--duration-sec", "20",
             "--stats-out", (dir.path / "n3_restarted.stats").string()},
            (dir.path / "n3_restarted.log").string()));

        std::map<std::string, int64_t> pre_stop_stats;
        const bool converged = wait_for_sink_total(sink_addr, expected_total, 18000, pre_stop_stats);
        const int64_t recovery_converge_ms = now_mono_ms() - restart_t0;

        n1.stop_graceful();
        n2.stop_graceful();
        n3_restarted.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> final_keys;
        const bool got_final_keys = query_sink_settled_keys_tcp(sink_addr, final_keys);
        std::map<std::string, int64_t> final_stats;
        const bool got_final_stats = query_sink_stats_tcp(sink_addr, final_stats);
        std::vector<ObservedOutcome> final_outcomes;
        const bool got_outcomes = query_sink_settled_outcomes_tcp(sink_addr, final_outcomes);
        int64_t max_active = -1;
        const bool got_activity = query_sink_max_concurrent_tcp(sink_addr, max_active);
        sink_proc.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> expected_keys;
        append_expected_workload_keys(1U, 0ULL, 6ULL, static_cast<uint64_t>(tasks_per_node), expected_keys);
        append_expected_workload_keys(2U, 0ULL, 6ULL, static_cast<uint64_t>(tasks_per_node), expected_keys);
        append_expected_workload_keys(3U, 0ULL, 6ULL, static_cast<uint64_t>(tasks_per_node), expected_keys);

        const auto s3 = parse_kv_file(dir.path / "n3_restarted.stats");
        BENCH_CHECK(converged, "4b: cluster did not converge after SIGKILL + disk recovery");
        BENCH_CHECK(got_final_keys, "4b: final post-stop SETTLED_KEYS query failed");
        BENCH_CHECK(got_final_stats, "4b: final post-stop STATS query failed");
        BENCH_CHECK(has_required_sink_audit_keys(final_stats),
                    "4b: final post-stop STATS missing required audit keys");
        BENCH_CHECK(s3.at("recovered_from_disk") == 1 && s3.at("recovered_slabs") > 0,
                    "4b: restarted SlabFileBackend node must recover slabs from disk");
        BENCH_CHECK(final_stats.at("unique_executed") + final_stats.at("unique_revoked") ==
                        expected_total,
                    "4b: unique_executed + unique_revoked mismatch after crash recovery");
        BENCH_CHECK(final_stats.at("unique_settled") == expected_total,
                    "4b: unique_settled mismatch after crash recovery");
        BENCH_CHECK(final_stats.at("executed") == final_stats.at("unique_executed") &&
                        final_stats.at("revoked") == final_stats.at("unique_revoked"),
                    "4b: raw sink counters diverged from independent unique audit");
        BENCH_CHECK(final_stats.at("duplicate_execution_successes") == 0,
                    "4b: duplicate execution success after crash recovery");
        BENCH_CHECK(final_stats.at("duplicate_revoke_successes") == 0,
                    "4b: duplicate revoke success after crash recovery");
        BENCH_CHECK(final_stats.at("dual_outcome_violations") == 0, "4b: dual outcome violation");
        BENCH_CHECK(final_keys == expected_keys,
                    "4b: settled task key set mismatch after crash recovery");
        const uint64_t tpn = static_cast<uint64_t>(tasks_per_node);
        OutcomeVerdict a1{};
        if (!judge_a1_outcomes("4b",
                               {WorkloadSpec{1U, 0U, 6U, tpn, 15U}, WorkloadSpec{2U, 0U, 6U, tpn, 15U},
                                WorkloadSpec{3U, 0U, 6U, tpn, 15U}},
                               got_outcomes, final_outcomes, got_activity, max_active, a1)) {
            return false;
        }

        std::cout << "  4b_sigkill_disk_recovery: unique_settled="
                  << final_stats.at("unique_settled") << "/" << expected_total
                  << " dup_exec=0 dup_rev=0 keys_exact=1"
                  << " recovered_slabs=" << s3.at("recovered_slabs")
                  << " recovery_converge_ms=" << recovery_converge_ms
                  << " dual_violations=0"
                  << " a1_keys=" << a1.observed_keys << "/" << a1.expected_keys
                  << " outcome_mismatches=0 max_concurrent_active=" << max_active << " -> PASS\n";
    }

    // ---- Scenario 4c: Real SIGKILL of InMemoryBackend node + Cold-Start Observer Guard + Packet Drop ----
    {
        ScopedTempDir dir("bench4c");
        const fs::path sink_ctrl = dir.path / "sink.ready";
        ChildProcess sink_proc(spawn_process(
            node_bin,
            {"--mode", "sink", "--bind", "127.0.0.1:0",
             "--control-file", sink_ctrl.string()},
            (dir.path / "sink.log").string()));
        BENCH_CHECK(sink_proc.pid > 0, "4c: failed to spawn sink");

        std::string ctrl_text;
        BENCH_CHECK(wait_for_file(sink_ctrl, 5000, ctrl_text), "4c: sink not ready");
        std::istringstream css(ctrl_text);
        std::string ready_tok;
        std::string sink_addr;
        BENCH_CHECK((css >> ready_tok >> sink_addr) && ready_tok == "READY",
                    "4c: invalid sink control file");

        const uint16_t p1 = pick_free_udp_port();
        const uint16_t p2 = pick_free_udp_port();
        const uint16_t p3 = pick_free_udp_port();
        const std::string ep1 = "127.0.0.1:" + std::to_string(p1);
        const std::string ep2 = "127.0.0.1:" + std::to_string(p2);
        const std::string ep3 = "127.0.0.1:" + std::to_string(p3);
        const int64_t n12_tasks = small_scale ? 24LL : 48LL;
        const int64_t n3_post_tasks = small_scale ? 12LL : 24LL;
        const int64_t expected_total = n12_tasks * 2LL + n3_post_tasks;
        const fs::path n3_ready = dir.path / "n3.ready";

        ChildProcess n1(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "1", "--bind", ep1,
             "--peer", "2:" + ep2, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n1").string(),
             "--mtu", "1200", "--tasks", std::to_string(n12_tasks),
             "--entities", "6", "--revoke-pct", "15", "--drop-pct", "15",
             "--delay-ms", "800", "--duration-sec", "25", "--bootstrap-initial",
             "--stats-out", (dir.path / "n1.stats").string()},
            (dir.path / "n1.log").string()));
        ChildProcess n2(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "2", "--bind", ep2,
             "--peer", "1:" + ep1, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n2").string(),
             "--mtu", "1200", "--tasks", std::to_string(n12_tasks),
             "--entities", "6", "--revoke-pct", "15", "--drop-pct", "15",
             "--delay-ms", "800", "--duration-sec", "25", "--bootstrap-initial",
             "--stats-out", (dir.path / "n2.stats").string()},
            (dir.path / "n2.log").string()));
        ChildProcess n3_first(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "3", "--bind", ep3,
             "--peer", "1:" + ep1, "--peer", "2:" + ep2,
             "--sink", sink_addr, "--in-memory",
             "--mtu", "1200", "--tasks", "0", "--drop-pct", "15",
             "--duration-sec", "25", "--bootstrap-initial",
             "--ready-file", n3_ready.string()},
            (dir.path / "n3_first.log").string()));

        std::string n3_ready_txt;
        BENCH_CHECK(wait_for_file(n3_ready, 5000, n3_ready_txt), "4c: node 3 initial not ready");
        ::usleep(350000);

        // Real SIGKILL of InMemoryBackend node!
        n3_first.kill_and_reap(SIGKILL);
        ::usleep(250000);

        // Restart Node 3 with --in-memory and WITHOUT --bootstrap-initial (strict Cold-Start Observer Guard)
        // plus 15% simulated UDP packet drop and post-bootstrap task injection.
        const int64_t restart_t0 = now_mono_ms();
        ChildProcess n3_observer(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "3", "--bind", ep3,
             "--peer", "1:" + ep1, "--peer", "2:" + ep2,
             "--sink", sink_addr, "--in-memory",
             "--mtu", "1200", "--tasks", std::to_string(n3_post_tasks),
             "--entities", "4", "--entity-offset", "1", "--revoke-pct", "15",
             "--drop-pct", "15", "--delay-ms", "400", "--duration-sec", "25",
             "--stats-out", (dir.path / "n3_observer.stats").string()},
            (dir.path / "n3_observer.log").string()));

        std::map<std::string, int64_t> pre_stop_stats;
        const bool converged = wait_for_sink_total(sink_addr, expected_total, 20000, pre_stop_stats);
        const int64_t converge_ms = now_mono_ms() - restart_t0;

        n1.stop_graceful();
        n2.stop_graceful();
        n3_observer.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> final_keys;
        const bool got_final_keys = query_sink_settled_keys_tcp(sink_addr, final_keys);
        std::map<std::string, int64_t> final_stats;
        const bool got_final_stats = query_sink_stats_tcp(sink_addr, final_stats);
        std::vector<ObservedOutcome> final_outcomes;
        const bool got_outcomes = query_sink_settled_outcomes_tcp(sink_addr, final_outcomes);
        int64_t max_active = -1;
        const bool got_activity = query_sink_max_concurrent_tcp(sink_addr, max_active);
        sink_proc.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> expected_keys;
        append_expected_workload_keys(1U, 0ULL, 6ULL, static_cast<uint64_t>(n12_tasks), expected_keys);
        append_expected_workload_keys(2U, 0ULL, 6ULL, static_cast<uint64_t>(n12_tasks), expected_keys);
        append_expected_workload_keys(3U, 1ULL, 4ULL, static_cast<uint64_t>(n3_post_tasks), expected_keys);

        const auto s1 = parse_kv_file(dir.path / "n1.stats");
        const auto s2 = parse_kv_file(dir.path / "n2.stats");
        const auto s3 = parse_kv_file(dir.path / "n3_observer.stats");
        const int64_t total_dropped =
            s1.at("udp_dropped_sim") + s2.at("udp_dropped_sim") + s3.at("udp_dropped_sim");

        BENCH_CHECK(converged, "4c: cluster did not converge under 15% packet drop + observer restart");
        BENCH_CHECK(got_final_keys, "4c: final post-stop SETTLED_KEYS query failed");
        BENCH_CHECK(got_final_stats, "4c: final post-stop STATS query failed");
        BENCH_CHECK(has_required_sink_audit_keys(final_stats),
                    "4c: final post-stop STATS missing required audit keys");
        BENCH_CHECK(s3.at("started_as_cold_observer") == 1,
                    "4c: restarted InMemoryBackend node must start as ColdStartObserver");
        BENCH_CHECK(s3.at("observer_writes_blocked") >= 1,
                    "4c: ColdStartObserver must reject real guarded writes before bootstrap");
        BENCH_CHECK(s3.at("observer_unguarded_writes") == 0,
                    "4c: ColdStartObserver allowed an unguarded write before bootstrap");
        BENCH_CHECK(s3.at("observer_bootstrap_completed") == 1,
                    "4c: ColdStartObserver must complete verified bootstrap from peers + sink");
        BENCH_CHECK(s3.at("observer_full_snapshot_verified") == 1,
                    "4c: ColdStartObserver must verify a full 7-item snapshot before exiting observer state");
        BENCH_CHECK(s3.at("recovery_sync_req_tx") >= 1 && s3.at("recovery_sync_snap_rx") >= 1,
                    "4c: ColdStartObserver must bootstrap via decoupled RecoverySyncReq/Snap");
        BENCH_CHECK(total_dropped > 0, "4c: expected simulated UDP packet drops > 0");
        BENCH_CHECK(final_stats.at("unique_executed") + final_stats.at("unique_revoked") ==
                        expected_total,
                    "4c: unique_executed + unique_revoked mismatch");
        BENCH_CHECK(final_stats.at("unique_settled") == expected_total,
                    "4c: unique_settled count mismatch");
        BENCH_CHECK(final_stats.at("executed") == final_stats.at("unique_executed") &&
                        final_stats.at("revoked") == final_stats.at("unique_revoked"),
                    "4c: raw sink counters diverged from independent unique audit");
        BENCH_CHECK(final_stats.at("duplicate_execution_successes") == 0,
                    "4c: duplicate execution success detected under drop + observer restart");
        BENCH_CHECK(final_stats.at("duplicate_revoke_successes") == 0,
                    "4c: duplicate revoke success detected under drop + observer restart");
        BENCH_CHECK(final_stats.at("dual_outcome_violations") == 0, "4c: dual outcome violation");
        BENCH_CHECK(final_keys == expected_keys,
                    "4c: settled task key set mismatch under drop + observer restart");
        const uint64_t n12 = static_cast<uint64_t>(n12_tasks);
        OutcomeVerdict a1{};
        if (!judge_a1_outcomes("4c",
                               {WorkloadSpec{1U, 0U, 6U, n12, 15U}, WorkloadSpec{2U, 0U, 6U, n12, 15U},
                                WorkloadSpec{3U, 1U, 4U, static_cast<uint64_t>(n3_post_tasks), 15U}},
                               got_outcomes, final_outcomes, got_activity, max_active, a1)) {
            return false;
        }

        std::cout << "  4c_sigkill_observer_drop15: unique_settled="
                  << final_stats.at("unique_settled") << "/" << expected_total
                  << " dup_exec=0 dup_rev=0 keys_exact=1"
                  << " observer_writes_blocked=" << s3.at("observer_writes_blocked")
                  << " full_snap_verified=" << s3.at("observer_full_snapshot_verified")
                  << " rec_req=" << s3.at("recovery_sync_req_tx")
                  << " rec_snap=" << s3.at("recovery_sync_snap_rx")
                  << " observer_bootstrap_ms=" << s3.at("observer_bootstrap_ms")
                  << " udp_dropped_sim=" << total_dropped
                  << " converge_ms=" << converge_ms
                  << " dual_violations=0"
                  << " a1_keys=" << a1.observed_keys << "/" << a1.expected_keys
                  << " outcome_mismatches=0 max_concurrent_active=" << max_active << " -> PASS\n";
    }

    // 4d: Stage 2.4 Contended Permit Hysteresis (C_max=1 and C_max=2), Compact Frontier Heartbeat,
    //     On-Demand SlabPullReq under 15% UDP drop, and Online Leaderless Global GC Watermark.
    for (const uint32_t c_max : std::array<uint32_t, 2>{1U, 2U}) {
        ScopedTempDir dir("bench4d_c" + std::to_string(c_max));
        const fs::path sink_ctrl = dir.path / "sink.ready";
        ChildProcess sink_proc(spawn_process(
            node_bin,
            {"--mode", "sink", "--bind", "127.0.0.1:0", "--control-file", sink_ctrl.string()},
            (dir.path / "sink.log").string()));
        BENCH_CHECK(sink_proc.pid > 0, "4d: failed to spawn sink");

        std::string ctrl_text;
        BENCH_CHECK(wait_for_file(sink_ctrl, 5000, ctrl_text), "4d: sink not ready");
        std::istringstream css(ctrl_text);
        std::string ready_tok;
        std::string sink_addr;
        BENCH_CHECK((css >> ready_tok >> sink_addr) && ready_tok == "READY",
                    "4d: invalid sink control file");

        const uint16_t p1 = pick_free_udp_port();
        const uint16_t p2 = pick_free_udp_port();
        const uint16_t p3 = pick_free_udp_port();
        const std::string ep1 = "127.0.0.1:" + std::to_string(p1);
        const std::string ep2 = "127.0.0.1:" + std::to_string(p2);
        const std::string ep3 = "127.0.0.1:" + std::to_string(p3);
        const int64_t per_node = small_scale ? 18LL : 36LL;
        const int64_t expected_total = per_node * 3LL;
        const std::string cmax_str = std::to_string(c_max);

        const int64_t t0 = now_mono_ms();
        ChildProcess n1(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "1", "--bind", ep1,
             "--peer", "2:" + ep2, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n1").string(),
             "--mtu", "1200", "--c-max", cmax_str,
             "--tasks", std::to_string(per_node), "--entities", "6", "--revoke-pct", "15",
             "--drop-pct", "15", "--delay-ms", "350", "--duration-sec", "25",
             "--bootstrap-initial", "--stats-out", (dir.path / "n1.stats").string()},
            (dir.path / "n1.log").string()));
        ChildProcess n2(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "2", "--bind", ep2,
             "--peer", "1:" + ep1, "--peer", "3:" + ep3,
             "--sink", sink_addr, "--storage", (dir.path / "n2").string(),
             "--mtu", "1200", "--c-max", cmax_str,
             "--tasks", std::to_string(per_node), "--entities", "6", "--revoke-pct", "15",
             "--drop-pct", "15", "--delay-ms", "350", "--duration-sec", "25",
             "--bootstrap-initial", "--stats-out", (dir.path / "n2.stats").string()},
            (dir.path / "n2.log").string()));
        ChildProcess n3(spawn_process(
            node_bin,
            {"--mode", "node", "--node-id", "3", "--bind", ep3,
             "--peer", "1:" + ep1, "--peer", "2:" + ep2,
             "--sink", sink_addr, "--storage", (dir.path / "n3").string(),
             "--mtu", "1200", "--c-max", cmax_str,
             "--tasks", std::to_string(per_node), "--entities", "6", "--revoke-pct", "15",
             "--drop-pct", "15", "--delay-ms", "350", "--duration-sec", "25",
             "--bootstrap-initial", "--stats-out", (dir.path / "n3.stats").string()},
            (dir.path / "n3.log").string()));

        std::map<std::string, int64_t> pre_stop_stats;
        const bool converged = wait_for_sink_total(sink_addr, expected_total, 20000, pre_stop_stats);
        const int64_t converge_ms = now_mono_ms() - t0;
        // Allow one 250ms GC tick after full settlement so online watermark advances cleanly.
        ::usleep(600000);

        n1.stop_graceful();
        n2.stop_graceful();
        n3.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> final_keys;
        const bool got_final_keys = query_sink_settled_keys_tcp(sink_addr, final_keys);
        std::vector<ObservedOutcome> final_outcomes;
        const bool got_outcomes = query_sink_settled_outcomes_tcp(sink_addr, final_outcomes);
        int64_t max_active = -1;
        const bool got_activity = query_sink_max_concurrent_tcp(sink_addr, max_active);
        std::map<std::string, int64_t> final_stats;
        const bool got_final_stats = query_sink_stats_tcp(sink_addr, final_stats);
        sink_proc.stop_graceful();

        std::set<std::pair<EntityId, SeqNo>> expected_keys;
        append_expected_workload_keys(1U, 0ULL, 6ULL, static_cast<uint64_t>(per_node), expected_keys);
        append_expected_workload_keys(2U, 0ULL, 6ULL, static_cast<uint64_t>(per_node), expected_keys);
        append_expected_workload_keys(3U, 0ULL, 6ULL, static_cast<uint64_t>(per_node), expected_keys);

        const auto s1 = parse_kv_file(dir.path / "n1.stats");
        const auto s2 = parse_kv_file(dir.path / "n2.stats");
        const auto s3 = parse_kv_file(dir.path / "n3.stats");
        const int64_t hb_tx = s1.at("frontier_hb_tx") + s2.at("frontier_hb_tx") + s3.at("frontier_hb_tx");
        const int64_t flux_tx = s1.at("permit_flux_tx") + s2.at("permit_flux_tx") + s3.at("permit_flux_tx");
        const int64_t flux_rx = s1.at("permit_flux_rx") + s2.at("permit_flux_rx") + s3.at("permit_flux_rx");
        const int64_t pull_tx = s1.at("slab_pull_req_tx") + s2.at("slab_pull_req_tx") + s3.at("slab_pull_req_tx");
        const int64_t pull_resp = s1.at("slab_pull_resp_tx") + s2.at("slab_pull_resp_tx") + s3.at("slab_pull_resp_tx");
        const int64_t gc_adv = s1.at("gc_watermarks_advanced") + s2.at("gc_watermarks_advanced") +
                               s3.at("gc_watermarks_advanced");

        BENCH_CHECK(converged, "4d: cluster did not converge under C_max contention + 15% drop");
        BENCH_CHECK(got_final_keys && got_final_stats && has_required_sink_audit_keys(final_stats),
                    "4d: post-stop sink audit query failed");
        BENCH_CHECK(final_stats.at("unique_settled") == expected_total &&
                        final_stats.at("duplicate_execution_successes") == 0 &&
                        final_stats.at("duplicate_revoke_successes") == 0 &&
                        final_stats.at("dual_outcome_violations") == 0 &&
                        final_keys == expected_keys,
                    "4d: exact settlement / zero-duplication invariant violated");
        BENCH_CHECK(s1.at("local_executed") > 0 && s2.at("local_executed") > 0 &&
                        s3.at("local_executed") > 0,
                    "4d: permit starvation detected (all 3 nodes must execute tasks)");
        BENCH_CHECK(hb_tx > 0 && flux_tx > 0 && flux_rx > 0,
                    "4d: expected frontier heartbeats and permit flux handoffs > 0");
        BENCH_CHECK(gc_adv > 0 && final_stats.at("gc_watermark") > 0,
                    "4d: online leaderless global GC watermark must advance > 0");
        BENCH_CHECK(got_activity && max_active <= static_cast<int64_t>(c_max),
                    "4d: sink observed max_concurrent_active > C_max");

        const uint64_t pn = static_cast<uint64_t>(per_node);
        OutcomeVerdict a1{};
        if (!judge_a1_outcomes("4d",
                               {WorkloadSpec{1U, 0U, 6U, pn, 15U}, WorkloadSpec{2U, 0U, 6U, pn, 15U},
                                WorkloadSpec{3U, 0U, 6U, pn, 15U}},
                               got_outcomes, final_outcomes, got_activity, max_active, a1)) {
            return false;
        }
        std::cout << "  4d_hysteresis_compact_sync_c" << c_max << ": unique_settled="
                  << final_stats.at("unique_settled") << "/" << expected_total
                  << " local_exec=[" << s1.at("local_executed") << "," << s2.at("local_executed")
                  << "," << s3.at("local_executed") << "]"
                  << " hb_tx=" << hb_tx << " flux_tx=" << flux_tx
                  << " pull_tx=" << pull_tx << " pull_resp=" << pull_resp
                  << " gc_wm=" << final_stats.at("gc_watermark") << " gc_adv=" << gc_adv
                  << " max_active=" << max_active << "/" << c_max
                  << " converge_ms=" << converge_ms << " -> PASS\n";
    }

    std::cout << "BENCH_4_RESULT=PASS\n";
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);

    std::string bench_sel = "all";
    std::string node_bin_override;
    bool small_scale = false;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--bench" && i + 1 < argc) {
            bench_sel = argv[++i];
        } else if (arg == "--node-bin" && i + 1 < argc) {
            node_bin_override = argv[++i];
        } else if (arg == "--scale" && i + 1 < argc) {
            const std::string sc = argv[++i];
            small_scale = (sc == "small");
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: " << argv[0]
                      << " [--bench all|1|2|3|4|1,2,3] [--node-bin <path>] [--scale default|small]\n";
            return 0;
        } else {
            std::cerr << "Unknown argument: " << arg << '\n';
            return 2;
        }
    }

    bool run1 = false;
    bool run2 = false;
    bool run3 = false;
    bool run4 = false;

    if (bench_sel == "all") {
        run1 = run2 = run3 = run4 = true;
    } else {
        std::istringstream iss(bench_sel);
        std::string item;
        while (std::getline(iss, item, ',')) {
            if (item == "1") run1 = true;
            else if (item == "2") run2 = true;
            else if (item == "3") run3 = true;
            else if (item == "4") run4 = true;
            else {
                std::cerr << "Unknown benchmark selector: " << item << '\n';
                return 2;
            }
        }
    }

    const std::string node_bin = resolve_node_binary(argv[0], node_bin_override);

    bool all_ok = true;
    if (run1) all_ok = run_bench_1(small_scale) && all_ok;
    if (run2) all_ok = run_bench_2(small_scale) && all_ok;
    if (run3) all_ok = run_bench_3(small_scale) && all_ok;
    if (run4) all_ok = run_bench_4(node_bin, small_scale) && all_ok;

    std::cout << "\nOVERALL_BENCH_STATUS=" << (all_ok ? "PASS" : "FAIL") << '\n';
    return all_ok ? 0 : 1;
}
