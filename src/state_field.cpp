#include "field_engine/state_field.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <map>
#include <string>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace field_engine {
namespace {

bool validate_lease_record(const OwnershipLeaseRecord& lease) noexcept {
    if (lease.owner_node_id == kInvalidNodeId) {
        return lease.epoch_gen == 0ULL;
    }
    return is_valid_ballot_node_id(lease.owner_node_id) &&
           ballot_owner(lease.epoch_gen) == lease.owner_node_id;
}

bool task_precedes(const TaskRecord& lhs, const TaskRecord& rhs) noexcept {
    if (lhs.coalesce_version != rhs.coalesce_version) {
        return lhs.coalesce_version < rhs.coalesce_version;
    }
    if (lhs.task_id != rhs.task_id) {
        return lhs.task_id < rhs.task_id;
    }
    if (lhs.due_bucket != rhs.due_bucket) {
        return lhs.due_bucket < rhs.due_bucket;
    }
    if (lhs.coalescing_key != rhs.coalescing_key) {
        return lhs.coalescing_key < rhs.coalescing_key;
    }
    if (lhs.channel != rhs.channel) {
        return static_cast<uint8_t>(lhs.channel) < static_cast<uint8_t>(rhs.channel);
    }
    return lhs.payload < rhs.payload;
}

constexpr uint8_t revoke_reason_rank(RevokeReason reason) noexcept {
    switch (reason) {
        case RevokeReason::Unspecified:
            return 0U;
        case RevokeReason::SupersededByCoalesce:
            return 1U;
        case RevokeReason::ExplicitCancel:
            return 2U;
    }
    return 0U;
}

RevokeTombstoneRecord merge_revoke(const RevokeTombstoneRecord& lhs,
                                   const RevokeTombstoneRecord& rhs) noexcept {
    const uint8_t lhs_rank = revoke_reason_rank(lhs.reason);
    const uint8_t rhs_rank = revoke_reason_rank(rhs.reason);
    if (lhs_rank != rhs_rank) {
        return (lhs_rank < rhs_rank) ? rhs : lhs;
    }
    RevokeTombstoneRecord merged = lhs;
    merged.target_task_id = std::max(lhs.target_task_id, rhs.target_task_id);
    merged.target_due_bucket = std::max(lhs.target_due_bucket, rhs.target_due_bucket);
    merged.revoked_at_utc_ms = std::max(lhs.revoked_at_utc_ms, rhs.revoked_at_utc_ms);
    return merged;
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

    std::map<EntityId, SeqNo> merged_known;
    for (const auto& entry : lhs.known_seq_vector) {
        auto [it, inserted] = merged_known.emplace(entry.entity_id, entry.known_seq);
        if (!inserted && entry.known_seq > it->second) {
            it->second = entry.known_seq;
        }
    }
    for (const auto& entry : rhs.known_seq_vector) {
        auto [it, inserted] = merged_known.emplace(entry.entity_id, entry.known_seq);
        if (!inserted && entry.known_seq > it->second) {
            it->second = entry.known_seq;
        }
    }
    merged.known_seq_vector.reserve(merged_known.size());
    for (const auto& [entity_id, seq] : merged_known) {
        merged.known_seq_vector.push_back(EntityKnownSeq{entity_id, seq});
    }
    return merged;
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

uint64_t fnv1a_update_bytes(uint64_t hash, const char* data, std::size_t len) noexcept {
    for (std::size_t i = 0U; i < len; ++i) {
        hash ^= static_cast<uint8_t>(data[i]);
        hash *= 0x100000001B3ULL;
    }
    return hash;
}

uint64_t splitmix64(uint64_t x) noexcept {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27U)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31U);
}

}  // namespace

std::string format_periodic_slot_key(const std::string& job_id, UtcMs utc_slot_ts) {
    return "sched:" + job_id + ":" + std::to_string(utc_slot_ts);
}

TaskId derive_periodic_task_id(const std::string& job_id, UtcMs utc_slot_ts) noexcept {
    uint64_t h = 0xCBF29CE484222325ULL;
    static constexpr char kPrefix[] = "sched:";
    h = fnv1a_update_bytes(h, kPrefix, sizeof(kPrefix) - 1U);
    h = fnv1a_update_bytes(h, job_id.data(), job_id.size());
    const char colon = ':';
    h = fnv1a_update_bytes(h, &colon, 1U);

    char ts_buf[32];
    const int n = std::snprintf(ts_buf, sizeof(ts_buf), "%lld", static_cast<long long>(utc_slot_ts));
    if (n > 0) {
        h = fnv1a_update_bytes(h, ts_buf, static_cast<std::size_t>(n));
    }
    const uint64_t mixed = splitmix64(h);
    return (mixed == 0ULL) ? 1ULL : mixed;
}

StateField::StateField(StateFieldConfig config) : config_(config) {}

Status StateField::join_slab(const FieldSlab& slab) {
    // Validate inputs up front so failed join_slab never leaves partial state.
    for (const auto& record : slab.records) {
        if (const auto* task = std::get_if<TaskRecord>(&record)) {
            if (task->seq == 0ULL) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
            if (revoke->target_seq == 0ULL) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            if (!validate_lease_record(*lease)) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        }
    }

    auto note_known_seq = [&](EntityId entity_id, SeqNo seq) {
        auto [it, inserted] = known_seq_.emplace(entity_id, seq);
        if (!inserted && seq > it->second) {
            it->second = seq;
        }
    };

    auto ensure_cursor = [&](EntityId entity_id) {
        cursors_.emplace(entity_id, EntityCursorRecord{entity_id, 0ULL, false, 0LL, 0LL});
    };

    auto current_settled_seq = [&](EntityId entity_id) noexcept -> SeqNo {
        const auto it = cursors_.find(entity_id);
        return (it == cursors_.end()) ? 0ULL : it->second.settled_seq;
    };

    auto absorb_watermark = [&](const CoalesceWatermarkRecord& wm) {
        const CoalesceGroupKey gkey{wm.entity_id, wm.coalescing_key};
        auto [it, inserted] = coalesce_watermarks_.emplace(gkey, wm);
        if (!inserted) {
            it->second = merge_coalesce_watermark(it->second, wm);
        }
        note_known_seq(wm.entity_id, wm.max_seq);
    };

    auto absorb_revoke = [&](const RevokeTombstoneRecord& revoke) {
        ensure_cursor(revoke.entity_id);
        note_known_seq(revoke.entity_id, revoke.target_seq);
        if (revoke.target_seq <= current_settled_seq(revoke.entity_id)) {
            return;
        }
        const EntitySeqKey key{revoke.entity_id, revoke.target_seq};
        auto [it, inserted] = revokes_.emplace(key, revoke);
        if (!inserted) {
            it->second = merge_revoke(it->second, revoke);
        }
    };

    // Pass 1: absorb cursors, leases, watermarks, revokes, and project task watermarks.
    for (const auto& record : slab.records) {
        if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
            auto [it, inserted] = cursors_.emplace(cursor->entity_id, *cursor);
            if (!inserted) {
                it->second = merge_cursor(it->second, *cursor);
            }
            note_known_seq(cursor->entity_id, cursor->settled_seq);
        } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            for (const auto& entry : lease->known_seq_vector) {
                note_known_seq(entry.entity_id, entry.known_seq);
            }
            if (lease->owner_node_id != kInvalidNodeId) {
                auto [it, inserted] =
                    bucket_leases_.emplace(lease->bucket_id, merge_lease(*lease, *lease));
                if (!inserted) {
                    it->second = merge_lease(it->second, *lease);
                }
            }
        } else if (const auto* wm = std::get_if<CoalesceWatermarkRecord>(&record)) {
            absorb_watermark(*wm);
        } else if (const auto* task = std::get_if<TaskRecord>(&record)) {
            ensure_cursor(task->entity_id);
            note_known_seq(task->entity_id, task->seq);
            if (task->coalescing_key != 0ULL) {
                absorb_watermark(project_watermark(*task));
            }
        }
    }

    for (const auto& record : slab.records) {
        if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
            absorb_revoke(*revoke);
        }
    }

    // Pass 2: absorb TaskRecords with revoke suppression and coalescing supersession.
    for (const auto& record : slab.records) {
        const auto* task = std::get_if<TaskRecord>(&record);
        if (task == nullptr) {
            continue;
        }
        if (task->seq <= current_settled_seq(task->entity_id)) {
            continue;
        }
        const EntitySeqKey key{task->entity_id, task->seq};
        auto rev_it = revokes_.find(key);
        bool suppressed = (rev_it != revokes_.end());
        const RevokeTombstoneRecord superseded{
            task->entity_id,
            task->seq,
            task->task_id,
            task->due_bucket,
            0LL,  // Deterministic timestamp for associative cross-node joins.
            RevokeReason::SupersededByCoalesce,
        };
        if (suppressed && rev_it->second.reason == RevokeReason::SupersededByCoalesce) {
            rev_it->second = merge_revoke(rev_it->second, superseded);
        }
        if (task->coalescing_key != 0ULL) {
            const CoalesceGroupKey gkey{task->entity_id, task->coalescing_key};
            const auto wm_it = coalesce_watermarks_.find(gkey);
            if (wm_it != coalesce_watermarks_.end() &&
                coalesce_watermark_precedes(project_watermark(*task), wm_it->second)) {
                absorb_revoke(superseded);
                suppressed = true;
            }
        }
        if (suppressed) {
            continue;
        }
        auto [it, inserted] = pending_tasks_.emplace(key, *task);
        if (!inserted) {
            if (task_precedes(it->second, *task)) {
                task_id_index_.erase(it->second.task_id);
                it->second = *task;
            }
        }
        task_id_index_[it->second.task_id] = key;
    }

    // Pass 3: sweep existing pending tasks & revokes against updated cursors, revokes, and watermarks.
    for (auto it = revokes_.begin(); it != revokes_.end();) {
        if (it->first.seq <= current_settled_seq(it->first.entity_id)) {
            it = revokes_.erase(it);
        } else {
            ++it;
        }
    }

    for (auto it = pending_tasks_.begin(); it != pending_tasks_.end();) {
        const EntitySeqKey key = it->first;
        const TaskRecord& task = it->second;

        if (task.seq <= current_settled_seq(task.entity_id)) {
            task_id_index_.erase(task.task_id);
            it = pending_tasks_.erase(it);
            continue;
        }

        auto rev_it = revokes_.find(key);
        bool suppressed = (rev_it != revokes_.end());
        const RevokeTombstoneRecord superseded{
            task.entity_id,
            task.seq,
            task.task_id,
            task.due_bucket,
            0LL,
            RevokeReason::SupersededByCoalesce,
        };
        if (suppressed && rev_it->second.reason == RevokeReason::SupersededByCoalesce) {
            rev_it->second = merge_revoke(rev_it->second, superseded);
        }
        if (task.coalescing_key != 0ULL) {
            const CoalesceGroupKey gkey{task.entity_id, task.coalescing_key};
            const auto wm_it = coalesce_watermarks_.find(gkey);
            if (wm_it != coalesce_watermarks_.end() &&
                coalesce_watermark_precedes(project_watermark(task), wm_it->second)) {
                absorb_revoke(superseded);
                suppressed = true;
            }
        }
        if (suppressed) {
            task_id_index_.erase(task.task_id);
            it = pending_tasks_.erase(it);
            continue;
        }
        ++it;
    }

    return Status::Ok();
}

Status StateField::submit_task(const TaskRecord& task, UtcMs now_utc_ms) {
    (void)now_utc_ms;
    if (task.seq == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (config_.max_active_entities > 0U && cursors_.find(task.entity_id) == cursors_.end() &&
        cursors_.size() >= config_.max_active_entities) {
        return Status::Error(StatusCode::FragmentBufferFull);
    }
    FieldSlab slab{};
    slab.records.emplace_back(task);
    return join_slab(slab);
}

Status StateField::submit_revoke(const RevokeTombstoneRecord& revoke) {
    if (revoke.target_seq == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    FieldSlab slab{};
    slab.records.emplace_back(revoke);
    return join_slab(slab);
}

Result<EntityCursorRecord> StateField::close_entity(EntityId entity_id, UtcMs now_utc_ms) {
    auto& cursor = cursors_[entity_id];
    cursor.entity_id = entity_id;
    cursor.closed = true;
    cursor.closed_at_utc_ms = std::max(cursor.closed_at_utc_ms, now_utc_ms);
    cursor.retire_after_utc_ms =
        std::max(cursor.retire_after_utc_ms, now_utc_ms + config_.entity_cursor_retire_ttl_ms);
    return {cursor, Status::Ok()};
}

Result<TaskRecord> StateField::materialize_periodic_slot(const PeriodicScheduleSpec& spec,
                                                         UtcMs slot_utc_ms,
                                                         SeqNo assigned_seq) const {
    if (spec.job_id.empty() || spec.interval_ms <= 0LL || slot_utc_ms < 0LL ||
        assigned_seq == 0ULL) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    TaskRecord task{};
    task.entity_id = spec.entity_id;
    task.seq = assigned_seq;
    task.task_id = derive_periodic_task_id(spec.job_id, slot_utc_ms);
    task.coalescing_key = spec.coalescing_key;
    task.due_bucket = bucket_for_utc_ms(slot_utc_ms);
    task.channel = ChannelKind::PeriodicUtc;
    task.coalesce_version =
        (spec.coalescing_key != 0ULL) ? static_cast<uint64_t>(slot_utc_ms) : 0ULL;
    task.payload = spec.payload;
    return {std::move(task), Status::Ok()};
}

std::vector<TaskRecord> StateField::collect_due_tasks(UtcMs now_utc_ms,
                                                      std::size_t max_items) const {
    std::vector<TaskRecord> due;
    if (max_items == 0U || config_.bucket_width_ms <= 0LL) {
        return due;
    }

    for (const auto& [key, task] : pending_tasks_) {
        if (!can_settle_execution(key.entity_id, key.seq)) {
            continue;
        }
        const uint64_t next_bucket = task.due_bucket + 1ULL;
        const uint64_t width = static_cast<uint64_t>(config_.bucket_width_ms);
        if (next_bucket > static_cast<uint64_t>(std::numeric_limits<UtcMs>::max()) / width) {
            continue;
        }
        const UtcMs bucket_end_utc_ms = static_cast<UtcMs>(next_bucket * width);
        if (bucket_end_utc_ms > std::numeric_limits<UtcMs>::max() - config_.clock_skew_seal_ms) {
            continue;
        }
        if (now_utc_ms < bucket_end_utc_ms + config_.clock_skew_seal_ms) {
            continue;
        }
        due.push_back(task);
    }

    std::sort(due.begin(), due.end(), [](const TaskRecord& lhs, const TaskRecord& rhs) {
        return std::tie(lhs.due_bucket, lhs.entity_id, lhs.seq) <
               std::tie(rhs.due_bucket, rhs.entity_id, rhs.seq);
    });
    if (due.size() > max_items) {
        due.resize(max_items);
    }
    return due;
}

std::vector<RevokeTombstoneRecord> StateField::collect_settleable_revokes(
    UtcMs now_utc_ms,
    std::size_t max_items) const {
    (void)now_utc_ms;
    std::vector<RevokeTombstoneRecord> ready;
    if (max_items == 0U) {
        return ready;
    }

    for (const auto& [key, revoke] : revokes_) {
        if (!can_settle_revocation(key.entity_id, key.seq)) {
            continue;
        }
        ready.push_back(revoke);
    }

    std::sort(ready.begin(), ready.end(),
              [](const RevokeTombstoneRecord& lhs, const RevokeTombstoneRecord& rhs) {
                  return std::tie(lhs.target_due_bucket, lhs.entity_id, lhs.target_seq) <
                         std::tie(rhs.target_due_bucket, rhs.entity_id, rhs.target_seq);
              });
    if (ready.size() > max_items) {
        ready.resize(max_items);
    }
    return ready;
}

bool StateField::can_settle_execution(EntityId entity_id, SeqNo seq) const noexcept {
    if (seq == 0ULL) {
        return false;
    }
    const auto cur_it = cursors_.find(entity_id);
    const SeqNo settled = (cur_it == cursors_.end()) ? 0ULL : cur_it->second.settled_seq;
    if (settled != seq - 1ULL) {
        return false;
    }
    const EntitySeqKey key{entity_id, seq};
    return pending_tasks_.find(key) != pending_tasks_.end() &&
           revokes_.find(key) == revokes_.end();
}

bool StateField::can_settle_revocation(EntityId entity_id, SeqNo seq) const noexcept {
    if (seq == 0ULL) {
        return false;
    }
    const auto cur_it = cursors_.find(entity_id);
    const SeqNo settled = (cur_it == cursors_.end()) ? 0ULL : cur_it->second.settled_seq;
    if (settled != seq - 1ULL) {
        return false;
    }
    const EntitySeqKey key{entity_id, seq};
    return revokes_.find(key) != revokes_.end();
}

Result<EntityCursorRecord> StateField::record_settlement(EntityId entity_id,
                                                         SeqNo seq,
                                                         UtcMs now_utc_ms) {
    (void)now_utc_ms;
    if (seq == 0ULL) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    auto& cursor = cursors_[entity_id];
    cursor.entity_id = entity_id;

    if (seq > cursor.settled_seq + 1ULL) {
        return {cursor, Status::Error(StatusCode::PredecessorUnsettled)};
    }

    if (seq == cursor.settled_seq + 1ULL) {
        cursor.settled_seq = seq;
    }
    auto [kit, inserted] = known_seq_.emplace(entity_id, seq);
    if (!inserted && seq > kit->second) {
        kit->second = seq;
    }

    const EntitySeqKey key{entity_id, seq};
    if (const auto pit = pending_tasks_.find(key); pit != pending_tasks_.end()) {
        task_id_index_.erase(pit->second.task_id);
        pending_tasks_.erase(pit);
    }
    revokes_.erase(key);

    return {cursor, Status::Ok()};
}

std::size_t StateField::prune_settled_buckets(BucketId sink_confirmed_gc_watermark,
                                              UtcMs now_utc_ms) {
    std::unordered_set<BucketId> unsettled_buckets;
    std::unordered_set<EntityId> unsettled_entities;
    for (const auto& [key, task] : pending_tasks_) {
        unsettled_buckets.insert(task.due_bucket);
        unsettled_entities.insert(key.entity_id);
    }
    for (const auto& [key, revoke] : revokes_) {
        unsettled_buckets.insert(revoke.target_due_bucket);
        unsettled_entities.insert(key.entity_id);
    }

    std::size_t pruned = 0U;
    for (auto it = bucket_leases_.begin(); it != bucket_leases_.end();) {
        if (it->first <= sink_confirmed_gc_watermark &&
            unsettled_buckets.find(it->first) == unsettled_buckets.end()) {
            it = bucket_leases_.erase(it);
            ++pruned;
        } else {
            ++it;
        }
    }

    std::vector<EntityId> retired_entities;
    for (auto it = cursors_.begin(); it != cursors_.end();) {
        const EntityId eid = it->first;
        const EntityCursorRecord& cursor = it->second;
        const auto kit = known_seq_.find(eid);
        const SeqNo known = (kit == known_seq_.end()) ? 0ULL : kit->second;
        if (cursor.closed && now_utc_ms >= cursor.retire_after_utc_ms &&
            unsettled_entities.find(eid) == unsettled_entities.end() &&
            cursor.settled_seq >= known) {
            retired_entities.push_back(eid);
            it = cursors_.erase(it);
            ++pruned;
        } else {
            ++it;
        }
    }

    if (!retired_entities.empty()) {
        const std::unordered_set<EntityId> retired_set(retired_entities.begin(),
                                                       retired_entities.end());
        for (auto it = coalesce_watermarks_.begin(); it != coalesce_watermarks_.end();) {
            if (retired_set.find(it->first.entity_id) != retired_set.end()) {
                it = coalesce_watermarks_.erase(it);
                ++pruned;
            } else {
                ++it;
            }
        }
    }

    return pruned;
}

std::optional<BucketId> StateField::min_unsettled_bucket() const noexcept {
    std::optional<BucketId> min_bucket;
    for (const auto& [key, task] : pending_tasks_) {
        (void)key;
        if (!min_bucket.has_value() || task.due_bucket < *min_bucket) {
            min_bucket = task.due_bucket;
        }
    }
    for (const auto& [key, revoke] : revokes_) {
        (void)key;
        if (!min_bucket.has_value() || revoke.target_due_bucket < *min_bucket) {
            min_bucket = revoke.target_due_bucket;
        }
    }
    return min_bucket;
}

std::optional<OwnershipLeaseRecord> StateField::lease_for(BucketId bucket_id) const {
    const auto it = bucket_leases_.find(bucket_id);
    if (it == bucket_leases_.end()) {
        return std::nullopt;
    }
    return it->second;
}

std::vector<TaskRecord> StateField::unsettled_tasks() const {
    std::vector<TaskRecord> out;
    out.reserve(pending_tasks_.size());
    for (const auto& [key, task] : pending_tasks_) {
        (void)key;
        out.push_back(task);
    }
    std::sort(out.begin(), out.end(), [](const TaskRecord& lhs, const TaskRecord& rhs) {
        return std::tie(lhs.entity_id, lhs.seq) < std::tie(rhs.entity_id, rhs.seq);
    });
    return out;
}

std::vector<RevokeTombstoneRecord> StateField::unsettled_revokes() const {
    std::vector<RevokeTombstoneRecord> out;
    out.reserve(revokes_.size());
    for (const auto& [key, revoke] : revokes_) {
        (void)key;
        out.push_back(revoke);
    }
    std::sort(out.begin(), out.end(),
              [](const RevokeTombstoneRecord& lhs, const RevokeTombstoneRecord& rhs) {
                  return std::tie(lhs.entity_id, lhs.target_seq) <
                         std::tie(rhs.entity_id, rhs.target_seq);
              });
    return out;
}

std::vector<CoalesceWatermarkRecord> StateField::active_coalesce_watermarks() const {
    std::vector<CoalesceWatermarkRecord> out;
    out.reserve(coalesce_watermarks_.size());
    for (const auto& [gkey, wm] : coalesce_watermarks_) {
        (void)gkey;
        out.push_back(wm);
    }
    std::sort(out.begin(), out.end(),
              [](const CoalesceWatermarkRecord& lhs, const CoalesceWatermarkRecord& rhs) {
                  return std::tie(lhs.entity_id, lhs.coalescing_key) <
                         std::tie(rhs.entity_id, rhs.coalescing_key);
              });
    return out;
}

std::vector<OwnershipLeaseRecord> StateField::all_bucket_leases() const {
    std::vector<OwnershipLeaseRecord> out;
    out.reserve(bucket_leases_.size());
    for (const auto& [bucket_id, lease] : bucket_leases_) {
        (void)bucket_id;
        out.push_back(lease);
    }
    std::sort(out.begin(), out.end(),
              [](const OwnershipLeaseRecord& lhs, const OwnershipLeaseRecord& rhs) {
                  return lhs.bucket_id < rhs.bucket_id;
              });
    return out;
}

std::vector<EntityCursorRecord> StateField::active_cursors() const {
    std::vector<EntityCursorRecord> out;
    out.reserve(cursors_.size());
    for (const auto& [entity_id, cursor] : cursors_) {
        (void)entity_id;
        out.push_back(cursor);
    }
    std::sort(out.begin(), out.end(),
              [](const EntityCursorRecord& lhs, const EntityCursorRecord& rhs) {
                  return lhs.entity_id < rhs.entity_id;
              });
    return out;
}

std::vector<EntityKnownSeq> StateField::known_seq_vector() const {
    std::vector<EntityKnownSeq> out;
    out.reserve(known_seq_.size());
    for (const auto& [entity_id, seq] : known_seq_) {
        out.push_back(EntityKnownSeq{entity_id, seq});
    }
    std::sort(out.begin(), out.end(), [](const EntityKnownSeq& lhs, const EntityKnownSeq& rhs) {
        return lhs.entity_id < rhs.entity_id;
    });
    return out;
}

Result<FieldSlab> StateField::export_snapshot_slab(NodeId origin_node_id,
                                                   HorizonLane lane,
                                                   SlabSeq slab_seq,
                                                   UtcMs created_utc_ms,
                                                   std::optional<BucketId> min_bucket,
                                                   std::optional<BucketId> max_bucket) const {
    if (!is_valid_ballot_node_id(origin_node_id)) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }
    if (min_bucket.has_value() && max_bucket.has_value() && *min_bucket > *max_bucket) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    auto in_range = [&](BucketId bucket) noexcept -> bool {
        if (min_bucket.has_value() && bucket < *min_bucket) {
            return false;
        }
        if (max_bucket.has_value() && bucket > *max_bucket) {
            return false;
        }
        return true;
    };

    FieldSlab slab{};
    slab.header.magic = kFieldSlabMagic;
    slab.header.version = kFieldSlabFormatVersion;
    slab.header.origin_node_id = origin_node_id;
    slab.header.lane_id = static_cast<uint8_t>(lane);
    slab.header.slab_seq = slab_seq;
    slab.header.created_utc_ms = created_utc_ms;

    bool has_bucket = false;
    BucketId observed_min = std::numeric_limits<BucketId>::max();
    BucketId observed_max = 0ULL;
    auto track_bucket = [&](BucketId b) {
        has_bucket = true;
        observed_min = std::min(observed_min, b);
        observed_max = std::max(observed_max, b);
    };

    for (auto& task : unsettled_tasks()) {
        if (in_range(task.due_bucket)) {
            track_bucket(task.due_bucket);
            slab.records.emplace_back(std::move(task));
        }
    }
    for (const auto& revoke : unsettled_revokes()) {
        if (in_range(revoke.target_due_bucket)) {
            track_bucket(revoke.target_due_bucket);
            slab.records.emplace_back(revoke);
        }
    }
    for (const auto& cursor : active_cursors()) {
        slab.records.emplace_back(cursor);
    }
    for (auto& lease : all_bucket_leases()) {
        if (in_range(lease.bucket_id)) {
            track_bucket(lease.bucket_id);
            slab.records.emplace_back(std::move(lease));
        }
    }
    for (const auto& wm : active_coalesce_watermarks()) {
        slab.records.emplace_back(wm);
    }

    slab.header.min_due_bucket = has_bucket ? observed_min : 0ULL;
    slab.header.max_due_bucket = has_bucket ? observed_max : 0ULL;
    slab.header.record_count = static_cast<uint32_t>(slab.records.size());
    return {std::move(slab), Status::Ok()};
}

std::size_t StateField::active_entity_count() const noexcept {
    return cursors_.size();
}

BucketId StateField::bucket_for_utc_ms(UtcMs utc_ms) const noexcept {
    if (utc_ms <= 0LL || config_.bucket_width_ms <= 0LL) {
        return 0ULL;
    }
    return static_cast<BucketId>(utc_ms / config_.bucket_width_ms);
}

}  // namespace field_engine
