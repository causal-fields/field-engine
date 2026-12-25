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
        return lease.epoch_gen == 0ULL && lease.bucket_id == 0ULL;
    }
    return lease.bucket_id != 0ULL &&
           is_valid_ballot_node_id(lease.owner_node_id) &&
           ballot_owner(lease.epoch_gen) == lease.owner_node_id;
}

constexpr bool is_permanent_revoke(RevokeReason reason) noexcept {
    return reason != RevokeReason::SupersededByCoalesce;
}

RevokeTombstoneRecord merge_permanent_revoke(const RevokeTombstoneRecord& lhs,
                                             const RevokeTombstoneRecord& rhs) noexcept {
    RevokeTombstoneRecord merged{};
    merged.entity_id = lhs.entity_id;
    merged.target_seq = lhs.target_seq;
    merged.target_task_id = std::max(lhs.target_task_id, rhs.target_task_id);
    merged.target_due_bucket = std::max(lhs.target_due_bucket, rhs.target_due_bucket);
    merged.revoked_at_utc_ms = std::max(lhs.revoked_at_utc_ms, rhs.revoked_at_utc_ms);
    merged.reason =
        (lhs.reason == RevokeReason::ExplicitCancel || rhs.reason == RevokeReason::ExplicitCancel)
            ? RevokeReason::ExplicitCancel
            : RevokeReason::Unspecified;
    merged.superseded_coalesce_version = 0ULL;
    merged.superseded_coalescing_key = 0ULL;
    return merged;
}

RevokeTombstoneRecord make_superseded_from_task(const TaskRecord& task) noexcept {
    return RevokeTombstoneRecord{
        task.entity_id,
        task.seq,
        task.task_id,
        task.due_bucket,
        0LL,  // Deterministic timestamp for associative cross-node joins.
        RevokeReason::SupersededByCoalesce,
        task.coalesce_version,
        task.coalescing_key,
    };
}

struct NonPermanentEntry {
    bool is_superseded{false};
    TaskRecord task{};
    RevokeTombstoneRecord superseded{};
};

bool non_permanent_precedes(const NonPermanentEntry& lhs,
                            const NonPermanentEntry& rhs) noexcept {
    const uint64_t lhs_cv =
        lhs.is_superseded ? lhs.superseded.superseded_coalesce_version : lhs.task.coalesce_version;
    const uint64_t rhs_cv =
        rhs.is_superseded ? rhs.superseded.superseded_coalesce_version : rhs.task.coalesce_version;
    if (lhs_cv != rhs_cv) {
        return lhs_cv < rhs_cv;
    }

    const TaskId lhs_tid =
        lhs.is_superseded ? lhs.superseded.target_task_id : lhs.task.task_id;
    const TaskId rhs_tid =
        rhs.is_superseded ? rhs.superseded.target_task_id : rhs.task.task_id;
    if (lhs_tid != rhs_tid) {
        return lhs_tid < rhs_tid;
    }

    const BucketId lhs_due =
        lhs.is_superseded ? lhs.superseded.target_due_bucket : lhs.task.due_bucket;
    const BucketId rhs_due =
        rhs.is_superseded ? rhs.superseded.target_due_bucket : rhs.task.due_bucket;
    if (lhs_due != rhs_due) {
        return lhs_due < rhs_due;
    }

    const CoalescingKey lhs_ck =
        lhs.is_superseded ? lhs.superseded.superseded_coalescing_key : lhs.task.coalescing_key;
    const CoalescingKey rhs_ck =
        rhs.is_superseded ? rhs.superseded.superseded_coalescing_key : rhs.task.coalescing_key;
    if (lhs_ck != rhs_ck) {
        return lhs_ck < rhs_ck;
    }

    // SupersededByCoalesce strictly dominates an identical live TaskRecord so Phi_WM
    // is strictly inflationary, monotone, and idempotent.
    if (lhs.is_superseded != rhs.is_superseded) {
        return !lhs.is_superseded && rhs.is_superseded;
    }
    if (lhs.is_superseded) {
        return false;
    }

    if (lhs.task.channel != rhs.task.channel) {
        return static_cast<uint8_t>(lhs.task.channel) < static_cast<uint8_t>(rhs.task.channel);
    }
    return lhs.task.payload < rhs.task.payload;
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

int64_t saturating_add_i64(int64_t a, int64_t b) noexcept {
    if (b > 0LL && a > std::numeric_limits<int64_t>::max() - b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b < 0LL && a < std::numeric_limits<int64_t>::min() - b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a + b;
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
    auto is_bucket_pruned = [&](BucketId bucket) noexcept -> bool {
        return confirmed_gc_watermark_ > 0ULL && bucket <= confirmed_gc_watermark_;
    };

    // Validate all inputs and enforce max_active_entities BEFORE mutating any state.
    std::unordered_set<EntityId> new_entities;
    auto note_new_entity = [&](EntityId eid) {
        if (cursors_.find(eid) == cursors_.end()) {
            new_entities.insert(eid);
        }
    };

    for (const auto& record : slab.records) {
        if (const auto* task = std::get_if<TaskRecord>(&record)) {
            if (task->seq == 0ULL || task->due_bucket == 0ULL) {
                return Status::Error(StatusCode::InvalidArgument);
            }
            if (!is_bucket_pruned(task->due_bucket)) {
                note_new_entity(task->entity_id);
            }
        } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
            if (revoke->target_seq == 0ULL || revoke->target_due_bucket == 0ULL) {
                return Status::Error(StatusCode::InvalidArgument);
            }
            if (!is_bucket_pruned(revoke->target_due_bucket)) {
                note_new_entity(revoke->entity_id);
            }
        } else if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
            note_new_entity(cursor->entity_id);
        } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            if (!validate_lease_record(*lease)) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        }
    }

    if (config_.max_active_entities > 0U &&
        cursors_.size() + new_entities.size() > config_.max_active_entities) {
        // Do not let already-retirable closed & fully-settled entities (awaiting TTL/GC
        // retirement during crash recovery of un-GC'd segments) block monotone slab replay.
        std::unordered_map<EntityId, EntityCursorRecord> merged_cursors = cursors_;
        std::unordered_map<EntityId, SeqNo> merged_known = known_seq_;
        std::unordered_map<EntityId, SeqNo> max_unsettled_seq;
        auto note_unsettled = [&](EntityId eid, SeqNo seq) {
            auto [it, ins] = max_unsettled_seq.emplace(eid, seq);
            if (!ins && seq > it->second) {
                it->second = seq;
            }
        };
        auto note_merged_known = [&](EntityId eid, SeqNo seq) {
            auto [it, ins] = merged_known.emplace(eid, seq);
            if (!ins && seq > it->second) {
                it->second = seq;
            }
        };
        for (const auto& [key, task] : pending_tasks_) {
            (void)task;
            note_unsettled(key.entity_id, key.seq);
        }
        for (const auto& [key, revoke] : revokes_) {
            (void)revoke;
            note_unsettled(key.entity_id, key.seq);
        }
        for (const auto& record : slab.records) {
            if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
                auto [it, ins] = merged_cursors.emplace(cursor->entity_id, *cursor);
                if (!ins) {
                    it->second = merge_cursor(it->second, *cursor);
                }
                note_merged_known(cursor->entity_id, cursor->settled_seq);
            } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
                if (lease->owner_node_id == kInvalidNodeId || !is_bucket_pruned(lease->bucket_id)) {
                    for (const auto& entry : lease->known_seq_vector) {
                        note_merged_known(entry.entity_id, entry.known_seq);
                    }
                }
            } else if (const auto* wm = std::get_if<CoalesceWatermarkRecord>(&record)) {
                note_merged_known(wm->entity_id, wm->max_seq);
            } else if (const auto* task = std::get_if<TaskRecord>(&record)) {
                if (!is_bucket_pruned(task->due_bucket)) {
                    merged_cursors.emplace(task->entity_id,
                                           EntityCursorRecord{task->entity_id, 0ULL, false, 0LL, 0LL});
                    note_merged_known(task->entity_id, task->seq);
                    note_unsettled(task->entity_id, task->seq);
                } else if (task->coalescing_key != 0ULL) {
                    note_merged_known(task->entity_id, task->seq);
                }
            } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
                if (!is_bucket_pruned(revoke->target_due_bucket)) {
                    merged_cursors.emplace(
                        revoke->entity_id,
                        EntityCursorRecord{revoke->entity_id, 0ULL, false, 0LL, 0LL});
                    note_merged_known(revoke->entity_id, revoke->target_seq);
                    note_unsettled(revoke->entity_id, revoke->target_seq);
                }
            }
        }

        std::size_t live_active_entities = 0U;
        for (const auto& [eid, cursor] : merged_cursors) {
            const auto kit = merged_known.find(eid);
            const SeqNo known = (kit == merged_known.end()) ? 0ULL : kit->second;
            const auto uit = max_unsettled_seq.find(eid);
            const bool has_unsettled = (uit != max_unsettled_seq.end() && uit->second > cursor.settled_seq);
            const bool retirable = cursor.closed && !has_unsettled && cursor.settled_seq >= known;
            if (!retirable) {
                ++live_active_entities;
            }
        }
        if (live_active_entities > config_.max_active_entities) {
            return Status::Error(StatusCode::FragmentBufferFull);
        }
    }

    auto index_task = [&](const TaskRecord& task) {
        task_id_index_[task.task_id].insert(EntitySeqKey{task.entity_id, task.seq});
    };

    auto unindex_task = [&](const TaskRecord& task) {
        const auto idx_it = task_id_index_.find(task.task_id);
        if (idx_it != task_id_index_.end()) {
            idx_it->second.erase(EntitySeqKey{task.entity_id, task.seq});
            if (idx_it->second.empty()) {
                task_id_index_.erase(idx_it);
            }
        }
    };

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

    // Pass 1: absorb cursors, leases (filtering pruned assigned leases), watermarks,
    // and collect per-(entity_id, seq) permanent revokes and non-permanent candidates.
    std::map<EntitySeqKey, RevokeTombstoneRecord> incoming_permanent;
    std::map<EntitySeqKey, std::vector<NonPermanentEntry>> incoming_non_permanent;

    for (const auto& record : slab.records) {
        if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
            auto [it, inserted] = cursors_.emplace(cursor->entity_id, *cursor);
            if (!inserted) {
                it->second = merge_cursor(it->second, *cursor);
            }
            note_known_seq(cursor->entity_id, cursor->settled_seq);
        } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            if (lease->owner_node_id == kInvalidNodeId) {
                // Unassigned carrier lease always conveys known_seq_vector.
                for (const auto& entry : lease->known_seq_vector) {
                    note_known_seq(entry.entity_id, entry.known_seq);
                }
            } else if (!is_bucket_pruned(lease->bucket_id)) {
                for (const auto& entry : lease->known_seq_vector) {
                    note_known_seq(entry.entity_id, entry.known_seq);
                }
                auto [it, inserted] =
                    bucket_leases_.emplace(lease->bucket_id, merge_lease(*lease, *lease));
                if (!inserted) {
                    it->second = merge_lease(it->second, *lease);
                }
            }
        } else if (const auto* wm = std::get_if<CoalesceWatermarkRecord>(&record)) {
            absorb_watermark(*wm);
        } else if (const auto* task = std::get_if<TaskRecord>(&record)) {
            if (is_bucket_pruned(task->due_bucket)) {
                if (task->coalescing_key != 0ULL) {
                    absorb_watermark(project_watermark(*task));
                }
                continue;
            }
            ensure_cursor(task->entity_id);
            note_known_seq(task->entity_id, task->seq);
            if (task->coalescing_key != 0ULL) {
                absorb_watermark(project_watermark(*task));
            }
            const EntitySeqKey key{task->entity_id, task->seq};
            incoming_non_permanent[key].push_back(NonPermanentEntry{false, *task, {}});
        } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
            if (is_bucket_pruned(revoke->target_due_bucket)) {
                continue;
            }
            ensure_cursor(revoke->entity_id);
            note_known_seq(revoke->entity_id, revoke->target_seq);
            const EntitySeqKey key{revoke->entity_id, revoke->target_seq};
            if (is_permanent_revoke(revoke->reason)) {
                RevokeTombstoneRecord canonical = merge_permanent_revoke(*revoke, *revoke);
                auto [it, inserted] = incoming_permanent.emplace(key, canonical);
                if (!inserted) {
                    it->second = merge_permanent_revoke(it->second, canonical);
                }
            } else {
                RevokeTombstoneRecord canonical = *revoke;
                canonical.revoked_at_utc_ms = 0LL;
                incoming_non_permanent[key].push_back(NonPermanentEntry{true, {}, canonical});
            }
        }
    }

    // Pass 2a: apply incoming permanent revokes (strictly dominate non-permanent entries).
    for (const auto& [key, perm] : incoming_permanent) {
        if (key.seq <= current_settled_seq(key.entity_id)) {
            continue;
        }
        if (const auto pit = pending_tasks_.find(key); pit != pending_tasks_.end()) {
            unindex_task(pit->second);
            pending_tasks_.erase(pit);
        }
        auto [rit, inserted] = revokes_.emplace(key, perm);
        if (!inserted) {
            if (is_permanent_revoke(rit->second.reason)) {
                rit->second = merge_permanent_revoke(rit->second, perm);
            } else {
                rit->second = perm;
            }
        }
    }

    // Pass 2b: resolve incoming non-permanent candidates against existing state and Phi_WM.
    for (auto& [key, candidates] : incoming_non_permanent) {
        if (key.seq <= current_settled_seq(key.entity_id)) {
            continue;
        }
        const auto existing_rev_it = revokes_.find(key);
        if (existing_rev_it != revokes_.end() &&
            is_permanent_revoke(existing_rev_it->second.reason)) {
            continue;
        }

        if (existing_rev_it != revokes_.end()) {
            RevokeTombstoneRecord canonical = existing_rev_it->second;
            canonical.revoked_at_utc_ms = 0LL;
            candidates.push_back(NonPermanentEntry{true, {}, canonical});
        }
        const auto existing_task_it = pending_tasks_.find(key);
        if (existing_task_it != pending_tasks_.end()) {
            candidates.push_back(NonPermanentEntry{false, existing_task_it->second, {}});
        }

        NonPermanentEntry best{};
        bool has_best = false;
        for (auto& entry : candidates) {
            if (!entry.is_superseded && entry.task.coalescing_key != 0ULL) {
                const CoalesceGroupKey gkey{entry.task.entity_id, entry.task.coalescing_key};
                const auto wm_it = coalesce_watermarks_.find(gkey);
                if (wm_it != coalesce_watermarks_.end() &&
                    coalesce_watermark_precedes(project_watermark(entry.task), wm_it->second)) {
                    entry = NonPermanentEntry{true, {}, make_superseded_from_task(entry.task)};
                }
            }
            if (!has_best || non_permanent_precedes(best, entry)) {
                best = std::move(entry);
                has_best = true;
            }
        }

        if (has_best) {
            if (best.is_superseded) {
                if (existing_task_it != pending_tasks_.end()) {
                    unindex_task(existing_task_it->second);
                    pending_tasks_.erase(existing_task_it);
                }
                revokes_[key] = best.superseded;
            } else {
                if (existing_rev_it != revokes_.end()) {
                    revokes_.erase(existing_rev_it);
                }
                if (existing_task_it != pending_tasks_.end()) {
                    unindex_task(existing_task_it->second);
                    existing_task_it->second = std::move(best.task);
                    index_task(existing_task_it->second);
                } else {
                    auto [pit, ok] = pending_tasks_.emplace(key, std::move(best.task));
                    (void)ok;
                    index_task(pit->second);
                }
            }
        }
    }

    // Pass 3: sweep existing revokes and pending tasks against updated cursors and watermarks.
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
            unindex_task(task);
            it = pending_tasks_.erase(it);
            continue;
        }

        if (task.coalescing_key != 0ULL) {
            const CoalesceGroupKey gkey{task.entity_id, task.coalescing_key};
            const auto wm_it = coalesce_watermarks_.find(gkey);
            if (wm_it != coalesce_watermarks_.end() &&
                coalesce_watermark_precedes(project_watermark(task), wm_it->second)) {
                const RevokeTombstoneRecord superseded = make_superseded_from_task(task);
                unindex_task(task);
                it = pending_tasks_.erase(it);
                const auto rev_it = revokes_.find(key);
                if (rev_it == revokes_.end()) {
                    revokes_.emplace(key, superseded);
                } else if (!is_permanent_revoke(rev_it->second.reason)) {
                    NonPermanentEntry lhs{true, {}, rev_it->second};
                    NonPermanentEntry rhs{true, {}, superseded};
                    if (non_permanent_precedes(lhs, rhs)) {
                        rev_it->second = superseded;
                    }
                }
                continue;
            }
        }
        ++it;
    }

    return Status::Ok();
}

Status StateField::submit_task(const TaskRecord& task, UtcMs now_utc_ms) {
    (void)now_utc_ms;
    if (task.seq == 0ULL || task.due_bucket == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (confirmed_gc_watermark_ > 0ULL && task.due_bucket <= confirmed_gc_watermark_) {
        return Status::Error(StatusCode::BelowGcWatermark);
    }
    FieldSlab slab{};
    slab.records.emplace_back(task);
    return join_slab(slab);
}

Status StateField::submit_revoke(const RevokeTombstoneRecord& revoke) {
    if (revoke.target_seq == 0ULL || revoke.target_due_bucket == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (confirmed_gc_watermark_ > 0ULL && revoke.target_due_bucket <= confirmed_gc_watermark_) {
        return Status::Error(StatusCode::BelowGcWatermark);
    }
    FieldSlab slab{};
    slab.records.emplace_back(revoke);
    return join_slab(slab);
}

Result<EntityCursorRecord> StateField::close_entity(EntityId entity_id, UtcMs now_utc_ms) {
    const auto existing = cursors_.find(entity_id);
    if (existing == cursors_.end() && config_.max_active_entities > 0U &&
        cursors_.size() >= config_.max_active_entities) {
        return {{}, Status::Error(StatusCode::FragmentBufferFull)};
    }
    auto& cursor = cursors_[entity_id];
    cursor.entity_id = entity_id;
    cursor.closed = true;
    cursor.closed_at_utc_ms = std::max(cursor.closed_at_utc_ms, now_utc_ms);
    const UtcMs retire_target = saturating_add_i64(now_utc_ms, config_.entity_cursor_retire_ttl_ms);
    cursor.retire_after_utc_ms = std::max(cursor.retire_after_utc_ms, retire_target);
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

    const uint64_t width = static_cast<uint64_t>(config_.bucket_width_ms);
    const uint64_t max_bucket_for_utc =
        static_cast<uint64_t>(std::numeric_limits<UtcMs>::max()) / width;

    for (const auto& [key, task] : pending_tasks_) {
        if (!can_settle_execution(key.entity_id, key.seq)) {
            continue;
        }
        // 1-based bucket b spans [(b-1)*w, b*w), so bucket_end_utc_ms = b * w.
        // For any legacy manually-supplied due_bucket == 0, bucket_end_utc_ms = 0.
        if (task.due_bucket > max_bucket_for_utc) {
            continue;
        }
        const UtcMs bucket_end_utc_ms = static_cast<UtcMs>(task.due_bucket * width);
        if (config_.clock_skew_seal_ms > 0LL &&
            bucket_end_utc_ms > std::numeric_limits<UtcMs>::max() - config_.clock_skew_seal_ms) {
            continue;
        }
        const UtcMs seal_ready_utc_ms =
            saturating_add_i64(bucket_end_utc_ms, config_.clock_skew_seal_ms);
        if (now_utc_ms < seal_ready_utc_ms) {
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

    const auto existing = cursors_.find(entity_id);
    const SeqNo current_settled = (existing == cursors_.end()) ? 0ULL : existing->second.settled_seq;
    if (seq > current_settled + 1ULL) {
        EntityCursorRecord snapshot =
            (existing == cursors_.end()) ? EntityCursorRecord{entity_id, 0ULL, false, 0LL, 0LL}
                                         : existing->second;
        return {snapshot, Status::Error(StatusCode::PredecessorUnsettled)};
    }

    if (existing == cursors_.end() && config_.max_active_entities > 0U &&
        cursors_.size() >= config_.max_active_entities) {
        return {{}, Status::Error(StatusCode::FragmentBufferFull)};
    }

    auto& cursor = cursors_[entity_id];
    cursor.entity_id = entity_id;

    if (seq == cursor.settled_seq + 1ULL) {
        cursor.settled_seq = seq;
    }
    auto [kit, inserted] = known_seq_.emplace(entity_id, seq);
    if (!inserted && seq > kit->second) {
        kit->second = seq;
    }

    const EntitySeqKey key{entity_id, seq};
    if (const auto pit = pending_tasks_.find(key); pit != pending_tasks_.end()) {
        const auto idx_it = task_id_index_.find(pit->second.task_id);
        if (idx_it != task_id_index_.end()) {
            idx_it->second.erase(key);
            if (idx_it->second.empty()) {
                task_id_index_.erase(idx_it);
            }
        }
        pending_tasks_.erase(pit);
    }
    revokes_.erase(key);

    return {cursor, Status::Ok()};
}

std::size_t StateField::prune_settled_buckets(BucketId sink_confirmed_gc_watermark,
                                              UtcMs now_utc_ms) {
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);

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
        if (it->first <= confirmed_gc_watermark_ &&
            unsettled_buckets.find(it->first) == unsettled_buckets.end()) {
            it = bucket_leases_.erase(it);
            ++pruned;
        } else {
            ++it;
        }
    }

    std::unordered_map<EntityId, SeqNo> retired_settled;
    for (auto it = cursors_.begin(); it != cursors_.end();) {
        const EntityId eid = it->first;
        const EntityCursorRecord& cursor = it->second;
        const auto kit = known_seq_.find(eid);
        const SeqNo known = (kit == known_seq_.end()) ? 0ULL : kit->second;
        if (cursor.closed && now_utc_ms >= cursor.retire_after_utc_ms &&
            unsettled_entities.find(eid) == unsettled_entities.end() &&
            cursor.settled_seq >= known) {
            retired_settled.emplace(eid, cursor.settled_seq);
            it = cursors_.erase(it);
            ++pruned;
        } else {
            ++it;
        }
    }

    if (!retired_settled.empty()) {
        for (const auto& [eid, settled] : retired_settled) {
            (void)settled;
            known_seq_.erase(eid);
        }
        for (auto it = coalesce_watermarks_.begin(); it != coalesce_watermarks_.end();) {
            if (retired_settled.find(it->first.entity_id) != retired_settled.end()) {
                it = coalesce_watermarks_.erase(it);
                ++pruned;
            } else {
                ++it;
            }
        }
        // Scrub retired entities from surviving leases so subsequent snapshots/handoffs
        // cannot resurrect retired known_seq_ entries.
        for (auto& [bucket_id, lease] : bucket_leases_) {
            (void)bucket_id;
            auto& vec = lease.known_seq_vector;
            const std::size_t old_size = vec.size();
            vec.erase(std::remove_if(vec.begin(), vec.end(),
                                     [&](const EntityKnownSeq& entry) {
                                         const auto rit = retired_settled.find(entry.entity_id);
                                         return rit != retired_settled.end() &&
                                                entry.known_seq <= rit->second;
                                     }),
                      vec.end());
            if (vec.size() < old_size) {
                pruned += (old_size - vec.size());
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

    std::unordered_map<EntityId, SeqNo> emitted_known;
    auto note_emitted = [&](EntityId eid, SeqNo seq) {
        auto [it, inserted] = emitted_known.emplace(eid, seq);
        if (!inserted && seq > it->second) {
            it->second = seq;
        }
    };

    for (auto& task : unsettled_tasks()) {
        if (in_range(task.due_bucket)) {
            track_bucket(task.due_bucket);
            note_emitted(task.entity_id, task.seq);
            slab.records.emplace_back(std::move(task));
        }
    }
    for (const auto& revoke : unsettled_revokes()) {
        if (in_range(revoke.target_due_bucket)) {
            track_bucket(revoke.target_due_bucket);
            note_emitted(revoke.entity_id, revoke.target_seq);
            slab.records.emplace_back(revoke);
        }
    }
    for (const auto& cursor : active_cursors()) {
        note_emitted(cursor.entity_id, cursor.settled_seq);
        slab.records.emplace_back(cursor);
    }
    for (auto& lease : all_bucket_leases()) {
        if (in_range(lease.bucket_id)) {
            if (lease.owner_node_id != kInvalidNodeId) {
                track_bucket(lease.bucket_id);
            }
            for (const auto& entry : lease.known_seq_vector) {
                note_emitted(entry.entity_id, entry.known_seq);
            }
            slab.records.emplace_back(std::move(lease));
        }
    }
    for (const auto& wm : active_coalesce_watermarks()) {
        note_emitted(wm.entity_id, wm.max_seq);
        slab.records.emplace_back(wm);
    }

    // Preserve standalone known_seq_ entries via an unassigned carrier lease without
    // polluting min_due_bucket / max_due_bucket.
    std::vector<EntityKnownSeq> missing_known;
    for (const auto& entry : known_seq_vector()) {
        const auto it = emitted_known.find(entry.entity_id);
        const SeqNo already = (it == emitted_known.end()) ? 0ULL : it->second;
        if (entry.known_seq > already) {
            missing_known.push_back(entry);
        }
    }
    if (!missing_known.empty()) {
        OwnershipLeaseRecord carrier{};
        carrier.bucket_id = 0ULL;
        carrier.owner_node_id = kInvalidNodeId;
        carrier.epoch_gen = 0ULL;
        carrier.known_seq_vector = std::move(missing_known);
        slab.records.emplace_back(std::move(carrier));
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
        return 1ULL;
    }
    const uint64_t q =
        static_cast<uint64_t>(utc_ms) / static_cast<uint64_t>(config_.bucket_width_ms);
    return (q == std::numeric_limits<BucketId>::max()) ? q : (q + 1ULL);
}

BucketId StateField::confirmed_gc_watermark() const noexcept {
    return confirmed_gc_watermark_;
}

void StateField::set_confirmed_gc_watermark(BucketId sink_confirmed_gc_watermark) noexcept {
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);
}

void StateField::enforce_gc_watermark(BucketId sink_confirmed_gc_watermark) {
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);
    if (confirmed_gc_watermark_ == 0ULL) {
        return;
    }
    for (auto it = pending_tasks_.begin(); it != pending_tasks_.end();) {
        if (it->second.due_bucket <= confirmed_gc_watermark_) {
            const auto idx_it = task_id_index_.find(it->second.task_id);
            if (idx_it != task_id_index_.end()) {
                idx_it->second.erase(it->first);
                if (idx_it->second.empty()) {
                    task_id_index_.erase(idx_it);
                }
            }
            it = pending_tasks_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = revokes_.begin(); it != revokes_.end();) {
        if (it->second.target_due_bucket <= confirmed_gc_watermark_) {
            it = revokes_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = bucket_leases_.begin(); it != bucket_leases_.end();) {
        if (it->first <= confirmed_gc_watermark_) {
            it = bucket_leases_.erase(it);
        } else {
            ++it;
        }
    }
}

std::vector<EntitySeqKey> StateField::lookup_task_id(TaskId task_id) const {
    std::vector<EntitySeqKey> out;
    const auto it = task_id_index_.find(task_id);
    if (it == task_id_index_.end()) {
        return out;
    }
    out.reserve(it->second.size());
    for (const auto& key : it->second) {
        out.push_back(key);
    }
    std::sort(out.begin(), out.end());
    return out;
}

}  // namespace field_engine
