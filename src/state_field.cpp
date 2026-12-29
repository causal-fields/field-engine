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
        task.due_bucket,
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
    return join_slab_impl(slab, false);
}

Status StateField::join_slab_for_recovery(const FieldSlab& slab) {
    return join_slab_impl(slab, true);
}

Status StateField::finish_recovery_replay(UtcMs now_utc_ms) {
    if (now_utc_ms > 0LL) {
        (void)prune_settled_buckets(confirmed_gc_watermark_, now_utc_ms);
    } else if (confirmed_gc_watermark_ > 0ULL) {
        enforce_gc_watermark(confirmed_gc_watermark_);
    } else {
        for (auto it = carrier_known_seq_.begin(); it != carrier_known_seq_.end();) {
            if (!is_active_entity(it->first)) {
                it = carrier_known_seq_.erase(it);
            } else {
                ++it;
            }
        }
    }
    if (config_.max_active_entities > 0U &&
        count_distinct_active_entities() > config_.max_active_entities) {
        return Status::Error(StatusCode::FragmentBufferFull);
    }
    return Status::Ok();
}

Status StateField::join_slab_impl(const FieldSlab& slab, bool defer_capacity_check) {
    const BucketId W = confirmed_gc_watermark_;
    auto is_bucket_pruned = [&](BucketId bucket) noexcept -> bool {
        return W > 0ULL && bucket <= W;
    };
    auto is_watermark_annihilated = [&](const CoalesceWatermarkRecord& wm) noexcept -> bool {
        return W > 0ULL && wm.witness_due_bucket <= W;
    };

    // Phase 1: Validate all records BEFORE mutating any state.
    for (const auto& record : slab.records) {
        if (const auto* task = std::get_if<TaskRecord>(&record)) {
            if (task->seq == 0ULL || task->due_bucket == 0ULL) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
            if (revoke->target_seq == 0ULL || revoke->target_due_bucket == 0ULL) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            if (!validate_lease_record(*lease)) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        } else if (const auto* wm = std::get_if<CoalesceWatermarkRecord>(&record)) {
            if (wm->coalescing_key == 0ULL || wm->max_seq == 0ULL) {
                return Status::Error(StatusCode::InvalidArgument);
            }
        }
    }

    // Phase 2: Capacity check (distinct active entities across cursors + unsettled steps).
    if (!defer_capacity_check && config_.max_active_entities > 0U) {
        std::unordered_map<EntityId, SeqNo> incoming_settled;
        for (const auto& record : slab.records) {
            if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
                if (is_trivial_cursor(*cursor)) {
                    continue;
                }
                auto [it, ins] = incoming_settled.emplace(cursor->entity_id, cursor->settled_seq);
                if (!ins && cursor->settled_seq > it->second) {
                    it->second = cursor->settled_seq;
                }
            }
        }
        auto post_settled = [&](EntityId eid) noexcept -> SeqNo {
            SeqNo s = effective_settled_seq(eid);
            if (const auto it = incoming_settled.find(eid); it != incoming_settled.end()) {
                s = std::max(s, it->second);
            }
            return s;
        };

        std::unordered_set<EntityId> added_entities;
        auto note_entity = [&](EntityId eid) {
            if (!is_active_entity(eid)) {
                added_entities.insert(eid);
            }
        };
        for (const auto& record : slab.records) {
            if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
                if (!is_trivial_cursor(*cursor)) {
                    note_entity(cursor->entity_id);
                }
            } else if (const auto* task = std::get_if<TaskRecord>(&record)) {
                if (!is_bucket_pruned(task->due_bucket) && task->seq > post_settled(task->entity_id)) {
                    note_entity(task->entity_id);
                }
            } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
                if (!is_bucket_pruned(revoke->target_due_bucket) &&
                    revoke->target_seq > post_settled(revoke->entity_id)) {
                    note_entity(revoke->entity_id);
                }
            }
        }

        if (count_distinct_active_entities() + added_entities.size() >
            config_.max_active_entities) {
            return Status::Error(StatusCode::FragmentBufferFull);
        }
    }

    // Phase 3a: Absorb entity cursors, bucket/carrier leases, and coalesce watermarks.
    for (const auto& record : slab.records) {
        if (const auto* cursor = std::get_if<EntityCursorRecord>(&record)) {
            const auto existing = cursors_.find(cursor->entity_id);
            if (existing == cursors_.end() && is_trivial_cursor(*cursor)) {
                continue;
            }
            EntityCursorRecord merged =
                (existing == cursors_.end()) ? *cursor : merge_cursor(existing->second, *cursor);
            cursors_[cursor->entity_id] = merged;
            if (merged.settled_seq > 0ULL) {
                if (const auto sit = active_steps_by_entity_.find(cursor->entity_id);
                    sit != active_steps_by_entity_.end()) {
                    std::vector<SeqNo> settled_steps;
                    for (const SeqNo s : sit->second) {
                        if (s <= merged.settled_seq) {
                            settled_steps.push_back(s);
                        }
                    }
                    for (const SeqNo s : settled_steps) {
                        erase_step_all_buckets(cursor->entity_id, s);
                    }
                }
            }
        } else if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            if (lease->owner_node_id != kInvalidNodeId && !is_bucket_pruned(lease->bucket_id)) {
                const auto it = bucket_leases_.find(lease->bucket_id);
                if (it == bucket_leases_.end()) {
                    bucket_leases_.emplace(lease->bucket_id, merge_lease(*lease, *lease));
                } else {
                    it->second = merge_lease(it->second, *lease);
                }
            }
        } else if (const auto* wm = std::get_if<CoalesceWatermarkRecord>(&record)) {
            if (!is_watermark_annihilated(*wm)) {
                insert_coalesce_watermark(*wm);
            }
        }
    }

    // Phase 3b: Absorb tasks and revokes in 3D StepBucketKey coordinates.
    // Zero eager task-to-revoke mutation: coalesce dominance is evaluated lazily at read time.
    for (const auto& record : slab.records) {
        if (const auto* task = std::get_if<TaskRecord>(&record)) {
            if (is_bucket_pruned(task->due_bucket)) {
                continue;
            }
            if (task->coalescing_key != 0ULL) {
                insert_coalesce_watermark(project_watermark(*task));
            }
            if (task->seq <= effective_settled_seq(task->entity_id)) {
                continue;
            }

            const StepBucketKey key{task->entity_id, task->seq, task->due_bucket};
            if (const auto rit = revokes_.find(key); rit != revokes_.end()) {
                if (is_permanent_revoke(rit->second.reason)) {
                    continue;
                }
                if (non_permanent_precedes(NonPermanentEntryView{nullptr, &rit->second},
                                           NonPermanentEntryView{task, nullptr})) {
                    erase_revoke(key);
                    insert_pending_task(key, *task);
                }
            } else if (const auto tit = pending_tasks_.find(key); tit != pending_tasks_.end()) {
                if (non_permanent_precedes(NonPermanentEntryView{&tit->second, nullptr},
                                           NonPermanentEntryView{task, nullptr})) {
                    insert_pending_task(key, *task);
                }
            } else {
                insert_pending_task(key, *task);
            }
        } else if (const auto* revoke = std::get_if<RevokeTombstoneRecord>(&record)) {
            if (is_bucket_pruned(revoke->target_due_bucket)) {
                continue;
            }
            if (revoke->target_seq <= effective_settled_seq(revoke->entity_id)) {
                continue;
            }

            const StepBucketKey key{revoke->entity_id, revoke->target_seq,
                                    revoke->target_due_bucket};
            if (is_permanent_revoke(revoke->reason)) {
                RevokeTombstoneRecord norm = normalize_permanent_revoke(*revoke);
                erase_pending_task(key);
                if (const auto rit = revokes_.find(key);
                    rit != revokes_.end() && is_permanent_revoke(rit->second.reason)) {
                    norm = merge_permanent_revoke(rit->second, norm);
                }
                insert_revoke(key, norm);
            } else {
                const RevokeTombstoneRecord norm = normalize_superseded_revoke(*revoke);
                if (const auto rit = revokes_.find(key); rit != revokes_.end()) {
                    if (is_permanent_revoke(rit->second.reason)) {
                        continue;
                    }
                    if (non_permanent_precedes(NonPermanentEntryView{nullptr, &rit->second},
                                               NonPermanentEntryView{nullptr, &norm})) {
                        insert_revoke(key, norm);
                    }
                } else if (const auto tit = pending_tasks_.find(key); tit != pending_tasks_.end()) {
                    if (non_permanent_precedes(NonPermanentEntryView{&tit->second, nullptr},
                                               NonPermanentEntryView{nullptr, &norm})) {
                        erase_pending_task(key);
                        insert_revoke(key, norm);
                    }
                } else {
                    insert_revoke(key, norm);
                }
            }
        }
    }

    // Phase 3c: Absorb unassigned known_seq carriers strictly for entities that have an
    // active cursor or surviving unpruned step (during multi-chunk recovery replay,
    // finish_recovery_replay sweeps orphans once all chunks are joined).
    for (const auto& record : slab.records) {
        if (const auto* lease = std::get_if<OwnershipLeaseRecord>(&record)) {
            if (lease->owner_node_id != kInvalidNodeId) {
                continue;
            }
            for (const auto& entry : lease->known_seq_vector) {
                if (entry.known_seq == 0ULL) {
                    continue;
                }
                if (!defer_capacity_check && !is_active_entity(entry.entity_id)) {
                    continue;
                }
                auto [it, ins] = carrier_known_seq_.emplace(entry.entity_id, entry.known_seq);
                if (!ins && entry.known_seq > it->second) {
                    it->second = entry.known_seq;
                }
            }
        }
    }

    return Status::Ok();
}

Status StateField::submit_task(const TaskRecord& task, UtcMs now_utc_ms) {
    if (task.seq == 0ULL || task.due_bucket == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (confirmed_gc_watermark_ > 0ULL && task.due_bucket <= confirmed_gc_watermark_) {
        return Status::Error(StatusCode::BelowGcWatermark);
    }
    const BucketId now_sealed = sealed_bucket_for_utc_ms(now_utc_ms);
    if (now_sealed > local_write_seal_bucket_) {
        local_write_seal_bucket_ = now_sealed;
    }
    if (task.due_bucket <= local_write_seal_bucket_ ||
        is_bucket_sealed(task.due_bucket, now_utc_ms)) {
        return Status::Error(StatusCode::BucketAlreadySealed);
    }
    // Immutable Step Contract: each (entity_id, seq) binds to one immutable
    // (due_bucket, coalescing_key); rescheduling/re-keying advances to a new seq.
    if (has_step_conflict_in_other_bucket(task.entity_id, task.seq, task.due_bucket) ||
        has_step_coalescing_key_conflict(task.entity_id, task.seq, task.coalescing_key)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    FieldSlab slab{};
    slab.records.emplace_back(task);
    return join_slab(slab);
}

Status StateField::submit_revoke(const RevokeTombstoneRecord& revoke,
                                 std::optional<UtcMs> now_utc_ms) {
    if (revoke.target_seq == 0ULL || revoke.target_due_bucket == 0ULL) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    if (confirmed_gc_watermark_ > 0ULL && revoke.target_due_bucket <= confirmed_gc_watermark_) {
        return Status::Error(StatusCode::BelowGcWatermark);
    }
    const std::optional<UtcMs> effective_now =
        now_utc_ms.has_value()
            ? now_utc_ms
            : (revoke.revoked_at_utc_ms > 0LL ? std::optional<UtcMs>{revoke.revoked_at_utc_ms}
                                              : std::nullopt);
    if (effective_now.has_value()) {
        advance_local_write_seal_bucket(sealed_bucket_for_utc_ms(*effective_now));
    }
    const StepBucketKey key{revoke.entity_id, revoke.target_seq, revoke.target_due_bucket};
    const auto target_task_it = pending_tasks_.find(key);
    const auto target_rev_it = revokes_.find(key);
    const bool target_holds_permanent_revoke =
        (target_rev_it != revokes_.end()) && is_permanent_revoke(target_rev_it->second.reason);
    const auto winner = undominated_non_permanent_winner(revoke.entity_id, revoke.target_seq);
    const bool target_holds_live_winner =
        winner.has_value() && !winner->is_superseded() && winner->task != nullptr &&
        winner->task->due_bucket == revoke.target_due_bucket &&
        !is_lazily_superseded_by_watermark(*winner->task);
    const bool target_holds_undominated_winner =
        winner.has_value() &&
        ((!winner->is_superseded() && winner->task != nullptr &&
          winner->task->due_bucket == revoke.target_due_bucket) ||
         (winner->is_superseded() && winner->superseded != nullptr &&
          winner->superseded->target_due_bucket == revoke.target_due_bucket));
    if (has_step_conflict_in_other_bucket(revoke.entity_id, revoke.target_seq,
                                          revoke.target_due_bucket,
                                          target_holds_live_winner ||
                                              target_holds_permanent_revoke)) {
        return Status::Error(StatusCode::InvalidArgument);
    }
    const bool already_tracked =
        (target_task_it != pending_tasks_.end()) || (target_rev_it != revokes_.end());
    // Never upgrade a dominated non-permanent entry (or an empty bucket shadowed by a same-seq
    // watermark for an unseen bucket) into a permanent revoke that would falsely cancel the winner.
    if (!target_holds_permanent_revoke) {
        if (already_tracked && !target_holds_undominated_winner) {
            return Status::Error(StatusCode::InvalidArgument);
        }
        const SeqNo settled = effective_settled_seq(revoke.entity_id);
        if (!already_tracked && revoke.target_seq > settled &&
            has_same_seq_watermark(revoke.entity_id, revoke.target_seq)) {
            return Status::Error(StatusCode::InvalidArgument);
        }
    }
    if (!already_tracked) {
        const bool sealed_by_local = (revoke.target_due_bucket <= local_write_seal_bucket_);
        const bool sealed_by_now =
            effective_now.has_value() &&
            is_bucket_sealed(revoke.target_due_bucket, *effective_now);
        if (sealed_by_local || sealed_by_now) {
            return Status::Error(StatusCode::BucketAlreadySealed);
        }
    }
    FieldSlab slab{};
    slab.records.emplace_back(revoke);
    return join_slab(slab);
}

Result<EntityCursorRecord> StateField::close_entity(EntityId entity_id, UtcMs now_utc_ms) {
    if (!is_active_entity(entity_id) && config_.max_active_entities > 0U &&
        count_distinct_active_entities() >= config_.max_active_entities) {
        return {{}, Status::Error(StatusCode::FragmentBufferFull)};
    }
    const auto existing = cursors_.find(entity_id);
    EntityCursorRecord cur = (existing != cursors_.end())
                                 ? existing->second
                                 : EntityCursorRecord{entity_id, 0ULL, false, 0LL, 0LL};
    cur.entity_id = entity_id;
    cur.closed = true;
    cur.closed_at_utc_ms = std::max(cur.closed_at_utc_ms, now_utc_ms);
    const UtcMs retire_target = saturating_add_i64(now_utc_ms, config_.entity_cursor_retire_ttl_ms);
    cur.retire_after_utc_ms = std::max(cur.retire_after_utc_ms, retire_target);
    cursors_[entity_id] = cur;
    return {cur, Status::Ok()};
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
    return collect_due_tasks_filtered(now_utc_ms, max_items, {}, std::optional<EntityId>{});
}

std::vector<TaskRecord> StateField::collect_due_tasks_filtered(
    UtcMs now_utc_ms,
    std::size_t max_items,
    const std::function<bool(const TaskRecord&)>& accept,
    EntityId rotate_after_entity) const {
    const std::optional<EntityId> cursor =
        (rotate_after_entity > 0ULL) ? std::optional<EntityId>{rotate_after_entity} : std::nullopt;
    return collect_due_tasks_filtered(now_utc_ms, max_items, accept, cursor);
}

std::vector<TaskRecord> StateField::collect_due_tasks_filtered(
    UtcMs now_utc_ms,
    std::size_t max_items,
    const std::function<bool(const TaskRecord&)>& accept,
    std::optional<EntityId> rotate_after_entity) const {
    std::vector<TaskRecord> due;
    if (max_items == 0U || config_.bucket_width_ms <= 0LL) {
        return due;
    }

    for (const auto& [step, buckets] : task_buckets_by_step_) {
        (void)buckets;
        if (!can_settle_execution(step.entity_id, step.seq)) {
            continue;
        }
        const auto winner = undominated_non_permanent_winner(step.entity_id, step.seq);
        if (!winner.has_value() || winner->is_superseded() || winner->task == nullptr) {
            continue;
        }
        if (is_lazily_superseded_by_watermark(*winner->task)) {
            continue;
        }
        if (!is_bucket_sealed(winner->task->due_bucket, now_utc_ms)) {
            continue;
        }
        if (accept && !accept(*winner->task)) {
            continue;
        }
        due.push_back(*winner->task);
    }

    if (rotate_after_entity.has_value()) {
        const EntityId pivot = *rotate_after_entity;
        std::sort(due.begin(), due.end(),
                  [pivot](const TaskRecord& lhs, const TaskRecord& rhs) {
                      const bool lhs_wrap = (lhs.entity_id <= pivot);
                      const bool rhs_wrap = (rhs.entity_id <= pivot);
                      return std::tie(lhs_wrap, lhs.entity_id, lhs.due_bucket, lhs.seq,
                                      lhs.task_id) <
                             std::tie(rhs_wrap, rhs.entity_id, rhs.due_bucket, rhs.seq,
                                      rhs.task_id);
                  });
    } else {
        std::sort(due.begin(), due.end(), [](const TaskRecord& lhs, const TaskRecord& rhs) {
            return std::tie(lhs.due_bucket, lhs.entity_id, lhs.seq, lhs.task_id) <
                   std::tie(rhs.due_bucket, rhs.entity_id, rhs.seq, rhs.task_id);
        });
    }
    if (due.size() > max_items) {
        due.resize(max_items);
    }
    return due;
}

std::vector<RevokeTombstoneRecord> StateField::collect_settleable_revokes(
    UtcMs now_utc_ms,
    std::size_t max_items) const {
    return collect_settleable_revokes_filtered(now_utc_ms, max_items, {},
                                               std::optional<EntityId>{});
}

std::vector<RevokeTombstoneRecord> StateField::collect_settleable_revokes_filtered(
    UtcMs now_utc_ms,
    std::size_t max_items,
    const std::function<bool(const RevokeTombstoneRecord&)>& accept,
    EntityId rotate_after_entity) const {
    const std::optional<EntityId> cursor =
        (rotate_after_entity > 0ULL) ? std::optional<EntityId>{rotate_after_entity} : std::nullopt;
    return collect_settleable_revokes_filtered(now_utc_ms, max_items, accept, cursor);
}

std::vector<RevokeTombstoneRecord> StateField::collect_settleable_revokes_filtered(
    UtcMs now_utc_ms,
    std::size_t max_items,
    const std::function<bool(const RevokeTombstoneRecord&)>& accept,
    std::optional<EntityId> rotate_after_entity) const {
    std::vector<RevokeTombstoneRecord> ready;
    if (max_items == 0U) {
        return ready;
    }

    // 1. Explicit revokes (permanent cancels gated by seal, and explicit SupersededByCoalesce
    //    revokes gated by active cross-seq watermark witness or seal — Rule L3).
    for (const auto& [step, buckets] : revoke_buckets_by_step_) {
        if (!can_settle_revocation(step.entity_id, step.seq)) {
            continue;
        }
        if (has_permanent_revoke_for_step(step.entity_id, step.seq)) {
            const RevokeTombstoneRecord* best_perm = nullptr;
            for (const BucketId b : buckets) {
                const auto rit = revokes_.find(StepBucketKey{step.entity_id, step.seq, b});
                if (rit == revokes_.end() || !is_permanent_revoke(rit->second.reason)) {
                    continue;
                }
                if (!is_bucket_sealed(rit->second.target_due_bucket, now_utc_ms)) {
                    continue;
                }
                if (accept && !accept(rit->second)) {
                    continue;
                }
                if (best_perm == nullptr ||
                    std::tie(rit->second.target_due_bucket, rit->second.target_task_id) <
                        std::tie(best_perm->target_due_bucket, best_perm->target_task_id)) {
                    best_perm = &rit->second;
                }
            }
            if (best_perm != nullptr) {
                ready.push_back(*best_perm);
            }
            continue;
        }

        const auto winner = undominated_non_permanent_winner(step.entity_id, step.seq);
        if (!winner.has_value() || !winner->is_superseded() || winner->superseded == nullptr) {
            continue;
        }
        const RevokeTombstoneRecord& revoke = *winner->superseded;
        if (!has_coalesce_watermark_witness(revoke) &&
            !is_bucket_sealed(revoke.target_due_bucket, now_utc_ms)) {
            continue;
        }
        if (accept && !accept(revoke)) {
            continue;
        }
        ready.push_back(revoke);
    }

    // 2. Lazily superseded pending tasks (Rule L2): emitted pre-seal because an active
    //    cross-seq coalesce watermark witness exists for the task's coalescing_key.
    for (const auto& [step, buckets] : task_buckets_by_step_) {
        (void)buckets;
        if (!can_settle_revocation(step.entity_id, step.seq)) {
            continue;
        }
        if (has_permanent_revoke_for_step(step.entity_id, step.seq)) {
            continue;
        }
        const auto winner = undominated_non_permanent_winner(step.entity_id, step.seq);
        if (!winner.has_value() || winner->is_superseded() || winner->task == nullptr) {
            continue;
        }
        if (!is_lazily_superseded_by_watermark(*winner->task)) {
            continue;
        }
        const RevokeTombstoneRecord lazy_rev = make_superseded_from_task(*winner->task);
        if (accept && !accept(lazy_rev)) {
            continue;
        }
        ready.push_back(lazy_rev);
    }

    if (rotate_after_entity.has_value()) {
        const EntityId pivot = *rotate_after_entity;
        std::sort(ready.begin(), ready.end(),
                  [pivot](const RevokeTombstoneRecord& lhs,
                          const RevokeTombstoneRecord& rhs) {
                      const bool lhs_wrap = (lhs.entity_id <= pivot);
                      const bool rhs_wrap = (rhs.entity_id <= pivot);
                      return std::tie(lhs_wrap, lhs.entity_id, lhs.target_due_bucket,
                                      lhs.target_seq, lhs.target_task_id) <
                             std::tie(rhs_wrap, rhs.entity_id, rhs.target_due_bucket,
                                      rhs.target_seq, rhs.target_task_id);
                  });
    } else {
        std::sort(ready.begin(), ready.end(),
                  [](const RevokeTombstoneRecord& lhs, const RevokeTombstoneRecord& rhs) {
                      return std::tie(lhs.target_due_bucket, lhs.entity_id, lhs.target_seq,
                                      lhs.target_task_id) <
                             std::tie(rhs.target_due_bucket, rhs.entity_id, rhs.target_seq,
                                      rhs.target_task_id);
                  });
    }
    if (ready.size() > max_items) {
        ready.resize(max_items);
    }
    return ready;
}

bool StateField::can_settle_execution(EntityId entity_id, SeqNo seq) const noexcept {
    if (seq == 0ULL) {
        return false;
    }
    const SeqNo settled = effective_settled_seq(entity_id);
    if (settled != seq - 1ULL) {
        return false;
    }
    if (has_permanent_revoke_for_step(entity_id, seq)) {
        return false;
    }
    const auto winner = undominated_non_permanent_winner(entity_id, seq);
    return winner.has_value() && !winner->is_superseded() && winner->task != nullptr &&
           !is_lazily_superseded_by_watermark(*winner->task);
}

bool StateField::can_settle_revocation(EntityId entity_id, SeqNo seq) const noexcept {
    if (seq == 0ULL) {
        return false;
    }
    const SeqNo settled = effective_settled_seq(entity_id);
    if (settled != seq - 1ULL) {
        return false;
    }
    if (has_permanent_revoke_for_step(entity_id, seq)) {
        return true;
    }
    const auto winner = undominated_non_permanent_winner(entity_id, seq);
    if (!winner.has_value()) {
        return false;
    }
    if (winner->is_superseded()) {
        return true;
    }
    return winner->task != nullptr && is_lazily_superseded_by_watermark(*winner->task);
}

bool StateField::has_viable_settlement_path(EntityId entity_id, SeqNo seq) const noexcept {
    if (seq == 0ULL) {
        return false;
    }
    return has_permanent_revoke_for_step(entity_id, seq) ||
           undominated_non_permanent_winner(entity_id, seq).has_value();
}

bool StateField::has_surviving_settlement_winner_above(EntityId entity_id,
                                                       SeqNo seq,
                                                       BucketId gc_watermark) const noexcept {
    if (seq == 0ULL) {
        return false;
    }
    if (has_permanent_revoke_for_step(entity_id, seq)) {
        const auto rit = revoke_buckets_by_step_.find(EntitySeqKey{entity_id, seq});
        if (rit == revoke_buckets_by_step_.end()) {
            return false;
        }
        for (const BucketId b : rit->second) {
            if (b <= gc_watermark) {
                continue;
            }
            const auto it = revokes_.find(StepBucketKey{entity_id, seq, b});
            if (it != revokes_.end() && is_permanent_revoke(it->second.reason)) {
                return true;
            }
        }
        return false;
    }
    const auto winner = undominated_non_permanent_winner(entity_id, seq);
    if (!winner.has_value()) {
        return false;
    }
    const BucketId win_bucket =
        winner->is_superseded() ? winner->superseded->target_due_bucket : winner->task->due_bucket;
    return win_bucket > gc_watermark;
}

Result<EntityCursorRecord> StateField::record_settlement(EntityId entity_id,
                                                         SeqNo seq,
                                                         UtcMs now_utc_ms) {
    (void)now_utc_ms;
    if (seq == 0ULL) {
        return {{}, Status::Error(StatusCode::InvalidArgument)};
    }

    const auto existing = cursors_.find(entity_id);
    const EntityCursorRecord current_cur =
        (existing != cursors_.end())
            ? existing->second
            : EntityCursorRecord{entity_id, 0ULL, false, 0LL, 0LL};
    if (seq > current_cur.settled_seq + 1ULL) {
        return {current_cur, Status::Error(StatusCode::PredecessorUnsettled)};
    }

    if (!is_active_entity(entity_id) && config_.max_active_entities > 0U &&
        count_distinct_active_entities() >= config_.max_active_entities) {
        return {{}, Status::Error(StatusCode::FragmentBufferFull)};
    }

    EntityCursorRecord updated = current_cur;
    updated.entity_id = entity_id;
    if (seq == updated.settled_seq + 1ULL) {
        updated.settled_seq = seq;
    }
    cursors_[entity_id] = updated;
    erase_step_all_buckets(entity_id, seq);
    return {updated, Status::Ok()};
}

std::size_t StateField::prune_settled_buckets(BucketId sink_confirmed_gc_watermark,
                                              UtcMs now_utc_ms) {
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);
    const BucketId W = confirmed_gc_watermark_;

    std::size_t pruned = 0U;

    std::unordered_set<BucketId> unsettled_buckets;
    for (const auto& [key, task] : pending_tasks_) {
        (void)key;
        unsettled_buckets.insert(task.due_bucket);
    }
    for (const auto& [key, revoke] : revokes_) {
        (void)key;
        unsettled_buckets.insert(revoke.target_due_bucket);
    }

    for (auto it = bucket_leases_.begin(); it != bucket_leases_.end();) {
        if (it->first <= W && unsettled_buckets.find(it->first) == unsettled_buckets.end()) {
            it = bucket_leases_.erase(it);
            ++pruned;
        } else {
            ++it;
        }
    }

    // Bucket-scoped coalesce watermarks prune strictly by witness_due_bucket <= W,
    // independent of entity cursor retirement grace.
    if (W > 0ULL) {
        for (auto it = coalesce_watermarks_.begin(); it != coalesce_watermarks_.end();) {
            const EntityId eid = it->first.entity_id;
            const CoalescingKey ckey = it->first.coalescing_key;
            auto& by_bucket = it->second;
            for (auto bit = by_bucket.begin(); bit != by_bucket.end();) {
                if (bit->first <= W) {
                    bit = by_bucket.erase(bit);
                    ++pruned;
                } else {
                    ++bit;
                }
            }
            if (by_bucket.empty()) {
                it = coalesce_watermarks_.erase(it);
                erase_coalesce_watermark_key(eid, ckey);
            } else {
                ++it;
            }
        }
    }

    // Entity-scoped cursors retire strictly after close + retire_after_utc_ms grace elapsed
    // with no remaining unsettled steps and settled_seq >= known_seq.
    const auto known_map = derive_known_seq_map();
    for (auto it = cursors_.begin(); it != cursors_.end();) {
        const EntityId eid = it->first;
        const EntityCursorRecord& cur = it->second;
        const bool has_unsettled =
            (active_steps_by_entity_.find(eid) != active_steps_by_entity_.end());
        const auto kit = known_map.find(eid);
        const SeqNo known = (kit == known_map.end()) ? 0ULL : kit->second;
        if (cur.closed && now_utc_ms >= cur.retire_after_utc_ms && !has_unsettled &&
            cur.settled_seq >= known) {
            it = cursors_.erase(it);
            carrier_known_seq_.erase(eid);
            ++pruned;
        } else {
            ++it;
        }
    }

    for (auto it = carrier_known_seq_.begin(); it != carrier_known_seq_.end();) {
        if (!is_active_entity(it->first)) {
            it = carrier_known_seq_.erase(it);
        } else {
            ++it;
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
        return std::tie(lhs.entity_id, lhs.seq, lhs.due_bucket, lhs.task_id) <
               std::tie(rhs.entity_id, rhs.seq, rhs.due_bucket, rhs.task_id);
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
                  return std::tie(lhs.entity_id, lhs.target_seq, lhs.target_due_bucket,
                                  lhs.target_task_id) <
                         std::tie(rhs.entity_id, rhs.target_seq, rhs.target_due_bucket,
                                  rhs.target_task_id);
              });
    return out;
}

std::vector<CoalesceWatermarkRecord> StateField::active_coalesce_watermarks() const {
    std::vector<CoalesceWatermarkRecord> out;
    out.reserve(coalesce_watermark_count());
    for (const auto& [gkey, by_bucket] : coalesce_watermarks_) {
        (void)gkey;
        for (const auto& [bucket, wm] : by_bucket) {
            (void)bucket;
            out.push_back(wm);
        }
    }
    std::sort(out.begin(), out.end(),
              [](const CoalesceWatermarkRecord& lhs, const CoalesceWatermarkRecord& rhs) {
                  return std::tie(lhs.entity_id, lhs.coalescing_key, lhs.witness_due_bucket) <
                         std::tie(rhs.entity_id, rhs.coalescing_key, rhs.witness_due_bucket);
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

std::unordered_map<EntityId, SeqNo> StateField::derive_known_seq_map() const {
    std::unordered_map<EntityId, SeqNo> known;
    auto bump = [&](EntityId eid, SeqNo seq) {
        if (seq == 0ULL) {
            return;
        }
        auto [it, ins] = known.emplace(eid, seq);
        if (!ins && seq > it->second) {
            it->second = seq;
        }
    };
    for (const auto& [eid, cur] : cursors_) {
        bump(eid, cur.settled_seq);
    }
    for (const auto& [key, task] : pending_tasks_) {
        (void)key;
        bump(task.entity_id, task.seq);
    }
    for (const auto& [key, revoke] : revokes_) {
        (void)key;
        bump(revoke.entity_id, revoke.target_seq);
    }
    for (const auto& [bucket_id, lease] : bucket_leases_) {
        (void)bucket_id;
        for (const auto& entry : lease.known_seq_vector) {
            bump(entry.entity_id, entry.known_seq);
        }
    }
    for (const auto& [eid, seq] : carrier_known_seq_) {
        bump(eid, seq);
    }
    return known;
}

std::vector<EntityKnownSeq> StateField::known_seq_vector() const {
    const auto known_map = derive_known_seq_map();
    std::vector<EntityKnownSeq> out;
    out.reserve(known_map.size());
    for (const auto& [entity_id, seq] : known_map) {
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

    const bool full_snapshot = !min_bucket.has_value() && !max_bucket.has_value();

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
            if (lease.owner_node_id != kInvalidNodeId) {
                track_bucket(lease.bucket_id);
            }
            slab.records.emplace_back(std::move(lease));
        }
    }
    for (const auto& wm : active_coalesce_watermarks()) {
        slab.records.emplace_back(wm);
    }

    // Emit unassigned carrier lease ONLY when explicit carrier_known_seq_ entries were
    // absorbed from unassigned peer/recovery leases (never populated by submit_task).
    if (full_snapshot && !carrier_known_seq_.empty()) {
        std::vector<EntityKnownSeq> carrier_entries;
        carrier_entries.reserve(carrier_known_seq_.size());
        for (const auto& [eid, seq] : carrier_known_seq_) {
            if (seq > 0ULL) {
                carrier_entries.push_back(EntityKnownSeq{eid, seq});
            }
        }
        if (!carrier_entries.empty()) {
            std::sort(carrier_entries.begin(), carrier_entries.end(),
                      [](const EntityKnownSeq& lhs, const EntityKnownSeq& rhs) {
                          return lhs.entity_id < rhs.entity_id;
                      });
            OwnershipLeaseRecord carrier{};
            carrier.bucket_id = 0ULL;
            carrier.owner_node_id = kInvalidNodeId;
            carrier.epoch_gen = 0ULL;
            carrier.known_seq_vector = std::move(carrier_entries);
            slab.records.emplace_back(std::move(carrier));
        }
    }

    slab.header.min_due_bucket = has_bucket ? observed_min : 0ULL;
    slab.header.max_due_bucket = has_bucket ? observed_max : 0ULL;
    slab.header.record_count = static_cast<uint32_t>(slab.records.size());
    return {std::move(slab), Status::Ok()};
}

std::size_t StateField::active_entity_count() const noexcept {
    return count_distinct_active_entities();
}

std::size_t StateField::coalesce_watermark_count() const noexcept {
    std::size_t total = 0U;
    for (const auto& [gkey, by_bucket] : coalesce_watermarks_) {
        (void)gkey;
        total += by_bucket.size();
    }
    return total;
}

std::size_t StateField::known_seq_count() const noexcept {
    return derive_known_seq_map().size();
}

BucketId StateField::bucket_for_utc_ms(UtcMs utc_ms) const noexcept {
    if (utc_ms <= 0LL || config_.bucket_width_ms <= 0LL) {
        return 1ULL;
    }
    const uint64_t q =
        static_cast<uint64_t>(utc_ms) / static_cast<uint64_t>(config_.bucket_width_ms);
    return (q == std::numeric_limits<BucketId>::max()) ? q : (q + 1ULL);
}

bool StateField::is_bucket_sealed(BucketId bucket, UtcMs now_utc_ms) const noexcept {
    return is_bucket_sealed_at(bucket, now_utc_ms, config_.bucket_width_ms,
                               config_.clock_skew_seal_ms);
}

BucketId StateField::sealed_bucket_for_utc_ms(UtcMs now_utc_ms) const noexcept {
    return sealed_bucket_at(now_utc_ms, config_.bucket_width_ms, config_.clock_skew_seal_ms);
}

BucketId StateField::local_write_seal_bucket() const noexcept {
    return local_write_seal_bucket_;
}

void StateField::advance_local_write_seal_bucket(BucketId bucket) noexcept {
    local_write_seal_bucket_ = std::max(local_write_seal_bucket_, bucket);
}

BucketId StateField::confirmed_gc_watermark() const noexcept {
    return confirmed_gc_watermark_;
}

void StateField::set_confirmed_gc_watermark(BucketId sink_confirmed_gc_watermark) noexcept {
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);
}

void StateField::enforce_gc_watermark(BucketId sink_confirmed_gc_watermark) {
    confirmed_gc_watermark_ = std::max(confirmed_gc_watermark_, sink_confirmed_gc_watermark);
    const BucketId W = confirmed_gc_watermark_;
    if (W == 0ULL) {
        return;
    }

    std::vector<StepBucketKey> pruned_tasks;
    for (const auto& [key, task] : pending_tasks_) {
        if (task.due_bucket <= W) {
            pruned_tasks.push_back(key);
        }
    }
    for (const auto& key : pruned_tasks) {
        erase_pending_task(key);
    }

    std::vector<StepBucketKey> pruned_revokes;
    for (const auto& [key, revoke] : revokes_) {
        if (revoke.target_due_bucket <= W) {
            pruned_revokes.push_back(key);
        }
    }
    for (const auto& key : pruned_revokes) {
        erase_revoke(key);
    }

    for (auto it = bucket_leases_.begin(); it != bucket_leases_.end();) {
        if (it->first <= W) {
            it = bucket_leases_.erase(it);
        } else {
            ++it;
        }
    }

    for (auto it = coalesce_watermarks_.begin(); it != coalesce_watermarks_.end();) {
        const EntityId eid = it->first.entity_id;
        const CoalescingKey ckey = it->first.coalescing_key;
        auto& by_bucket = it->second;
        for (auto bit = by_bucket.begin(); bit != by_bucket.end();) {
            if (bit->first <= W) {
                bit = by_bucket.erase(bit);
            } else {
                ++bit;
            }
        }
        if (by_bucket.empty()) {
            it = coalesce_watermarks_.erase(it);
            erase_coalesce_watermark_key(eid, ckey);
        } else {
            ++it;
        }
    }
    for (auto it = carrier_known_seq_.begin(); it != carrier_known_seq_.end();) {
        if (!is_active_entity(it->first)) {
            it = carrier_known_seq_.erase(it);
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
    for (const auto& sbk : it->second) {
        out.push_back(EntitySeqKey{sbk.entity_id, sbk.seq});
    }
    std::sort(out.begin(), out.end(), [](const EntitySeqKey& a, const EntitySeqKey& b) {
        return std::tie(a.entity_id, a.seq) < std::tie(b.entity_id, b.seq);
    });
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

bool StateField::has_step_conflict_in_other_bucket(
    EntityId entity_id,
    SeqNo seq,
    BucketId due_bucket,
    bool ignore_superseded_revokes) const noexcept {
    const EntitySeqKey step{entity_id, seq};
    if (const auto tit = task_buckets_by_step_.find(step); tit != task_buckets_by_step_.end()) {
        for (const BucketId b : tit->second) {
            if (b == due_bucket) {
                continue;
            }
            if (ignore_superseded_revokes) {
                const auto pt = pending_tasks_.find(StepBucketKey{entity_id, seq, b});
                if (pt != pending_tasks_.end() &&
                    (is_lazily_superseded_by_watermark(pt->second) ||
                     has_higher_same_seq_watermark(entity_id, seq, pt->second.coalesce_version,
                                                   pt->second.task_id))) {
                    continue;
                }
            }
            return true;
        }
    }
    if (const auto rit = revoke_buckets_by_step_.find(step);
        rit != revoke_buckets_by_step_.end()) {
        for (const BucketId b : rit->second) {
            if (b == due_bucket) {
                continue;
            }
            if (ignore_superseded_revokes) {
                const auto rv = revokes_.find(StepBucketKey{entity_id, seq, b});
                if (rv != revokes_.end() && is_superseded_revoke(rv->second.reason)) {
                    continue;
                }
            }
            return true;
        }
    }
    return false;
}

bool StateField::has_step_coalescing_key_conflict(EntityId entity_id,
                                                  SeqNo seq,
                                                  CoalescingKey coalescing_key) const noexcept {
    const EntitySeqKey step{entity_id, seq};
    if (const auto tit = task_buckets_by_step_.find(step); tit != task_buckets_by_step_.end()) {
        for (const BucketId b : tit->second) {
            const auto pt = pending_tasks_.find(StepBucketKey{entity_id, seq, b});
            if (pt != pending_tasks_.end() && pt->second.coalescing_key != coalescing_key) {
                return true;
            }
        }
    }
    if (const auto rit = revoke_buckets_by_step_.find(step);
        rit != revoke_buckets_by_step_.end()) {
        for (const BucketId b : rit->second) {
            const auto rv = revokes_.find(StepBucketKey{entity_id, seq, b});
            if (rv != revokes_.end() && is_superseded_revoke(rv->second.reason) &&
                rv->second.superseded_coalescing_key != coalescing_key) {
                return true;
            }
        }
    }
    if (const auto kit = watermark_keys_by_entity_.find(entity_id);
        kit != watermark_keys_by_entity_.end()) {
        for (const CoalescingKey ckey : kit->second) {
            if (ckey == coalescing_key) {
                continue;
            }
            const auto git = coalesce_watermarks_.find(CoalesceGroupKey{entity_id, ckey});
            if (git == coalesce_watermarks_.end()) {
                continue;
            }
            for (const auto& [bucket, wm] : git->second) {
                (void)bucket;
                if (wm.max_seq == seq) {
                    return true;
                }
            }
        }
    }
    return false;
}

std::optional<NonPermanentEntryView> StateField::best_non_permanent_entry(
    EntityId entity_id,
    SeqNo seq) const noexcept {
    std::optional<NonPermanentEntryView> best;
    const EntitySeqKey step{entity_id, seq};

    if (const auto tit = task_buckets_by_step_.find(step); tit != task_buckets_by_step_.end()) {
        for (const BucketId b : tit->second) {
            const auto pt = pending_tasks_.find(StepBucketKey{entity_id, seq, b});
            if (pt == pending_tasks_.end()) {
                continue;
            }
            const NonPermanentEntryView cand{&pt->second, nullptr};
            if (!best.has_value() || non_permanent_precedes(*best, cand)) {
                best = cand;
            }
        }
    }
    if (const auto rit = revoke_buckets_by_step_.find(step);
        rit != revoke_buckets_by_step_.end()) {
        for (const BucketId b : rit->second) {
            const auto rv = revokes_.find(StepBucketKey{entity_id, seq, b});
            if (rv == revokes_.end() || is_permanent_revoke(rv->second.reason)) {
                continue;
            }
            const NonPermanentEntryView cand{nullptr, &rv->second};
            if (!best.has_value() || non_permanent_precedes(*best, cand)) {
                best = cand;
            }
        }
    }
    return best;
}

std::optional<NonPermanentEntryView> StateField::undominated_non_permanent_winner(
    EntityId entity_id,
    SeqNo seq) const noexcept {
    const auto best = best_non_permanent_entry(entity_id, seq);
    if (!best.has_value()) {
        return std::nullopt;
    }
    // Rule L1: a strictly higher active same-seq coalesce watermark blocks settlement
    // of a stale lower-version entry for (entity_id, seq) until the winning payload arrives.
    const uint64_t cv = best->is_superseded() ? best->superseded->superseded_coalesce_version
                                              : best->task->coalesce_version;
    const TaskId tid = best->is_superseded() ? best->superseded->target_task_id
                                             : best->task->task_id;
    if (has_higher_same_seq_watermark(entity_id, seq, cv, tid)) {
        return std::nullopt;
    }
    return best;
}

bool StateField::has_permanent_revoke_for_step(EntityId entity_id, SeqNo seq) const noexcept {
    const auto rit = revoke_buckets_by_step_.find(EntitySeqKey{entity_id, seq});
    if (rit == revoke_buckets_by_step_.end()) {
        return false;
    }
    for (const BucketId b : rit->second) {
        const auto rv = revokes_.find(StepBucketKey{entity_id, seq, b});
        if (rv != revokes_.end() && is_permanent_revoke(rv->second.reason)) {
            return true;
        }
    }
    return false;
}

bool StateField::is_lazily_superseded_by_watermark(const TaskRecord& task) const noexcept {
    if (task.coalescing_key == 0ULL) {
        return false;
    }
    const auto git = coalesce_watermarks_.find(CoalesceGroupKey{task.entity_id, task.coalescing_key});
    if (git == coalesce_watermarks_.end()) {
        return false;
    }
    for (const auto& [bucket, wm] : git->second) {
        (void)bucket;
        if (wm.max_seq != task.seq &&
            std::tie(wm.max_coalesce_version, wm.max_task_id) >
                std::tie(task.coalesce_version, task.task_id)) {
            return true;
        }
    }
    return false;
}

bool StateField::has_coalesce_watermark_witness(
    const RevokeTombstoneRecord& revoke) const noexcept {
    if (!is_superseded_revoke(revoke.reason) || revoke.superseded_coalescing_key == 0ULL) {
        return false;
    }
    const auto git =
        coalesce_watermarks_.find(CoalesceGroupKey{revoke.entity_id, revoke.superseded_coalescing_key});
    if (git == coalesce_watermarks_.end()) {
        return false;
    }
    for (const auto& [bucket, wm] : git->second) {
        (void)bucket;
        if (wm.max_seq != revoke.target_seq &&
            std::tie(wm.max_coalesce_version, wm.max_task_id) >
                std::tie(revoke.superseded_coalesce_version, revoke.target_task_id)) {
            return true;
        }
    }
    return false;
}

bool StateField::has_same_seq_watermark(EntityId entity_id, SeqNo seq) const noexcept {
    const auto kit = watermark_keys_by_entity_.find(entity_id);
    if (kit == watermark_keys_by_entity_.end()) {
        return false;
    }
    for (const CoalescingKey ckey : kit->second) {
        const auto git = coalesce_watermarks_.find(CoalesceGroupKey{entity_id, ckey});
        if (git == coalesce_watermarks_.end()) {
            continue;
        }
        for (const auto& [bucket, wm] : git->second) {
            (void)bucket;
            if (wm.max_seq == seq) {
                return true;
            }
        }
    }
    return false;
}

bool StateField::has_higher_same_seq_watermark(EntityId entity_id,
                                               SeqNo seq,
                                               uint64_t entry_coalesce_version,
                                               TaskId entry_task_id) const noexcept {
    const auto kit = watermark_keys_by_entity_.find(entity_id);
    if (kit == watermark_keys_by_entity_.end()) {
        return false;
    }
    for (const CoalescingKey ckey : kit->second) {
        const auto git = coalesce_watermarks_.find(CoalesceGroupKey{entity_id, ckey});
        if (git == coalesce_watermarks_.end()) {
            continue;
        }
        for (const auto& [bucket, wm] : git->second) {
            (void)bucket;
            if (wm.max_seq == seq &&
                std::tie(wm.max_coalesce_version, wm.max_task_id) >
                    std::tie(entry_coalesce_version, entry_task_id)) {
                return true;
            }
        }
    }
    return false;
}

void StateField::insert_pending_task(const StepBucketKey& key, TaskRecord task) {
    if (const auto existing = pending_tasks_.find(key); existing != pending_tasks_.end()) {
        const TaskId old_tid = existing->second.task_id;
        if (old_tid != task.task_id) {
            if (const auto tid_it = task_id_index_.find(old_tid); tid_it != task_id_index_.end()) {
                tid_it->second.erase(key);
                if (tid_it->second.empty()) {
                    task_id_index_.erase(tid_it);
                }
            }
        }
        existing->second = std::move(task);
        task_id_index_[existing->second.task_id].insert(key);
        return;
    }

    const TaskId tid = task.task_id;
    pending_tasks_.emplace(key, std::move(task));
    auto& buckets = task_buckets_by_step_[EntitySeqKey{key.entity_id, key.seq}];
    if (std::find(buckets.begin(), buckets.end(), key.due_bucket) == buckets.end()) {
        buckets.push_back(key.due_bucket);
    }
    active_steps_by_entity_[key.entity_id].insert(key.seq);
    task_id_index_[tid].insert(key);
}

void StateField::erase_pending_task(const StepBucketKey& key) {
    const auto it = pending_tasks_.find(key);
    if (it == pending_tasks_.end()) {
        return;
    }
    const TaskId tid = it->second.task_id;
    pending_tasks_.erase(it);

    if (const auto tid_it = task_id_index_.find(tid); tid_it != task_id_index_.end()) {
        tid_it->second.erase(key);
        if (tid_it->second.empty()) {
            task_id_index_.erase(tid_it);
        }
    }

    const EntitySeqKey step{key.entity_id, key.seq};
    if (const auto sit = task_buckets_by_step_.find(step); sit != task_buckets_by_step_.end()) {
        auto& buckets = sit->second;
        buckets.erase(std::remove(buckets.begin(), buckets.end(), key.due_bucket), buckets.end());
        if (buckets.empty()) {
            task_buckets_by_step_.erase(sit);
        }
    }

    if (task_buckets_by_step_.find(step) == task_buckets_by_step_.end() &&
        revoke_buckets_by_step_.find(step) == revoke_buckets_by_step_.end()) {
        if (const auto eit = active_steps_by_entity_.find(key.entity_id);
            eit != active_steps_by_entity_.end()) {
            eit->second.erase(key.seq);
            if (eit->second.empty()) {
                active_steps_by_entity_.erase(eit);
            }
        }
    }
}

void StateField::insert_revoke(const StepBucketKey& key, RevokeTombstoneRecord revoke) {
    revokes_[key] = revoke;
    auto& buckets = revoke_buckets_by_step_[EntitySeqKey{key.entity_id, key.seq}];
    if (std::find(buckets.begin(), buckets.end(), key.due_bucket) == buckets.end()) {
        buckets.push_back(key.due_bucket);
    }
    active_steps_by_entity_[key.entity_id].insert(key.seq);
}

void StateField::erase_revoke(const StepBucketKey& key) {
    const auto it = revokes_.find(key);
    if (it == revokes_.end()) {
        return;
    }
    revokes_.erase(it);

    const EntitySeqKey step{key.entity_id, key.seq};
    if (const auto sit = revoke_buckets_by_step_.find(step); sit != revoke_buckets_by_step_.end()) {
        auto& buckets = sit->second;
        buckets.erase(std::remove(buckets.begin(), buckets.end(), key.due_bucket), buckets.end());
        if (buckets.empty()) {
            revoke_buckets_by_step_.erase(sit);
        }
    }

    if (task_buckets_by_step_.find(step) == task_buckets_by_step_.end() &&
        revoke_buckets_by_step_.find(step) == revoke_buckets_by_step_.end()) {
        if (const auto eit = active_steps_by_entity_.find(key.entity_id);
            eit != active_steps_by_entity_.end()) {
            eit->second.erase(key.seq);
            if (eit->second.empty()) {
                active_steps_by_entity_.erase(eit);
            }
        }
    }
}

void StateField::erase_step_all_buckets(EntityId entity_id, SeqNo seq) {
    const EntitySeqKey step{entity_id, seq};
    if (const auto tit = task_buckets_by_step_.find(step); tit != task_buckets_by_step_.end()) {
        const std::vector<BucketId> buckets = tit->second;
        for (const BucketId b : buckets) {
            erase_pending_task(StepBucketKey{entity_id, seq, b});
        }
    }
    if (const auto rit = revoke_buckets_by_step_.find(step);
        rit != revoke_buckets_by_step_.end()) {
        const std::vector<BucketId> buckets = rit->second;
        for (const BucketId b : buckets) {
            erase_revoke(StepBucketKey{entity_id, seq, b});
        }
    }
}

void StateField::insert_coalesce_watermark(const CoalesceWatermarkRecord& wm) {
    const CoalesceGroupKey gkey{wm.entity_id, wm.coalescing_key};
    auto& by_bucket = coalesce_watermarks_[gkey];
    const bool was_empty = by_bucket.empty();
    auto [it, inserted] = by_bucket.emplace(wm.witness_due_bucket, wm);
    if (!inserted) {
        it->second = merge_coalesce_watermark(it->second, wm);
    }
    if (was_empty) {
        auto& keys = watermark_keys_by_entity_[wm.entity_id];
        if (std::find(keys.begin(), keys.end(), wm.coalescing_key) == keys.end()) {
            keys.push_back(wm.coalescing_key);
        }
    }
}

void StateField::erase_coalesce_watermark_key(EntityId entity_id, CoalescingKey coalescing_key) {
    const auto kit = watermark_keys_by_entity_.find(entity_id);
    if (kit == watermark_keys_by_entity_.end()) {
        return;
    }
    auto& keys = kit->second;
    keys.erase(std::remove(keys.begin(), keys.end(), coalescing_key), keys.end());
    if (keys.empty()) {
        watermark_keys_by_entity_.erase(kit);
    }
}

bool StateField::is_active_entity(EntityId entity_id) const noexcept {
    return cursors_.find(entity_id) != cursors_.end() ||
           active_steps_by_entity_.find(entity_id) != active_steps_by_entity_.end();
}

std::size_t StateField::count_distinct_active_entities() const noexcept {
    std::size_t count = cursors_.size();
    for (const auto& [eid, steps] : active_steps_by_entity_) {
        if (!steps.empty() && cursors_.find(eid) == cursors_.end()) {
            ++count;
        }
    }
    return count;
}

SeqNo StateField::effective_settled_seq(EntityId entity_id) const noexcept {
    const auto it = cursors_.find(entity_id);
    return (it == cursors_.end()) ? 0ULL : it->second.settled_seq;
}

}  // namespace field_engine
