#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "field_engine/types.hpp"

namespace field_engine {

// Independent per-key truth for a deterministic workload. The expected terminal outcome of
// every (entity, seq) key is derived only from the workload input parameters, never from
// records produced by the system under test.
struct WorkloadSpec {
    NodeId node_id{0};
    uint64_t entity_offset{0};
    uint64_t entity_count{1};
    uint64_t task_count{0};
    uint32_t revoke_pct{0};
};

using OutcomeKey = std::pair<EntityId, SeqNo>;

inline constexpr char kOutcomeExecuted = 'E';
inline constexpr char kOutcomeRevoked = 'R';

// Revoke provenance as reported by the sink: '-' for executions, 'C' for a revoke recorded
// with RevokeReason::SupersededByCoalesce, 'X' for every other (explicit) revoke.
inline constexpr char kRevokeKindNone = '-';
inline constexpr char kRevokeKindExplicit = 'X';
inline constexpr char kRevokeKindCoalesced = 'C';

// One successful terminal outcome as reported by the sink. A key with two successful
// outcomes appears twice.
struct ObservedOutcome {
    EntityId entity_id{0};
    SeqNo seq{0};
    char outcome{'?'};
    BucketId due_bucket{0};
    UtcMs settled_at_utc_ms{0};
    uint64_t settle_order{0};
    char revoke_kind{kRevokeKindNone};
};

struct OutcomeVerdict {
    std::size_t expected_keys{0};
    std::size_t observed_keys{0};
    std::size_t missing_keys{0};
    std::size_t unexpected_keys{0};
    std::size_t outcome_mismatches{0};
    std::size_t dual_outcomes{0};
    std::size_t causal_order_violations{0};
    std::size_t immature_executions{0};
    std::size_t immature_revokes{0};
    std::vector<std::string> first_errors;

    [[nodiscard]] bool ok() const noexcept {
        return missing_keys == 0U && unexpected_keys == 0U && outcome_mismatches == 0U &&
               dual_outcomes == 0U && causal_order_violations == 0U &&
               immature_executions == 0U && immature_revokes == 0U;
    }
};

// Mirrors the workload input contract: task i of a node targets entity
// node_id*1e6 + entity_offset*1e4 + (i % entity_count) + 1 with a per-entity running seq,
// and is revoked iff ((i*37 + node_id) % 100) < revoke_pct.
inline void append_expected_outcomes(const WorkloadSpec& spec,
                                     std::map<OutcomeKey, char>& expected) {
    const uint64_t ec = spec.entity_count == 0U ? 1U : spec.entity_count;
    std::unordered_map<EntityId, SeqNo> next_seq;
    for (uint64_t i = 0U; i < spec.task_count; ++i) {
        const EntityId eid = static_cast<EntityId>(spec.node_id) * 1000000ULL +
                             spec.entity_offset * 10000ULL + (i % ec) + 1ULL;
        const SeqNo seq = ++next_seq[eid];
        const bool revoked =
            spec.revoke_pct > 0U &&
            ((i * 37ULL + static_cast<uint64_t>(spec.node_id)) % 100ULL) < spec.revoke_pct;
        expected[OutcomeKey{eid, seq}] = revoked ? kOutcomeRevoked : kOutcomeExecuted;
    }
}

// Checks: exact key set, exact per-key outcome, no dual outcome, full maturity and causal
// order. Every execution and every explicit revoke must have settled at or after the seal
// point of its due bucket (is_bucket_sealed_at with the real bucket width and seal margin),
// and strictly after every lower seq of the same entity in the sink's settle order.
// The single exception is a revoke the sink recorded as SupersededByCoalesce: the sink
// admits it before maturity by contract, so it is exempt from both checks (it still
// advances the per-entity settle-order frontier). Any revoke whose kind is not 'C' is
// treated as explicit. Due buckets are NOT required to be monotone in seq.
inline OutcomeVerdict verify_settled_outcomes(const std::map<OutcomeKey, char>& expected,
                                              const std::vector<ObservedOutcome>& observed,
                                              int64_t bucket_ms,
                                              int64_t seal_margin_ms) {
    constexpr std::size_t kMaxReportedErrors = 8U;
    OutcomeVerdict v{};
    v.expected_keys = expected.size();
    auto note = [&v](std::string msg) {
        if (v.first_errors.size() < kMaxReportedErrors) {
            v.first_errors.push_back(std::move(msg));
        }
    };
    auto key_text = [](const OutcomeKey& k) {
        return "(" + std::to_string(k.first) + "," + std::to_string(k.second) + ")";
    };

    std::map<OutcomeKey, std::vector<const ObservedOutcome*>> by_key;
    for (const ObservedOutcome& o : observed) {
        by_key[OutcomeKey{o.entity_id, o.seq}].push_back(&o);
    }
    v.observed_keys = by_key.size();

    for (const auto& [key, want] : expected) {
        if (by_key.find(key) == by_key.end()) {
            ++v.missing_keys;
            note("missing " + key_text(key) + " expected=" + std::string(1, want));
        }
    }

    // Highest settle order seen so far per entity, with the seq that holds it.
    std::map<EntityId, std::pair<uint64_t, SeqNo>> max_order_by_entity;
    for (const auto& [key, rows] : by_key) {
        const auto exp_it = expected.find(key);
        if (exp_it == expected.end()) {
            ++v.unexpected_keys;
            note("unexpected " + key_text(key));
        }
        if (rows.size() > 1U) {
            ++v.dual_outcomes;
            note("dual " + key_text(key));
        } else if (exp_it != expected.end() && rows.front()->outcome != exp_it->second) {
            ++v.outcome_mismatches;
            note("mismatch " + key_text(key) + " expected=" + std::string(1, exp_it->second) +
                 " actual=" + std::string(1, rows.front()->outcome));
        }
        auto constrained = [](const ObservedOutcome* o) {
            return o->outcome == kOutcomeExecuted ||
                   (o->outcome == kOutcomeRevoked && o->revoke_kind != kRevokeKindCoalesced);
        };
        for (const ObservedOutcome* o : rows) {
            if (!constrained(o) ||
                is_bucket_sealed_at(o->due_bucket, o->settled_at_utc_ms, bucket_ms,
                                    seal_margin_ms)) {
                continue;
            }
            if (o->outcome == kOutcomeExecuted) {
                ++v.immature_executions;
                note("immature execution " + key_text(key));
            } else {
                ++v.immature_revokes;
                note("immature explicit revoke " + key_text(key));
            }
        }
        // by_key iterates in (entity, seq) order, so the running maximum covers all lower seqs.
        const auto max_it = max_order_by_entity.find(key.first);
        for (const ObservedOutcome* o : rows) {
            if (constrained(o) && max_it != max_order_by_entity.end() &&
                o->settle_order <= max_it->second.first) {
                ++v.causal_order_violations;
                note("causal " + key_text(key) + " " + std::string(1, o->outcome) +
                     " settled before seq " + std::to_string(max_it->second.second));
            }
        }
        for (const ObservedOutcome* o : rows) {
            auto& slot = max_order_by_entity[key.first];
            if (o->settle_order > slot.first) {
                slot = std::pair<uint64_t, SeqNo>{o->settle_order, key.second};
            }
        }
    }
    return v;
}

}  // namespace field_engine
