// Standalone ordering probe. Link against the unmodified engine library.
#include <field_engine/sink_interface.hpp>
#include <field_engine/state_field.hpp>

#include <algorithm>
#include <cassert>
#include <iostream>
#include <string>
#include <vector>

#ifdef NDEBUG
#error "This audit requires enabled assertions"
#endif

using namespace field_engine;

namespace {
constexpr UtcMs now = 50000;
constexpr CoalescingKey hot = 5;

struct Scenario {
    BucketId floor;
    uint64_t first_version;
    bool bundle;
    CoalescingKey third_key;  // Zero selects the two-step experiment.
};

void deliver(StateField& field, NodeId origin, SlabSeq seq,
             std::vector<SlabRecord> facts) {
    FieldSlab s{};
    s.header.origin_node_id = origin;
    s.header.slab_seq = seq;
    s.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
    s.header.created_utc_ms = 1500;
    s.records = std::move(facts);
    const auto bytes = encode_slab(s);
    assert(bytes.ok());
    const auto decoded = decode_slab(bytes.value);
    assert(decoded.ok());
    assert(field.join_slab(decoded.value).ok());
}

TerminalOutcome replay(const Scenario& cfg, const std::string& order) {
    const TaskRecord a{7, 1, 101, hot, 10, ChannelKind::Delayed, cfg.first_version, {}};
    const TaskRecord b{7, 2, 102, hot, 11, ChannelKind::Delayed, 2, {}};
    const TaskRecord d{7, 3, 103, cfg.third_key, 12, ChannelKind::Delayed, 9, {}};
    StateField producer, replica;
    assert(producer.submit_task(a, 1000).ok());
    assert(producer.submit_task(b, 1100).ok());
    if (cfg.third_key) {
        assert(producer.submit_task(d, 1200).ok());
    }

    InMemoryLinearizableSink sink;
    const auto gen = make_epoch_gen(1, 1);
    assert(sink.try_claim_slot(0, gen, 1).status.ok());
    SinkFenceToken token{1, gen, 10, 0, gen};
    assert(sink.try_execute(a, token, now).status.ok());
    const auto c = producer.record_settlement(7, 1, now);
    assert(c.ok());
    replica.set_confirmed_gc_watermark(cfg.floor);
    if (cfg.floor) {
        assert(sink.advance_gc_watermark(cfg.floor, gen).ok());
    }
    if (cfg.third_key) {
        deliver(replica, 2, 1, {a});
    }

    token.bucket_id = b.due_bucket;
    auto outcome = TerminalOutcome::Pending;
    for (const char event : order) {
        switch (event) {
        case 'A':
            deliver(replica, 2, 1, {a});
            break;
        case 'B':
            deliver(replica, 2, 2, {b});
            break;
        case 'C': {
            std::vector<SlabRecord> facts{c.value};
            if (cfg.bundle) {
                facts.emplace_back(CoalesceWatermarkRecord{
                    a.entity_id, a.coalescing_key, a.coalesce_version, a.seq, a.task_id, a.due_bucket});
            }
            deliver(replica, 1, 1, std::move(facts));
            break;
        }
        case 'D':
            deliver(replica, 2, 3, {d});
            break;
        case 'X': {
            const auto work = replica.collect_due_tasks(now, 8);
            const auto cancels = replica.collect_settleable_revokes(now, 8);
            assert(work.size() + cancels.size() <= 1);
            if (!work.empty()) {
                assert(work.front().task_id == b.task_id && work.front().seq == b.seq);
                assert(sink.try_execute(work.front(), token, now).status.ok());
                outcome = TerminalOutcome::Executed;
            } else if (!cancels.empty()) {
                assert(cancels.front().target_seq == b.seq);
                assert(cancels.front().reason == RevokeReason::SupersededByCoalesce);
                assert(sink.try_revoke(cancels.front(), token, now).status.ok());
                outcome = TerminalOutcome::Revoked;
            }
            if (outcome != TerminalOutcome::Pending) {
                assert(replica.record_settlement(7, 2, now).ok());
            }
            break;
        }
        default:
            assert(false);
        }
    }
    assert(sink.query_settled_seq(7) == (outcome == TerminalOutcome::Pending ? 1U : 2U));
    assert(sink.query_outcome(7, 2) == outcome);
    return outcome;
}

void run(const Scenario& cfg) {
    std::string order = cfg.third_key ? "BCDX" : "ABCX";
    unsigned executed = 0, revoked = 0, waiting = 0;
    std::string details;
    do {
        if (order.find('X') < order.find('B') || order.find('X') < order.find('C')) {
            continue;
        }
        details += " " + order + "=";
        switch (replay(cfg, order)) {
        case TerminalOutcome::Executed: ++executed; details += 'E'; break;
        case TerminalOutcome::Revoked:  ++revoked;  details += 'R'; break;
        case TerminalOutcome::Pending:  ++waiting;  details += 'P'; break;
        }
    } while (std::next_permutation(order.begin(), order.end()));
    assert(executed + revoked + waiting == 8);
    std::cout << "W=" << cfg.floor << " first=" << cfg.first_version
              << " bundle=" << cfg.bundle << " third_key=" << cfg.third_key
              << " executed=" << executed << " revoked=" << revoked
              << " pending=" << waiting << details << '\n';
}
}  // namespace

int main() {
    for (const unsigned v : {9U, 1U}) {
        for (const unsigned w : {0U, 9U, 10U}) {
            for (const bool bundle : {false, true}) {
                run({w, v, bundle, 0});
            }
        }
    }
    for (const CoalescingKey key : {hot, hot + 1}) {
        run({0, 1, true, key});
    }
}
