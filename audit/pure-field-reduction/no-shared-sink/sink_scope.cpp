// Standalone audit of the existing reference sink. No connection to a live node.
// "split" intentionally creates two independent objects with no shared history.
#include <field_engine/sink_interface.hpp>

#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {
using namespace field_engine;
using Sink = InMemoryLinearizableSink;

constexpr UtcMs now = 50000;
const auto gen_a = make_epoch_gen(1, 1);
const auto gen_b = make_epoch_gen(2, 2);
const TaskRecord first{7, 1, 101, 0, 10};
const TaskRecord independent{8, 1, 102, 0, 11};
const TaskRecord successor{7, 2, 103, 0, 11};
const RevokeTombstoneRecord cancel{7, 1, 101, 10, 12000, RevokeReason::ExplicitCancel};
const SinkFenceToken a{1, gen_a, 10, 0, gen_a};
const SinkFenceToken b{2, gen_b, 10, 1, gen_b};

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::string_view label(Status status) {
    switch (status.code) {
    case StatusCode::Ok: return "Ok";
    case StatusCode::InFlightConflict: return "InFlightConflict";
    case StatusCode::ConflictExecuted: return "ConflictExecuted";
    case StatusCode::AlreadySettled: return "AlreadySettled";
    case StatusCode::StaleGeneration: return "StaleGeneration";
    case StatusCode::PredecessorUnsettled: return "PredecessorUnsettled";
    default: throw std::runtime_error("unexpected status code");
    }
}

std::string_view label(TerminalOutcome outcome) {
    switch (outcome) {
    case TerminalOutcome::Pending: return "P";
    case TerminalOutcome::Executed: return "E";
    case TerminalOutcome::Revoked: return "R";
    }
    throw std::runtime_error("unexpected terminal outcome");
}

void claim(Sink& sink, const SinkFenceToken& token) {
    require(sink.try_claim_slot(token.permit_slot_id, token.permit_slot_gen,
                                token.owner_node_id).status.ok(), "initial slot claim");
}

struct Pair {
    Sink left, other;
    Sink& right;
    const char* mode;
    explicit Pair(bool split) : right(split ? other : left), mode(split ? "split" : "shared") {}
};

// The slots are DISTINCT. A successful first result has already been returned.
// The other node now installs a higher bucket fence and retries or revokes.
void same_step(bool split, bool revoke) {
    Pair p(split);
    claim(p.left, a);
    claim(p.right, b);
    const auto old = p.left.try_execute(first, a, now);
    require(old.status.ok(), "first execution");
    require(p.right.fence_bucket(10, gen_b).ok(), "higher bucket fence");
    const auto next = revoke ? p.right.try_revoke(cancel, b, now + 1)
                             : p.right.try_execute(first, b, now + 1);
    std::cout << p.mode << " distinct-slots E/" << (revoke ? "R" : "E")
              << " replies=" << label(old.status) << ',' << label(next.status)
              << " cursors=" << p.left.query_settled_seq(7) << ',' << p.right.query_settled_seq(7)
              << " views=" << label(p.left.query_outcome(7, 1)) << ','
              << label(p.right.query_outcome(7, 1)) << '\n';
}

// Only one slot ID exists in this experiment. Count registrations directly
// from the objects, counting an aliased shared object only once.
void busy_slot(bool split) {
    Pair p(split);
    claim(p.left, a);
    const auto old = p.left.begin_execute(first, a, now);
    require(old.status.ok(), "old registration");
    SinkFenceToken next{2, gen_b, 11, 0, gen_b};
    const auto move = p.right.try_claim_slot(0, gen_b, 2);
    if (move.status.ok()) {
        require(p.right.begin_execute(independent, next, now + 2).status.ok(), "new registration");
    }
    const auto count = p.left.active_execution_count()
                     + (split ? p.right.active_execution_count() : 0U);
    std::cout << p.mode << " same-slot different-entities reclaim=" << label(move.status)
              << " active=" << count << '\n';
}

// Bucket-only partitioning can also lose positive evidence of prior progress.
void across_buckets(bool split) {
    Pair p(split);
    claim(p.left, a);
    claim(p.right, b);
    require(p.left.try_execute(first, a, now).status.ok(), "predecessor");
    auto token = b;
    token.bucket_id = 11;
    const auto result = p.right.try_execute(successor, token, now + 1);
    std::cout << p.mode << " same-entity buckets=10,11 step2=" << label(result.status)
              << " right_cursor=" << p.right.query_settled_seq(7) << '\n';
}

// The optional hook simulates a counter outside the sink's commit boundary.
// It does not represent any production worker or a second sink settlement.
void external_counter(bool revoke, bool fence_during_first) {
    Sink sink;
    claim(sink, a);
    claim(sink, b);
    unsigned calls = 0;
    sink.set_in_flight_hook([&](const TaskRecord&, const SinkFenceToken&) {
        ++calls;
        if (fence_during_first && calls == 1) {
            require(sink.fence_bucket(10, gen_b).ok(), "fence during hook");
        }
    });
    const auto old = sink.try_execute(first, a, now);
    const auto before = sink.query_settled_seq(7);
    const auto next = revoke ? sink.try_revoke(cancel, b, now + 1)
                             : sink.try_execute(first, b, now + 1);
    std::cout << "shared hook fence_during_first=" << fence_during_first
              << " then=" << (revoke ? "revoke" : "retry")
              << " replies=" << label(old.status) << ',' << label(next.status)
              << " cursor_before_second=" << before << " hook_calls=" << calls
              << " records=" << sink.settled_outcome_count()
              << " outcome=" << label(sink.query_outcome(7, 1)) << '\n';
}

// Both begin calls return before either completion. This checks overlapping
// ticket lifetimes in the library, not simultaneous CPU or network activity.
void overlap() {
    Sink sink;
    auto x = a;
    auto y = b;
    y.bucket_id = 11;
    claim(sink, x);
    claim(sink, y);
    const auto first_ticket = sink.begin_execute(first, x, now);
    const auto second_ticket = sink.begin_execute(independent, y, now);
    require(first_ticket.status.ok() && second_ticket.status.ok(), "disjoint registrations");
    x.execution_ticket = first_ticket.execution_ticket;
    y.execution_ticket = second_ticket.execution_ticket;
    const auto active = sink.active_execution_count();
    const auto early = sink.advance_gc_watermark(10, gen_a);
    require(sink.complete_execute(first, x, now + 1).status.ok(), "complete bucket 10");
    const auto late = sink.advance_gc_watermark(10, gen_a);
    const auto still_active = sink.active_execution_count();
    require(sink.complete_execute(independent, y, now + 2).status.ok(), "complete bucket 11");
    std::cout << "shared disjoint active=" << active << " gc10=" << label(early)
              << " active_after_first=" << still_active << " gc10_again=" << label(late)
              << " cursors=" << sink.query_settled_seq(7) << ',' << sink.query_settled_seq(8)
              << '\n';
}
} // namespace

int main() {
    for (const bool split : {false, true}) {
        same_step(split, false);
        same_step(split, true);
        busy_slot(split);
        across_buckets(split);
    }
    for (const bool fence : {false, true}) {
        external_counter(false, fence);
        external_counter(true, fence);
    }
    overlap();
}
