// Diagnostic controls. Fail only on fixture errors, print the behavior under test.
#include <iostream>
#include <stdexcept>
#include "field_engine/permit_field.hpp"
#include "field_engine/sink_interface.hpp"
#include "field_engine/state_field.hpp"
#include "field_engine/sync_protocol.hpp"

namespace {
using namespace field_engine;

void require(bool ok) {
    if (!ok) throw std::runtime_error("Failed to construct diagnostic input");
}

TaskRecord task(EntityId eid, SeqNo seq, BucketId bucket) {
    return {eid, seq, 100U * eid + seq, 0U, bucket, ChannelKind::Delayed, 0U, {}};
}

void retirement(bool late) {
    StateField state({1000, 250, 5000, 1});
    InMemoryLinearizableSink sink;
    const auto first = task(1, 1, 10);
    const SinkFenceToken fence{1, make_epoch_gen(1, 1), 10, 0, make_slot_gen(0, 1)};
    require(sink.try_claim_slot(0, fence.permit_slot_gen, 1).status.ok());
    require(state.submit_task(first, 1000).ok());
    require(sink.try_execute(first, fence, 10300).status.ok());
    auto cursor = state.record_settlement(1, 1, 10300);
    require(cursor.ok() && !cursor.value.closed);

    FieldSlab old{};
    old.header.origin_node_id = 2;
    old.header.slab_seq = 3;
    old.header.created_utc_ms = 10301;
    old.records.emplace_back(cursor.value);
    const auto encoded = encode_slab(old);
    require(encoded.ok());
    const auto wire = decode_slab(encoded.value);
    require(wire.ok());
    require(state.close_entity(1, 10302).ok());
    require(sink.advance_gc_watermark(10, fence.owner_gen).ok());
    const auto floor = sink.query_gc_watermark();
    require(floor.ok());

    // Same encoded snapshot. Only its arrival order relative to retirement changes.
    Status replay{};
    if (!late) replay = state.join_slab(wire.value);
    (void)state.prune_settled_buckets(floor.value, 16000);
    if (late) replay = state.join_slab(wire.value);
    (void)state.prune_settled_buckets(floor.value, 999999);
    const auto count = state.active_entity_count();
    const auto added = state.submit_task(task(2, 1, 1100), 1000000);
    std::cout << "cursor replay=" << (late ? "after" : "before")
              << " replay_ok=" << replay.ok() << " residents_after_gc=" << count
              << " new_entity_accepted=" << added.ok()
              << " FragmentBufferFull=" << (added.code == StatusCode::FragmentBufferFull) << '\n';
}

void recovery(bool receipt) {
    StateField source;
    require(source.submit_task(task(1, 1, 20), 1000).ok());
    require(source.submit_task(task(1, 2, 60), 1001).ok());
    if (receipt) require(source.record_settlement(1, 1, 25000).ok());
    SyncProtocolConfig cfg{};
    cfg.local_node_id = 1;
    cfg.local_boot_id = 3;
    cfg.cluster_members = {1, 2, 3};
    SyncCoordinator disk(cfg, true), cold(cfg, true);
    StateField restored = source, observer;
    const auto d = disk.restore_recovered_state(restored, 30);

    // A peer snapshot and an independently observed GC floor. Only bucket 60 survives.
    PermitField permits({1, 3, 5000, {1, 2, 3}});
    ObserverBootstrapSnapshot snap{};
    snap.observed_gc_watermark = 30;
    snap.observed_epoch_gen = make_epoch_gen(1, 2);
    snap.unsettled_tasks = source.unsettled_tasks();
    snap.active_cursors = source.active_cursors();
    snap.known_seq_vector = source.known_seq_vector();
    snap.bucket_leases.push_back({60, 2, make_epoch_gen(1, 2), {}});
    snap.permit_flux_ledger = permits.snapshot_flux_records();
    snap.verified_from_cluster_and_sink = true;
    const auto c = cold.complete_observer_bootstrap(snap, observer, permits);
    std::cout << "recovery seq1_receipt=" << receipt
              << " disk_accepted=" << d.ok() << " disk_writable=" << disk.can_participate_in_writes()
              << " disk_seq2_ready=" << restored.can_settle_execution(1, 2)
              << " observer_accepted=" << c.ok() << " observer_writable=" << cold.can_participate_in_writes()
              << " observer_pending=" << observer.unsettled_tasks().size()
              << " observer_seq2_ready=" << observer.can_settle_execution(1, 2) << '\n';
}
}  // namespace

int main() {
    retirement(false);
    retirement(true);
    recovery(false);
    recovery(true);
}
