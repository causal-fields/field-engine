#include <cassert>
#include <iostream>
#include <unistd.h>
#include "field_engine/permit_field.hpp"
#include "field_engine/sink_interface.hpp"
#include "field_engine/storage_backend.hpp"
#include "field_engine/state_field.hpp"
#include "field_engine/sync_protocol.hpp"
using namespace field_engine;
int main() {
  char dir[]="quantum-XXXXXX";
  assert(mkdtemp(dir));
  InMemoryLinearizableSink sink;
  PermitFieldConfig cfg{1,1,5000,{1,2},2};
  const auto slotgen=make_slot_gen(0,1);
  const auto epoch=make_epoch_gen(1,1);
  const SinkFenceToken fence{1,epoch,10,0,slotgen};
  const auto slotclaim=[&](PermitField& p) {
    assert(sink.try_claim_slot(0,slotgen,1).status.ok());
    assert(p.confirm_slot_claim(0,slotgen).ok());
  };
  {
    SlabFileBackend db(SlabFileBackendConfig{dir});
    StateField state; PermitField p(cfg);
    slotclaim(p);
    auto lease=OwnershipLeaseRecord{10,1,epoch,{}};
    for(unsigned i=1;i<=3;++i) assert(state.submit_task(TaskRecord{i,1,i,0,10},5000).ok());
    auto s=state.export_snapshot_slab(1,HorizonLane::Near,1,5000);
    assert(s.ok()); s.value.records.emplace_back(lease);
    for(auto& f:p.snapshot_flux_records())s.value.records.emplace_back(f);
    assert(db.append_slab(s.value).ok());assert(db.flush_and_sync().ok());
    auto tasks=state.collect_due_tasks(20000,2);
    assert(tasks.size()==2);
    for(const auto& task:tasks) {
      auto lease_res=p.try_acquire_slot(20000);assert(lease_res.ok());
      assert(sink.try_execute(task,fence,20000).status.ok());
      assert(p.release_slot(lease_res.value).ok());
    }
    // Restart before appending the tick's cursor updates.
  }
  SlabFileBackend db(SlabFileBackendConfig{dir});
  StateField state; PermitField p(cfg);
  auto r=db.recover([&](const FieldSlab& s){
    assert(state.join_slab_for_recovery(s).ok());
    for(const auto& rec:s.records) if(auto f=std::get_if<PermitFluxRecord>(&rec))assert(p.absorb_flux(*f).ok());
    return Status::Ok();
  });
  assert(r.ok()&&r.value.slabs_loaded==1);
  SyncProtocolConfig scfg{};scfg.local_node_id=1;scfg.local_boot_id=20001;scfg.cluster_members={1,2};
  SyncCoordinator sync(scfg,false);
  assert(sync.restore_recovered_state(state,p,0,{},20001).ok()); slotclaim(p);p.seed_demand_turn_floor(20001ULL<<16);
  PermitField peer(PermitFieldConfig{2,1,5000,{1,2},2});
  assert(p.update_demand(peer.build_local_demand(1)).ok());
  unsigned done=0, duplicate=0;
  auto give=[&](){
    auto backlog=static_cast<unsigned>(state.collect_due_tasks(20001,64).size());
    auto result=p.transfer_idle_slots_to_demands_durable(backlog,[&](std::span<const PermitFluxRecord> rows, bool& appended){
      FieldSlab s; s.header.origin_node_id=1; s.header.slab_seq=3;s.header.created_utc_ms=20001;
      for(auto& f:rows)s.records.emplace_back(f);
      auto st=db.append_slab(s);appended=st.ok();return st.ok()?db.flush_and_sync():st;
    });
    assert(result.ok());
    std::cout<<"after restart: ready="<<backlog<<" newly_executed="<<done<<" already_settled="<<duplicate<<" grants="<<result.value.size()<<'\n';
  };
  auto tasks=state.collect_due_tasks(20001,2);
  assert(tasks.size()==2);
  give();
  FieldSlab delta;delta.header.origin_node_id=1;delta.header.slab_seq=2;delta.header.created_utc_ms=20001;
  for(const auto& task:tasks) {
    auto l=p.try_acquire_slot(20001);assert(l.ok());
    auto res=sink.try_execute(task,fence,20001);
    assert(p.release_slot(l.value).ok());
    if(res.status.ok())++done;
    if(res.status.code==StatusCode::AlreadySettled)++duplicate;
    assert(res.status.code==StatusCode::AlreadySettled);
    delta.records.emplace_back(EntityCursorRecord{task.entity_id,1,false,0,0});
    if(duplicate==1)give();
  }
  assert(db.append_slab(delta).ok());assert(db.flush_and_sync().ok());assert(state.join_slab(delta).ok());
  give();
}
