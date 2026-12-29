#include <array>
#include <cassert>
#include <iostream>
#include "field_engine/permit_field.hpp"
#include "field_engine/sink_interface.hpp"
#include "field_engine/storage_backend.hpp"
using namespace field_engine;
int main(){
  PermitFieldConfig ca{2,1,5000,{1,2,3},2},cb{3,1,5000,{1,2,3},2};
  PermitField a(ca),b(cb),stage_a(ca),stage_b(cb);
  InMemoryLinearizableSink sink;
  InMemoryBackend sa,sb;
  std::array<NodeId,2> alive{2,3};
  const auto sg=make_slot_gen(0,1);
  assert(sink.try_claim_slot(0,sg,1).status.ok());
  auto pa=stage_a.fence_failed_node(1,alive,10000),pb=stage_b.fence_failed_node(1,alive,10000);
  assert(pa.size()==1&&pb.size()==1);
  auto accept=[&](PermitField& local,InMemoryBackend& store,PermitFluxRecord f){
    assert(sink.try_claim_slot(0,f.slot_gen,f.to_node_id).status.ok());
    FieldSlab s;s.header.origin_node_id=f.to_node_id; s.header.slab_seq=1; s.records.emplace_back(f);
    assert(store.append_slab(s).ok());assert(store.flush_and_sync().ok());
    assert(local.absorb_flux(f).ok());assert(local.confirm_slot_claim(0,f.slot_gen).ok());
  };
  accept(a,sa,pa[0]); accept(b,sb,pb[0]);
  std::cout<<"before propagation CMax="<<a.c_max()<<" conserved check per view="<<a.conserved_total()<<','<<b.conserved_total()<<" sum local_available="<<a.local_available()+b.local_available()<<'\n';
  auto la=a.try_acquire_slot(11000);auto lb=b.try_acquire_slot(11000);
  assert(la.ok()&&lb.ok());
  auto ra=sink.try_execute(TaskRecord{1,1,1,0,1},SinkFenceToken{2,make_epoch_gen(1,2),1,0,la.value.slot_gen},11000);
  auto rb=sink.try_execute(TaskRecord{2,1,2,0,2},SinkFenceToken{3,make_epoch_gen(1,3),2,0,lb.value.slot_gen},11000);
  assert(ra.status.code==StatusCode::SlotClaimConflict&&rb.status.ok());
  std::cout<<"both acquired locally, downstream slot checks=SlotClaimConflict,Ok\n";
  assert(a.release_slot(la.value).ok());assert(b.release_slot(lb.value).ok());
  assert(a.absorb_flux_batch(pb).ok());assert(b.absorb_flux_batch(pa).ok());
  std::cout<<"after propagation sum local_available="<<a.local_available()+b.local_available()<<'\n';
  // Busy slot independent of unrelated free slots in the library.
  PermitField p(PermitFieldConfig{2,3,5000,{1,2},2});
  InMemoryLinearizableSink other;
  for(auto f:p.snapshot_flux_records())assert(other.try_claim_slot(f.slot_id,f.slot_gen,f.to_node_id).status.ok());
  TaskRecord task{7,1,7,0,1};
  SinkFenceToken token{1,make_epoch_gen(1,1),1,0,sg};
  auto active=other.begin_execute(task,token,10000);assert(active.status.ok());token.execution_ticket=active.execution_ticket;
  assert(other.fence_bucket(1,make_epoch_gen(2,2)).ok());
  auto list=p.fence_failed_node(1,std::array<NodeId,1>{2},110000);
  assert(list.size()==2);
  for(auto f:list) {
    auto result=other.try_claim_slot(f.slot_id,f.slot_gen,f.to_node_id);
    if(f.slot_id==0)assert(result.status.code==StatusCode::InFlightConflict);else assert(result.status.ok());
    std::cout<<"split execution after bucket fence proposed slot="<<f.slot_id<<" claim="<<(result.status.ok()?"Ok":"InFlightConflict")<<'\n';
  }
  assert(other.complete_execute(task,token,110000).status.code==StatusCode::StaleGeneration);
  assert(other.try_claim_slot(0,list[0].slot_gen,2).status.ok());
  std::cout<<"after stale completion, slot=0 claim=Ok\n";
}
