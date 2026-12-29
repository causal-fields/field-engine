#include <field_engine/state_field.hpp>
#include <field_engine/sync_protocol.hpp>
#include <cassert>
#include <iostream>
using namespace field_engine;
int main(){
 StateFieldConfig cfg{};cfg.entity_cursor_retire_ttl_ms=100;
 for(unsigned n:{1u,1000u}){
  StateField base(cfg);
  for(EntityId i=1;i<=n;i++)assert(base.record_settlement(i,1,10000).ok());
  auto prior=base.export_snapshot_slab(2,HorizonLane::Near,1,10000);assert(prior.ok());
  SyncProtocolConfig sc{};sc.local_node_id=1;sc.cluster_members={1,2,3};
  SyncCoordinator coord(sc,true);assert(coord.bootstrap_initial_cluster(0).ok());
  auto h=coord.build_fence_handoff(3,{10},base); assert(h.size()==1);
  auto slabs=coord.build_mtu_bounded_fence_slabs(h,{},base,HorizonLane::Near,10010);assert(slabs.ok());
  for(auto &s:slabs.value){
   auto b=encode_slab(s);assert(b.ok());auto d=decode_slab(b.value);assert(d.ok());s=d.value;
  }
  for(EntityId i=1;i<=n;i++)assert(base.close_entity(i,20000).ok());
  for(int path=0;path<4;path++){
   auto copy=base;
   auto send=[&]{for(auto &s:slabs.value)assert(copy.join_slab(s).ok());};
   if(path==1)send();
   (void)copy.prune_settled_buckets(10,21000);
   if(path==2)send();
   if(path==3)assert(copy.join_slab(prior.value).ok());
   (void)copy.prune_settled_buckets(100,2200000);
   auto snap=copy.export_snapshot_slab(1,HorizonLane::Near,2,2200001);assert(snap.ok());
   auto bytes=encode_slab(snap.value);assert(bytes.ok());
   std::cout<<"n="<<n<<" mode="<<(path==0?"none":path==1?"early-carrier":path==2?"late-carrier":"late-open-cursors")<<" leases="<<copy.all_bucket_leases().size()<<" active="<<copy.active_entity_count()<<" known="<<copy.known_seq_vector().size()<<" bytes="<<bytes.value.size()<<"\n";
  }
 }
}
