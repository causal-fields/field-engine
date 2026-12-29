#include <cassert>
#include <cstdint>
#include <iostream>
#include <memory>
#include <vector>
#include "field_engine/sink_interface.hpp"
#include "field_engine/permit_field.hpp"
#include "field_engine/storage_backend.hpp"
using namespace field_engine;
void simulate(unsigned slots, unsigned low, bool update_after) {
  unsigned n=4, ticks=1000;
  std::vector<NodeId> ids;
  for (unsigned id=1;id<=n;++id) ids.push_back(id);
  std::vector<std::unique_ptr<PermitField>> p(n+1);
  std::vector<InMemoryBackend> stores(n+1);
  InMemoryLinearizableSink sink;
  std::vector<unsigned> work(n+1,64), hits(n+1), tx(n+1);
  work[n]=0;
  UtcMs now=100000;
  for (auto id : ids) {
    p[id]=std::make_unique<PermitField>(PermitFieldConfig{id,slots,5000,ids,2});
    p[id]->seed_demand_turn_floor(static_cast<uint64_t>(now)<<16U);
    for(auto other:ids) if(other!=id) p[id]->note_peer_boot_id(other,1);
  }
  auto claim=[&](){
    unsigned available=0;
    for(auto id:ids) {
      for(auto &f:p[id]->unconfirmed_local_fluxes()) {
        assert(sink.try_claim_slot(f.slot_id,f.slot_gen,id).status.ok());
        assert(p[id]->confirm_slot_claim(f.slot_id,f.slot_gen).ok());
      }
      available+=p[id]->local_available();
      assert(p[id]->conserved_total()==slots);
    }
    assert(available==slots);
  };
  auto advertise=[&](){
    for(auto id:ids) {
      auto demand=p[id]->build_local_demand(work[id]);
      for(auto peer:ids) if(peer!=id) assert(p[peer]->update_demand(demand).ok());
    }
  };
  claim(); advertise();
  std::cout<<"CMax="<<slots<<" nodes="<<n<<" ready(last)="<<low<<" advertise="<<(update_after?"after":"before")<<"-receive ticks="<<ticks<<'\n';
  for(unsigned tick=1;tick<=ticks;tick++){
    now+=200;
    std::vector<PermitFluxRecord> sent;
    for(auto id:ids) {
      unsigned budget=std::min(work[id],slots*2U);
      for(unsigned i=0;i<budget;i++){
        auto result=p[id]->try_acquire_slot(now); if(!result.ok()) break;
        auto& l=result.value;
        uint64_t uid=static_cast<uint64_t>(id)*100000000+hits[id]+1;
        TaskRecord task{uid,1,uid,0,id};
        SinkFenceToken token{id,make_epoch_gen(1,id),id,l.slot_id,l.slot_gen};
        assert(sink.try_execute(task,token,now).status.ok());
        assert(p[id]->release_slot(l).ok()); ++hits[id]; if(id==n && low==1)work[n]=0;
      }
      auto out=p[id]->transfer_idle_slots_to_demands_durable(work[id],[&](std::span<const PermitFluxRecord> fluxes, bool& appended){
        FieldSlab slab; slab.header.origin_node_id=id; slab.header.slab_seq=tick; slab.header.created_utc_ms=now;
        for(const auto& f:fluxes) slab.records.emplace_back(f);
        auto st=stores[id].append_slab(slab); appended=st.ok();
        return st.ok()?stores[id].flush_and_sync():st;
      });
      assert(out.ok());
      for(auto f:out.value) {sent.push_back(f); ++tx[f.to_node_id];}
    }
    if (tick==1) {work[n]=low;} if(!update_after) advertise();
    for(auto id:ids) assert(p[id]->absorb_flux_batch(sent).ok());
    claim();
    if(update_after) advertise();
    if(tick<=5){
      std::cout<<"  tick "<<tick;
      for(auto& f:sent) std::cout<<' '<<f.from_node_id<<"->"<<f.to_node_id;
      std::cout<<'\n';
    }
  }
  for(auto id:ids) std::cout<<"  id="<<id<<" executed="<<hits[id]<<" received="<<tx[id]<<'\n';
}
int main(){for(bool after:{true,false})for(unsigned c:{4u,16u})for(unsigned last:{1u,64u})simulate(c,last,after);}
