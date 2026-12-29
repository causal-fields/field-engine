#include <cassert>
#include <unistd.h>
#include "field_engine/sync_protocol.hpp"
#include "field_engine/state_field.hpp"
#include <iostream>
#include "field_engine/permit_field.hpp"
#include "field_engine/sink_interface.hpp"
#include "field_engine/storage_backend.hpp"
using namespace field_engine;
constexpr UtcMs now=100000;
PermitFieldConfig cfg(NodeId id){return {id,4,5000,{1,2,3,4},2};}
void initialize(PermitField& local, NodeId id, InMemoryLinearizableSink& sink,UtcMs start=now) {
  local.seed_demand_turn_floor(static_cast<uint64_t>(start)<<16);
  for(NodeId n=1;n<5;n++) if(n!=id)local.note_peer_boot_id(n,100+n);
  for (const auto& f:local.unconfirmed_local_fluxes()) {
    assert(sink.try_claim_slot(f.slot_id,f.slot_gen,id).status.ok());
    assert(local.confirm_slot_claim(f.slot_id,f.slot_gen).ok());
  }
}
auto give(PermitField& p, uint32_t work, InMemoryBackend& storage) {
  auto result=p.transfer_idle_slots_to_demands_durable(work,[&](std::span<const PermitFluxRecord> rows, bool& appended){
    FieldSlab s; s.header.origin_node_id=rows.front().from_node_id; s.header.slab_seq=1; s.header.created_utc_ms=now;
    for(auto &r:rows)s.records.emplace_back(r);
    auto st=storage.append_slab(s); appended=st.ok(); return st.ok()?storage.flush_and_sync():st;
  });
  assert(result.ok()); return result.value;
}
bool equal_fluxes(const PermitField& x,const PermitField& y) {
  auto a=x.snapshot_flux_records(), b=y.snapshot_flux_records();
  if(a.size()!=b.size())return false;
  for(unsigned i=0;i<a.size();++i){
    auto key=[](auto f){return std::tuple{f.slot_id,f.slot_gen,f.slot_handoff_seq,f.local_permit_turn,f.from_node_id,f.to_node_id};};
    if(key(a[i])!=key(b[i]))return false;
  }
  return true;
}
int main(){
  InMemoryLinearizableSink sink;
  PermitField A(cfg(1)),B(cfg(2)),C(cfg(3)),D(cfg(4)),E(cfg(4)),R(cfg(4));
  InMemoryBackend sa,sb,sd,se,sr;
  initialize(A,1,sink);initialize(B,2,sink);initialize(C,3,sink);initialize(D,4,sink);initialize(E,4,sink);
  auto req=B.build_local_demand(2);
  assert(req.wanted_permits==1);
  for(auto provider : {&A,&D,&E})assert(provider->update_demand(req).ok());
  auto ab=give(A,0,sa);
  assert(ab.size()==1 && ab[0].to_node_id==2);
  assert(B.absorb_flux_batch(ab).ok()); initialize(B,2,sink);
  assert(B.update_demand(C.build_local_demand(2)).ok());
  auto bc=give(B,0,sb);
  assert(bc.size()==1 && bc[0].to_node_id==3 && bc[0].slot_id==ab[0].slot_id);
  assert(C.absorb_flux_batch(bc).ok());initialize(C,3,sink);
  assert(D.absorb_flux_batch(ab).ok());assert(D.absorb_flux_batch(bc).ok());
  assert(E.absorb_flux_batch(bc).ok());assert(E.absorb_flux_batch(ab).ok());
  assert(R.absorb_flux_batch(D.snapshot_flux_records()).ok());
  initialize(R,4,sink,now+20);
  assert(R.update_demand(req).ok());
  assert(equal_fluxes(D,E)&&equal_fluxes(D,R));
  std::cout<<"same ledger=true, B originally requested="<<req.wanted_permits<<", slot="<<ab[0].slot_id<<" 1->2->3"<<'\n';
  auto report=[&](const char* label,PermitField& p, InMemoryBackend& s){
    auto pending=p.peer_demand_for(2)->wanted_permits;auto out=give(p,0,s);
    std::cout<<label<<" cached_B_demand="<<pending<<" new_grant_to_B="<<out.size();
    if(!out.empty())std::cout<<" same_turn="<<(out.front().local_permit_turn==req.local_permit_turn)<<" slot="<<out.front().slot_id;
    std::cout<<'\n';
  };
  for (bool reversed:{false,true}) {
    char dir[]="permit-slabs-XXXXXX";
    assert(mkdtemp(dir));
    {
      SlabFileBackend db(SlabFileBackendConfig{dir});
      for (auto f : {reversed ? bc[0] : ab[0], reversed ? ab[0] : bc[0]}) {
        FieldSlab s; s.header.origin_node_id=f.from_node_id; s.header.slab_seq=1; s.header.created_utc_ms=now;
        s.records.emplace_back(f);
        assert(db.append_slab(s).ok()); assert(db.flush_and_sync().ok());
      }
    }
    SlabFileBackend db(SlabFileBackendConfig{dir});
    PermitField recovered(cfg(4)); StateField state;
    auto result=db.recover([&](const FieldSlab& slab){
      assert(state.join_slab_for_recovery(slab).ok());
      for(const auto& rec: slab.records)assert(recovered.absorb_flux(std::get<PermitFluxRecord>(rec)).ok());
      return Status::Ok();
    });
    assert(result.ok()&&result.value.slabs_loaded==2);
    SyncProtocolConfig conf{};conf.local_node_id=4; conf.local_boot_id=500; conf.cluster_members={1,2,3,4};
    SyncCoordinator coord(conf,false);
    assert(coord.restore_recovered_state(state,recovered,0,{},now+20).ok()&&coord.can_participate_in_writes());
    initialize(recovered,4,sink,now+20);assert(recovered.update_demand(req).ok());assert(equal_fluxes(D,recovered));
    InMemoryBackend outgoing;report(reversed?"disk-restart-reversed":"disk-restart-forward",recovered,outgoing);
  }
  report("forward",D,sd);report("reversed",E,se);report("snapshot+seed+old_demand",R,sr);
}
