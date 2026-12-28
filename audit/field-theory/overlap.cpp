#include "field_engine/state_field.hpp"
#include "field_engine/permit_field.hpp"
#include "field_engine/sync_protocol.hpp"
#include <cstdio>
#include <cassert>
using namespace field_engine;
int main(){
  for (bool flipped:{false,true}) {
    SyncProtocolConfig cfg{};cfg.local_node_id=1;cfg.cluster_members={1,2};
    PermitField pf({1,16,5000,{1,2}});
    SyncCoordinator sync(cfg,true);
    ObserverBootstrapSnapshot snap{};
    snap.verified_from_cluster_and_sink=true;snap.observed_gc_watermark=30;
    snap.permit_flux_ledger=pf.snapshot_flux_records();
    TaskRecord task{7,1,701,0,60,ChannelKind::Delayed,0,{}};
    RevokeTombstoneRecord revoke{7,1,701,20,1000,RevokeReason::ExplicitCancel};
    StateField s;
    if (!flipped){
     assert(s.submit_revoke(revoke).ok()); snap.unsettled_tasks.push_back(task);
    } else {
     assert(s.submit_task(task,0).ok()); snap.unsettled_revokes.push_back(revoke);
    }
    auto res=sync.complete_observer_bootstrap(snap,s,pf);
    std::printf("flipped=%d accepted=%d active=%d before_repeat=(T%zu R%zu) ",flipped,res.ok(),sync.can_participate_in_writes(),s.unsettled_tasks().size(),s.unsettled_revokes().size());
    FieldSlab repeated{};repeated.records.emplace_back(task);
    assert(s.join_slab(repeated).ok());
    std::printf("after_repeat=(T%zu R%zu)\n",s.unsettled_tasks().size(),s.unsettled_revokes().size());
  }
}
