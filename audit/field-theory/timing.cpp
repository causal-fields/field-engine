// Maturity of revocation vs execution. No changes to the core.
#include <cassert>
#include <iostream>
#include "field_engine/sink_interface.hpp"
#include "field_engine/state_field.hpp"
#include "field_engine/permit_field.hpp"
#include "field_engine/sync_protocol.hpp"
using namespace field_engine;
using std::cout;
TaskRecord task(EntityId e,SeqNo s,BucketId b){
    return {e,s,100*e+s,0,b,ChannelKind::Delayed,0,{}};
}
RevokeTombstoneRecord cancel(TaskRecord t,UtcMs now){
    return {t.entity_id,t.seq,t.task_id,t.due_bucket,now,RevokeReason::ExplicitCancel};
}
SinkFenceToken token(NodeId n,BucketId b,SlotId slot=0){
    return {n,make_epoch_gen(1,n),b,slot,make_slot_gen(0,n)};
}
void claim(InMemoryLinearizableSink& sink,SinkFenceToken f){
    assert(sink.try_claim_slot(f.permit_slot_id,f.permit_slot_gen,f.owner_node_id).status.ok());
}
void early(){
    StateField s({1000,250,5000,10});
    InMemoryLinearizableSink sink;
    auto t=task(1,1,10); auto r=cancel(t,2000);
    assert(s.submit_task(t,1000).ok() && s.submit_task(task(1,2,1),1001).ok());
    assert(s.submit_revoke(r).ok());
    auto revs=s.collect_settleable_revokes(2000,10);
    bool success=false;
    if(!revs.empty()){
        success=sink.try_revoke(revs.front(),token(1,10),2000).status.ok();
        if(success) assert(s.record_settlement(1,1,2000).ok());
    }
    auto next=s.collect_due_tasks(2000,10);
    cout<<"delay now_ms=2000 seal_ms=10250 revoked="<<success
        <<" successor_ready="<<(!next.empty() && next.front().seq==2)<<'\n';
}

int main(){
    early();
}
