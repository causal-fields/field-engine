#include <field_engine/state_field.hpp>
#include <field_engine/field_slab.hpp>
#include <iostream>
#include <cassert>
#include <algorithm>
#include <map>
using namespace field_engine;
using namespace std;
FieldSlab snapshot(const StateField &state,NodeId node,SlabSeq seq,int64_t created) {
    auto r=state.export_snapshot_slab(node,HorizonLane::Near,seq,created);
    assert(r.ok()); auto encoded=encode_slab(r.value);assert(encoded.ok());
    auto decoded=decode_slab(encoded.value);assert(decoded.ok()); return decoded.value;
}
char orient(const StateField &q) {
    if (q.can_settle_execution(1,2))return 'E';
    if (q.can_settle_revocation(1,2))return 'R';
    return '?';
}
void replay(uint64_t prior_cv,uint64_t key) {
    StateFieldConfig cfg{1000,250,5000,8};
    StateField q(cfg),r(cfg);
    TaskRecord first{1,1,101,7,10,ChannelKind::Delayed,prior_cv,{}};
    TaskRecord next{1,2,102,key,50,ChannelKind::Delayed,2,{}};
    assert(q.submit_task(first,1000).ok());auto prior=q.record_settlement(1,1,10300);assert(prior.ok());
    auto W=snapshot(q,1,1,10301);
    FieldSlab settlement;settlement.header.origin_node_id=1;settlement.records.emplace_back(prior.value);
    assert(r.join_slab(settlement).ok());assert(r.submit_task(next,10302).ok());
    auto T=snapshot(r,2,1,10303);
    assert(q.close_entity(1,10304).ok());
    auto pre=snapshot(q,1,2,10305);
    (void)q.prune_settled_buckets(10,15304);
    auto C=snapshot(q,1,3,15305);
    if (C.records.empty())C=pre;
    map<char,FieldSlab> input{{'C',C},{'W',W},{'T',T}};
    string order="CTW";
    StateField p1(cfg),p2(cfg);
    cout<<"actual snapshots oldver="<<prior_cv<<" key2="<<key<<" ";
    do{
        StateField s(cfg);s.set_confirmed_gc_watermark(10);
        for (auto ch:order)assert(s.join_slab_for_recovery(input.at(ch)).ok());
        assert(s.finish_recovery_replay(51000).ok());
        if(order=="CTW")p1=s;
        if(order=="TWC")p2=s;
        auto choice=orient(s); auto count=s.active_coalesce_watermarks().size();
        assert((choice=='E')==(s.collect_due_tasks(51000,10).size()==1));
        assert((choice=='R')==(s.collect_settleable_revokes(51000,10).size()==1));
        for (int i=0;i<5;++i)for(auto ch:order)assert(s.join_slab(input.at(ch)).ok());
        assert(orient(s)==choice);assert(count==s.active_coalesce_watermarks().size());
        cout<<order<<"="<<choice<<count<<" ";
    }while(next_permutation(order.begin(),order.end()));
    auto p1snap=snapshot(p1,3,1,51001);auto p2snap=snapshot(p2,4,1,51001);
    assert(p1.join_slab(p2snap).ok());assert(p2.join_slab(p1snap).ok());
    cout<<"exchange -> "<<orient(p1)<<p1.active_coalesce_watermarks().size()<<"/"<<orient(p2)<<p2.active_coalesce_watermarks().size()<<"\n";
}
int main(){replay(9,7);replay(1,7);replay(1,8);}
