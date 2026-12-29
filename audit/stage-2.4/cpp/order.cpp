#include <field_engine/state_field.hpp>
#include <field_engine/sink_interface.hpp>
#include <cassert>
#include <iostream>
#include <algorithm>
using namespace field_engine;
FieldSlab pack(NodeId node, SlabSeq seq, SlabRecord rec){
    FieldSlab s{}; s.header.origin_node_id=node; s.header.slab_seq=seq;
    s.header.lane_id=static_cast<uint8_t>(HorizonLane::Near);
    s.header.created_utc_ms=1000; s.records.emplace_back(rec);
    auto enc=encode_slab(s);assert(enc.ok());auto dec=decode_slab(enc.value);assert(dec.ok());return dec.value;
}
void replay(std::string order,unsigned oldv, BucketId W, bool explicit_wm){
    constexpr UtcMs now=50000;
    TaskRecord a{7,1,101,5,10,ChannelKind::Delayed,oldv,{}};
    TaskRecord b{7,2,102,5,11,ChannelKind::Delayed,2,{}};
    StateField producer;
    assert(producer.submit_task(a,1000).ok()&&producer.submit_task(b,1100).ok());
    InMemoryLinearizableSink sink;
    auto g=make_epoch_gen(1,1);
    assert(sink.try_claim_slot(0,g,1).status.ok());
    SinkFenceToken f{1,g,10,0,g};
    assert(sink.try_execute(a,f,now).status.ok());
    auto c=producer.record_settlement(7,1,now); assert(c.ok());
    auto A=pack(2,1,a),B=pack(2,2,b),C=pack(1,1,c.value);
    StateField replica;replica.set_confirmed_gc_watermark(W);
    if(W)assert(sink.advance_gc_watermark(W,g).ok());
    if(order=="JOIN"){
        auto ac=join_slabs(A,C,W);assert(ac.ok());auto acb=join_slabs(ac.value,B,W);
        assert(acb.ok()&&replica.join_slab(acb.value).ok());
    }else{
        for(unsigned i=0;i<3;i++)for(char x:order)assert(replica.join_slab(x=='A'?A:x=='B'?B:C).ok());
    }
    if(explicit_wm){
        auto full=producer.export_snapshot_slab(2,HorizonLane::Near,3,now);assert(full.ok());
        assert(replica.join_slab(full.value).ok());
    }
    f.bucket_id=11;
    auto e=replica.collect_due_tasks(now,8);auto r=replica.collect_settleable_revokes(now,8);
    assert(e.size()+r.size()==1);
    auto verdict=e.empty()?sink.try_revoke(r.at(0),f,now):sink.try_execute(e.at(0),f,now);
    assert(verdict.status.ok()&&sink.query_settled_seq(7)==2);
    std::cout<<"oldv="<<oldv<<" W="<<W<<" add_full="<<explicit_wm<<" order="<<order<<" wm="<<replica.coalesce_watermark_count()<<" settled2="<<(e.empty()?"Revoked":"Executed")<<"\n";
}
int main(){
    for(unsigned v:{9,1})for(unsigned w:{0,9,10})for(bool full:{false,true}){
        std::string order="ABC";do{replay(order,v,w,full);}while(std::next_permutation(order.begin(),order.end()));
        replay("JOIN",v,w,full);
    }
}
