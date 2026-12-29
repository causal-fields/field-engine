// Only reads the internal FIFO length. Build probe with g++ -fno-access-control against the stock library.
#include <field_engine/sink_interface.hpp>
#include <cassert>
#include <iostream>
using namespace field_engine;
int main(){
for(auto cap:{2ul,65536ul}) for(bool pin:{false,true}){
    InMemoryLinearizableSink sink({1000LL,250LL,cap});
    auto g=make_epoch_gen(1,1);
    assert(sink.try_claim_slot(0,g,1).status.ok());
    constexpr uint64_t n=100000;
    auto execute=[&](SeqNo seq, BucketId bucket){
        TaskRecord task{1,seq,seq,0,bucket,ChannelKind::Delayed,0,{}};
        SinkFenceToken fence{1,g,bucket,0,g};
        assert(sink.try_execute(task,fence,110000000LL).status.ok());
    };
    if(pin)execute(1,n+1);
    for(uint64_t i=1;i<=n;i++){
        execute(i+static_cast<uint64_t>(pin),i);
        assert(sink.advance_gc_watermark(i,g).ok());
        if(i==1000||i==n)std::cout<<"limit="<<cap<<" pinned="<<pin<<" W="<<i<<" entities="<<sink.settled_seq_entity_count()<<" outcomes="<<sink.settled_outcome_count()<<" fifo="<<sink.outcome_fifo_.size()<<"\n";
    }
    assert(sink.advance_gc_watermark(n+1,g).ok());std::cout<<"after final GC fifo="<<sink.outcome_fifo_.size()<<"\n";
}
}
