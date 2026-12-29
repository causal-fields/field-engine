#include <field_engine/state_field.hpp>
#include <field_engine/sink_interface.hpp>
#include <cassert>
#include <iostream>
using namespace field_engine;
int main(){
    for(unsigned n:{1U,1000U}) for(bool distinct:{false,true}){
        StateField sf;
        InMemoryLinearizableSink sink;
        auto g=make_epoch_gen(1,1);
        assert(sink.try_claim_slot(0,g,1).status.ok());
        for(unsigned i=1;i<=n;++i){
            BucketId b=distinct?i:1;
            TaskRecord t{7,i,i,5,b,ChannelKind::Delayed,i,{}};
            assert(sf.submit_task(t,100).ok());
            SinkFenceToken f{1,g,b,0,g};
            assert(sink.try_execute(t,f,2000000).status.ok());
            assert(sf.record_settlement(7,i,2000000).ok());
        }
        auto emit=[&](unsigned w){
            auto s=sf.export_snapshot_slab(1,HorizonLane::Near,1,2000001);
            assert(s.ok());
            auto bytes=encode_slab(s.value);assert(bytes.ok());
            std::cout<<"N="<<n<<" distinct_buckets="<<distinct<<" W="<<w<<" active="<<sf.active_entity_count()<<" wm="<<sf.coalesce_watermark_count()<<" snapshot="<<bytes.value.size()<<"\n";
        };
        emit(0);
        assert(sink.advance_gc_watermark(n,g).ok());
        (void) sf.prune_settled_buckets(n,2000001);emit(n);
    }
}
