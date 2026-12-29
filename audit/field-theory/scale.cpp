#include <field_engine/state_field.hpp>
#include <field_engine/sync_protocol.hpp>
#include <field_engine/permit_field.hpp>
#include <field_engine/storage_backend.hpp>
#include <iostream>
#include <cassert>
using namespace field_engine;
int main(){
    StateField sf;
    SyncProtocolConfig cfg{};
    cfg.local_node_id=1;cfg.local_boot_id=90;cfg.cluster_members={1,2,3};
    SyncCoordinator sc(cfg,true);
    InMemoryBackend mem;
    PermitField pf({1,16,5000,{1,2,3}});
    assert(sc.bootstrap_initial_cluster(0).ok());
    const size_t cap=cfg.max_udp_payload_bytes*cfg.reassembly_config.max_fragments_per_slab;
    std::cout<<"max_bytes="<<cap<<"\n";
    unsigned count=0;
    for(unsigned target:{0,1,1000,10000,29946,29947,30000}){
        while(count<target){
            ++count;
            assert(sf.record_settlement(count,1,1000).ok());
            assert(sf.close_entity(count,1100).ok());
        }
        (void)sf.prune_settled_buckets(10,4000000);
        auto result=sf.export_snapshot_slab(1,HorizonLane::Near,1,4000001);
        assert(result.ok());
        auto& slab=result.value;
        slab.header.flags=1;
        for(auto pf_rec:pf.snapshot_flux_records()) slab.records.emplace_back(pf_rec);
        const auto bytes=encode_slab(slab);
        assert(bytes.ok());
        auto frames=sc.prepare_durable_outbound(mem,slab,UdpMessageKind::SlabChunk);
        std::cout<<"closed="<<count<<" active="<<sf.active_entity_count()<<" records="<<slab.records.size()<<" bytes="<<bytes.value.size()<<" required="<<(bytes.value.size()+cfg.max_udp_payload_bytes-1)/cfg.max_udp_payload_bytes<<" frames="<<frames.value.size()<<" ok="<<frames.ok()<<" InvalidArgument="<<(frames.status.code==StatusCode::InvalidArgument)<<"\n";
    }
}
