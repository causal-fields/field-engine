#include <cassert>
#include <iostream>
#include "field_engine/sink_interface.hpp"
#include "field_engine/permit_field.hpp"
using namespace field_engine;
int main(){
    const PermitFieldConfig cfg{1,3,5000,{1,2}};
    PermitField original(cfg);
    InMemoryLinearizableSink sink;
    auto claim=[&](PermitField& p){
        for(auto slot:p.snapshot_flux_records()) if(slot.to_node_id==1) {
            assert(sink.try_claim_slot(slot.slot_id,slot.slot_gen,1).status.ok());
            assert(p.confirm_slot_claim(slot.slot_id,slot.slot_gen).ok());
        }
    };
    claim(original);
    const PermitDemand want{2,1,7};
    assert(original.update_demand(want).ok());
    auto first=original.transfer_idle_slot_to_highest_demand();
    assert(first.ok());
    assert(sink.try_claim_slot(first.value.slot_id,first.value.slot_gen,2).status.ok());
    assert(original.update_demand(want).ok());
    assert(!original.transfer_idle_slot_to_highest_demand().ok());
    FieldSlab data{};
    data.header.origin_node_id=1;
    data.header.slab_seq=4;
    for (auto flux:original.snapshot_flux_records()) data.records.emplace_back(flux);
    auto saved=encode_slab(data); assert(saved.ok());
    auto replay=decode_slab(saved.value); assert(replay.ok());
    PermitField restored(cfg);
    for(auto& record:replay.value.records) assert(restored.absorb_flux(std::get<PermitFluxRecord>(record)).ok());
    claim(restored);
    assert(restored.update_demand(want).ok());
    auto duplicate = restored.transfer_idle_slot_to_highest_demand();
    std::cout<<"turn=7 wanted=1 original_grant_slot="<<first.value.slot_id<<" live_duplicate_accepted=0 post_restore_duplicate_accepted="<<duplicate.ok()<<" next_grant_slot="<<duplicate.value.slot_id<<" total="<<restored.conserved_total()<<"\n";
}
