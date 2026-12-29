#include <field_engine/sync_protocol.hpp>
#include <cassert>
#include <iostream>
using namespace field_engine;
int main(){
 OriginBootTable t;
 auto observe=[&](uint64_t id,bool direct){
  auto r=t.observe_boot(2,id,direct);
  std::cout<<(direct?"direct":"relay")<<" id="<<id<<" accepted="<<r.accepted<<" reset="<<r.state_reset_required<<" verified="<<t.verified_boot_for(2)<<"\n";
 };
 observe(500,false);observe(400,true);observe(600,false);observe(600,true);observe(500,false);observe(600,false);
 auto test=[](bool seen,unsigned high,bool ooo){
   bool yes=can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced,seen,1,high,ooo);
   std::cout<<"fenced seen="<<seen<<" contiguous=1 high="<<high<<" pending="<<ooo<<" exclude="<<yes<<"\n";
 };
 test(false,1,false);test(true,1,false);test(true,2,false);test(true,1,true);
 OriginBootTable a;
 auto slab=[](unsigned id){FieldSlab s{};s.header.origin_node_id=2;s.header.slab_seq=1;s.header.lane_id=static_cast<uint8_t>(HorizonLane::Near);s.records.emplace_back(TaskRecord{id,1,id,0,7});return s;};
 auto old=slab(11),fresh=slab(22);
 a.note_wal_slab_present(old);a.mark_unverified_disk(2);assert(!a.wal_floor_for(2,0).has_value());
 auto r=a.observe_boot(2,20,true);assert(r.accepted&&r.state_reset_required);
 auto floor=a.wal_floor_for(2,20);assert(floor.has_value());
 a.note_wal_slab_present(fresh);
 std::vector<FieldSlab> rows={old,fresh};auto result=select_verified_wal_pull_slabs(rows,2,*floor,1,1,2);
 assert(result.size()==1);
 std::cout<<"wal current eid="<<std::get<TaskRecord>(result.front().records[0]).entity_id<<" near_floor="<<floor->near_wal_index<<"\n";
}
