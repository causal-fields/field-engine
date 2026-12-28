#include "field_engine/permit_field.hpp"
#include "field_engine/field_slab.hpp"
#include "field_engine/storage_backend.hpp"
#include <filesystem>
#include <cassert>
using namespace field_engine;
int main(int argc,char** argv){
  assert(argc==3);
  NodeId node = std::stoi(argv[2]);
  FieldSlab slab{};slab.header.origin_node_id=node;slab.header.slab_seq=1;
  if (node==1) {
     slab.records.emplace_back(TaskRecord{7,2,702,0,60,ChannelKind::Delayed,0,{}});
     slab.records.emplace_back(TaskRecord{8,1,801,0,60,ChannelKind::Delayed,0,{}});
     slab.records.emplace_back(OwnershipLeaseRecord{60,1,make_epoch_gen(1,1),{{7,2},{8,1}}});
  } else {
     slab.records.emplace_back(EntityCursorRecord{7,1,false,0,0});
  }
  PermitField pf({node,16,5000,{1,2}});
  for (auto& rec : pf.snapshot_flux_records()) slab.records.emplace_back(rec);
  std::filesystem::create_directories(argv[1]);
  SlabFileBackend b({argv[1]}); assert(b.append_slab(slab).ok()); assert(b.flush_and_sync().ok());
}
