// Exercise the benchmark's transport with two ordinary local peers, no wire modifications.
#define main original_node_main
#include "benchmarks/field_engine_node.cpp"
#undef main
#include <cassert>
#include <iostream>
int main(int argc,char**argv){
 assert(argc==3);
 std::signal(SIGPIPE,SIG_IGN);
 Endpoint ep1{},ep2{};assert(parse_host_port(argv[1],ep1));assert(parse_host_port(argv[2],ep2));
 PeerMeshTransport left,right;
 assert(left.open(PeerTransportMode::Tcp,ep1,{{2,ep2}}));
 assert(right.open(PeerTransportMode::Tcp,ep2,{{1,ep1}}));
 NodeMetrics x,y;
 std::vector<ReceivedPeerFrame> rx;
 for(int k=0;k<100;k++){left.poll_and_receive(2,rx,x);right.poll_and_receive(2,rx,y);}
 SyncProtocolConfig cfg{};cfg.local_node_id=1;cfg.local_boot_id=11;cfg.cluster_members={1,2};
 SyncCoordinator sender(cfg,true);assert(sender.bootstrap_initial_cluster(0).ok());
 cfg.local_node_id=2;cfg.local_boot_id=12;
 SyncCoordinator receiver(cfg,true);assert(receiver.bootstrap_initial_cluster(0).ok());
 FieldSlab slab;slab.header.origin_node_id=1;slab.header.slab_seq=1;slab.header.created_utc_ms=now_utc_ms();
 slab.header.flags=kSlabFlagFullStateSnapshot;
 for(uint64_t i=1;i<=6000;i++){
   TaskRecord t{i,1,i,0,10};t.payload.assign(1024,1);slab.records.emplace_back(std::move(t));
 }
 PermitField pf({1,2,5000,{1,2},2});for(auto f:pf.snapshot_flux_records())slab.records.emplace_back(f);
 auto snap=sender.prepare_chunked_recovery_frames(slab);assert(snap.ok());const auto total=snap.value.size();
 left.send_recovery_snapshot_reply(2,{},false,std::move(snap.value),x);
 std::cout<<"snapshot_frames="<<total<<" pending="<<left.has_pending_snapshot(2)<<"\n";
 FieldSlab inc;inc.header.origin_node_id=1;inc.header.slab_seq=2;inc.header.created_utc_ms=now_utc_ms();inc.records.emplace_back(TaskRecord{6001,1,6001,0,11});
 InMemoryBackend store;
 auto delta=sender.prepare_durable_outbound(store,inc,UdpMessageKind::SlabChunk);assert(delta.ok());
 auto send_control=[&](){auto fr=sender.prepare_control_frame(UdpMessageKind::Heartbeat,encode_frontier_heartbeat(FrontierHeartbeatPayload{}));assert(fr.ok());left.broadcast_single_frame(fr.value,x);};
 send_control();left.broadcast_datagrams(delta.value,x);
 size_t count=0,nt=0,nc=0,err=0;
 auto drain=[&](size_t expected){
  auto start=now_mono_ms();int quiet=0;
  while(now_mono_ms()-start<5000){
   left.poll_and_receive(0,rx,x);right.poll_and_receive(2,rx,y);
   for(const auto &r:rx){
    auto v=receiver.verify_and_decode_inbound(r.bytes,now_utc_ms());
    if(!v.ok()){++err;continue;}
    if(v.value.header.kind==static_cast<uint8_t>(UdpMessageKind::Heartbeat))++nc;
    if(r.bytes==delta.value.front())++nt;
    ++count;
   }
   if(count>=expected&&rx.empty()&&++quiet>=20)break;
  }
  std::cout<<"frames="<<count<<" heartbeat="<<nc<<" initial_delta="<<nt<<" rejected="<<err<<" pending="<<left.has_pending_snapshot(2)<<"\n";
 };
 drain(total);
 send_control();
 auto retry=sender.prepare_read_only_slab_frames(inc,UdpMessageKind::SlabChunk);assert(retry.ok());
 delta=retry;left.broadcast_datagrams(retry.value,x);
 drain(total+2);
}
