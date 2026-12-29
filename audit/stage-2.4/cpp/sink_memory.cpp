#include <cassert>
#include <cstdio>
#include <malloc.h>
#include "field_engine/sink_interface.hpp"
using namespace field_engine;
constexpr unsigned iterations=250000U;
constexpr BucketId later=iterations+1ULL;
constexpr UtcMs now=(later+2)*1000;
void run(bool far_first) {
  InMemoryLinearizableSinkConfig cfg{};cfg.max_diagnostic_outcomes=2;
  InMemoryLinearizableSink sink(cfg);
  auto gen=make_epoch_gen(1,1), sg=make_slot_gen(0,1);
  assert(sink.try_claim_slot(0,sg,1).status.ok());
  auto execute=[&](EntityId id, SeqNo seq, BucketId b){
    TaskRecord t{id,seq,b,0,b};
    SinkFenceToken f{1,gen,b,0,sg};
    assert(sink.try_execute(t,f,now).status.ok());
    assert(sink.query_outcome(id,seq)==TerminalOutcome::Executed);
  };
  auto show=[&](unsigned i) {
    auto stat=mallinfo2();
    std::printf("late_first=%d step=%u live_allocator_bytes=%zu\n",far_first,i,stat.uordblks+stat.hblkhd);
  };
  if(far_first) execute(2,1,later);
  show(0);
  for(unsigned i=1;i<=iterations;i++) {
    execute(1,i,i);assert(sink.advance_gc_watermark(i,gen).ok());
    assert(sink.query_outcome(1,i)==TerminalOutcome::Pending);
    if(far_first)assert(sink.query_outcome(2,1)==TerminalOutcome::Executed);
    if(i%50000==0)show(i);
  }
  if(!far_first)execute(2,1,later);
  assert(sink.advance_gc_watermark(later,gen).ok());
  show(iterations+1);
}
int main(){run(false); run(true);}
