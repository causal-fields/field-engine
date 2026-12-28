#include <field_engine/state_field.hpp>
#include <field_engine/field_slab.hpp>
#include <iostream>
#include <cassert>
#include <algorithm>
#include <string>
#include <map>
using namespace field_engine;
using namespace std;
FieldSlab pack(const SlabRecord &r) {
    FieldSlab s;
    s.header.origin_node_id=1;
    s.header.slab_seq=1;
    s.records.push_back(r);
    return s;
}
FieldSlab wire(const FieldSlab &in) {
    auto e=encode_slab(in); assert(e.ok());
    auto d=decode_slab(e.value); assert(d.ok());
    return d.value;
}
FieldSlab snapshot(const StateField &state, int64_t created=15303) {
    auto r=state.export_snapshot_slab(1,HorizonLane::Near,42,created);
    assert(r.ok());return wire(r.value);
}
char orient(const StateField &q) {
    if (q.can_settle_execution(1,2))return 'E';
    if (q.can_settle_revocation(1,2))return 'R';
    return '?';
}
void mergeCases(uint64_t oldver,uint64_t key) {
    StateFieldConfig cfg{1000,250,5000,8};
    StateField q(cfg);
    TaskRecord first{1,1,101,7,10,ChannelKind::Delayed,oldver,{}};
    TaskRecord next{1,2,102,key,50,ChannelKind::Delayed,2,{}};
    assert(q.submit_task(first,1000).ok());
    const auto wm=q.active_coalesce_watermarks().at(0);
    assert(q.record_settlement(1,1,10300).ok());
    auto c=q.close_entity(1,10302);assert(c.ok());
    (void)q.prune_settled_buckets(10,15302);
    const auto after=snapshot(q,15303);
    const auto before=wire(pack(c.value));
    const auto C=after.records.empty()?before:after;
    const auto W=wire(pack(wm));
    const auto T=wire(pack(next));
    auto combined=wire(pack(next)); combined.records.push_back(wm); combined=wire(combined);
    StateField a(cfg),b(cfg);
    a.set_confirmed_gc_watermark(10);b.set_confirmed_gc_watermark(10);
    assert(a.join_slab(combined).ok()&&a.join_slab(C).ok());
    assert(b.join_slab(C).ok()&&b.join_slab(combined).ok());
    auto cd=join_slabs(C,combined);auto dc=join_slabs(combined,C);
    assert(cd.ok()&&dc.ok()&&encode_slab(cd.value).value==encode_slab(dc.value).value);
    StateField z(cfg);z.set_confirmed_gc_watermark(10);assert(z.join_slab(wire(cd.value)).ok());
    cout<<"v1="<<oldver<<" key2="<<key<<" (2 slabs) [WT,C]="<<orient(a)<<a.active_coalesce_watermarks().size()<<" [C,WT]="<<orient(b)<<b.active_coalesce_watermarks().size()<<" joined="<<orient(z)<<z.active_coalesce_watermarks().size()<<"\n";
    const auto cm=join_slabs(C,W);assert(cm.ok());
    const auto m=join_slabs(cm.value,T);assert(m.ok());
    const auto mt=join_slabs(W,T);assert(mt.ok());
    const auto m2=join_slabs(C,mt.value);assert(m2.ok());
    assert(encode_slab(m.value).value==encode_slab(m2.value).value);
    map<char,FieldSlab> input{{'C',C},{'W',W},{'T',T}};
    string order="CTW";
    cout<<"v1="<<oldver<<" key2="<<key<<" (E=eligible-execute,R=eligible-revoke,n=active WM count), C="<<(after.records.empty()?"closed-no-floor":"actual-retired")<<" ";
    do {
        StateField s(cfg);
        s.set_confirmed_gc_watermark(10);
        for (const auto ch:order)assert(s.join_slab(input.at(ch)).ok());
        const char choice=orient(s);const auto count=s.active_coalesce_watermarks().size();
        for (int n=0;n<5;++n)for(char ch:order)assert(s.join_slab(input.at(ch)).ok());
        assert(choice==orient(s));assert(count==s.active_coalesce_watermarks().size());
        cout<<order<<"="<<choice<<count<<" ";
    }while(next_permutation(order.begin(),order.end()));
    StateField t(cfg);t.set_confirmed_gc_watermark(10);assert(t.join_slab(wire(m.value)).ok());
    cout<<"prejoined="<<orient(t)<<t.active_coalesce_watermarks().size()<<"\n";
}
void grace() {
    StateFieldConfig c{1000,250,5000,1};
    StateField a(c),b(c);
    assert(a.record_settlement(1,1,1000).ok());assert(b.record_settlement(1,1,1000).ok());
    assert(a.close_entity(1,1100).ok());assert(b.close_entity(1,6000).ok());
    (void)a.prune_settled_buckets(10,6100);
    auto s=snapshot(a,6101);
    cout<<"before deadline: B.active="<<b.active_entity_count();
    assert(b.join_slab(s).ok());
    cout<<" after old snapshot at 6200: B.active="<<b.active_entity_count();
    auto updated=snapshot(b); auto cursor=get<EntityCursorRecord>(updated.records.at(0));cout<<" deadline="<<cursor.retire_after_utc_ms;
    cout<<" B accepts other entity="<<b.submit_task({2,1,201,0,30,ChannelKind::Delayed,0,{}},6200).ok()<<"\n";
}
template<class Config>
void limit_retirement_if_supported(Config& config) {
    if constexpr (requires { config.max_retired_entities = 1U; }) {
        config.max_retired_entities = 1U;
    }
}
void cap() {
    StateFieldConfig c{1000,250,5000,8};
    limit_retirement_if_supported(c);
    StateField a(c),b(c);
    assert(a.close_entity(1,1000).ok()); assert(b.close_entity(2,1000).ok());
    (void)a.prune_settled_buckets(0,7000); (void)b.prune_settled_buckets(0,7000);
    assert(a.submit_task({3,1,301,0,30,ChannelKind::Delayed,0,{}},7001).ok());
    auto as=snapshot(a); auto bs=snapshot(b);
    auto ma=a.join_slab(bs);auto mb=b.join_slab(as);
    cout<<"peer join with one retired slot: A.ok="<<ma.ok()<<" B.ok="<<mb.ok()<<" B.cap_error="<<(mb.code==StatusCode::FragmentBufferFull)<<" B.sees3="<<b.can_settle_execution(3,1)<<"\n";
}
int main(){
  mergeCases(9,7); mergeCases(1,7); mergeCases(1,8); grace(); cap();
}
