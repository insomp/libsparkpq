#include "carrier.hpp"
#include <iostream>
#include <stdexcept>
using namespace sparkpq::native_bloom;
namespace pc=carrier;
namespace{
unsigned count=0;void check(bool b){if(!b)throw std::runtime_error("carrier check "+std::to_string(count+1));++count;}
Seed seed(unsigned n){Seed s{};s[0]=uint8_t(n);s[1]=uint8_t(n>>8);s[2]=7;return s;}
template<class F>void rejects(F&& f){bool b=false;try{f();}catch(...){b=true;}check(b);}
}
int main(){try{
 auto chain=seed(1);Suite s(pc::setup_seed(chain));pc::State state;std::vector<Owned> owned;pc::Transition last;
 for(unsigned i=0;i<64;i+=2){auto a=s.coin(123456789+i,seed(100+i),seed(200+i),Bytes{1}),b=s.coin(987654321+i,seed(101+i),seed(201+i),Bytes{2});
  pc::Context c{chain,{seed(300+i)},a.opening.amount+b.opening.amount+10000,i==0};
  MintPQ m{pc::funding(c),10000,{a.coin,b.coin},{}};pc::Transition t{state,m};m.value_proof=s.prove_values({},m.coins,c.funding,m.fee,{a.opening,b.opening},pc::message(c,t),seed(400+i));t.op=m;
  auto wire=pc::encode(t);check(pc::encode(pc::decode(wire))==wire);auto next=pc::apply(s,c,pc::decode(wire));
  check(next.value==state.value+c.funding-m.fee);state=std::move(next);owned.push_back(std::move(a));owned.push_back(std::move(b));last=std::move(t);
 }
 pc::Context c{chain,{seed(999)},0,false};auto& a=owned[0];auto r=s.blind(a.opening.amount,seed(500));SpendPQ sp;sp.anchor=pc::root(chain,state);sp.fee=10000;
 sp.inputs={{s.tag(a.secret),s.commit(r),{}}};sp.exits={{a.opening.amount-sp.fee,Bytes{0x51}}};
 pc::Transition t{state,sp};auto msg=pc::message(c,t);sp.inputs[0].proof=s.sign_member(state.coins,{0,a,r},sp.inputs[0],msg,seed(501));
 sp.value_proof=s.prove_values({sp.inputs[0].refreshed},{},0,a.opening.amount,{r},msg,seed(502));t.op=sp;
 auto after=pc::apply(s,c,pc::decode(pc::encode(t)));check(after.value==state.value-a.opening.amount&&after.tags.contains(sp.inputs[0].tag));
 auto bad=t;std::get<SpendPQ>(bad.op).fee++;rejects([&]{pc::apply(s,c,bad);});
 auto replay=t;replay.before=after;std::get<SpendPQ>(replay.op).anchor=pc::root(chain,after);rejects([&]{pc::apply(s,c,replay);});
 auto wrong=c;wrong.prevouts={seed(998)};rejects([&]{pc::apply(s,wrong,t);});
 auto wire=pc::encode(t);wire.push_back(0);rejects([&]{pc::decode(wire);});
 std::cout<<"PASS "<<count<<" carrier state and genuine BLOOM proof checks\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
