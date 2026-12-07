#include "wallet.hpp"
#include <iostream>
#include <stdexcept>
#include <algorithm>
using namespace sparkpq::native_bloom;
using namespace sparkpq::native_bloom::wallet;
namespace {unsigned checks=0;void check(bool b){if(!b)throw std::runtime_error("wallet check "+std::to_string(checks+1));++checks;}
Seed seed(unsigned x){Seed s{};s[0]=uint8_t(x);s[1]=uint8_t(x>>8);s[2]=1;return s;}}
int main(){try{
 Suite suite(seed(1));Wallet alice(seed(2),seed(3),suite),recovered(seed(2),seed(3),suite),bob(seed(4),seed(3),suite);
 auto a=alice.address(42);auto b=alice.address(43);check(a.address.key!=b.address.key);
 check(a.address.kem_key!=b.address.kem_key);check(encode_address(a.address)==encode_address(recovered.address(42).address));
 auto decoded=decode_address(encode_address(a.address));auto p=pay(suite,seed(3),decoded,1234567890);
 check(p.coin.note.size()==1317);auto r=alice.scan(p.coin,42);check(r&&r->opening.amount==1234567890);
 check(!alice.scan(p.coin,43)&&!bob.scan(p.coin,42));auto own=recovered.recover(*r);
 check(suite.commit(own.opening)==p.coin.commitment);auto v=scan_view(suite,alice.view(),{a,b},{p.coin});check(v.size()==1&&v[0].index==42);
 auto bad=p.coin;bad.note.back()^=1;check(!alice.scan(bad,42));bad=p.coin;bad.commitment[0]=(bad.commitment[0]+1)%bloom::P;check(!alice.scan(bad,42));
 auto corrupted=encode_address(decoded);corrupted.back()^=1;bool rejected=false;try{(void)decode_address(corrupted);}catch(...){rejected=true;}check(rejected);
 std::vector<Coin> ring;ring.push_back(p.coin);for(unsigned i=1;i<64;++i)ring.push_back(suite.coin(i+1,seed(100+i),seed(200+i),Bytes{1}).coin);
 auto refreshed=suite.blind(own.opening.amount,seed(400));Input input{suite.tag(own.secret),suite.commit(refreshed),{}};
 Bytes msg{7,8};input.proof=suite.sign_member(ring,{0,own,refreshed},input,msg,seed(401));check(suite.verify_member(ring,input,msg));
 // Full encrypted wallet mint, pay, recipient recovery and subsequent redemption.
 auto receiver=bob.address(0);auto change=alice.address(44);
 std::map<Seed,Amount> funds;funds.emplace(seed(500),1234567891ULL);
 for(unsigned i=1;i<64;++i)funds.emplace(seed(500+i),1001+i);
 LabPool pool(suite,seed(3),seed(900),funds);
 auto mint=alice.mint(pool,seed(500),1234567891ULL,1,{{a.address,1234567890}});
 check(pool.connect({seed(901),pool.tip(),1,{mint}})==Result::Ok);
 auto mine=alice.scan(pool.ring().front(),42);check(mine&&mine->opening.amount==1234567890);
 unsigned pos=1;while(pos<64){Block block{seed(902+pos),pool.tip(),pool.height()+1,{}};
    for(unsigned j=0;j<32&&pos<64;++j,++pos){
        auto o=suite.coin(1000+pos,seed(1000+pos),seed(2000+pos),Bytes{1});
        MintPQ t{seed(500+pos),1,{o.coin},{}};t.value_proof=suite.prove_values({},t.coins,1001+pos,1,{o.opening},pool.message(t),seed(3000+pos));block.ops.push_back(std::move(t));}
    check(pool.connect(block)==Result::Ok);}
 auto tx=alice.spend(pool,{*mine},{{receiver.address,1000000000},{change.address,234557890}},{},10000);
 check(pool.connect({seed(990),pool.tip(),pool.height()+1,{tx}})==Result::Ok);
 auto got=bob.scan(pool.ring()[64],0);check(got&&got->opening.amount==1000000000);
 check(!alice.scan(pool.ring()[64],42));check(alice.scan(pool.ring()[65],44)->opening.amount==234557890);
 auto redeem=bob.spend(pool,{*got},{},{{999999999,Bytes{0x51}}},1,2,64);
 check(pool.connect({seed(991),pool.tip(),pool.height()+1,{redeem}})==Result::Ok);
 check(pool.disconnect(seed(991))==Result::Ok);check(!pool.spent(redeem.inputs.front().tag));
 // Offline split-witness experiment; recipient not required during pay.
 Suite offline(seed(1),true);check(offline.seed()!=suite.seed());
 Wallet cold(seed(5),seed(3),offline),restored(seed(5),seed(3),offline),other(seed(6),seed(3),offline);
 auto reusable=cold.address(0);auto encoded=encode_address(reusable.address);
 auto offline_address=decode_address(encoded);check(offline_address.reusable);
 auto x=pay(offline,seed(3),offline_address,101);auto y=pay(offline,seed(3),offline_address,202);
 check(x.coin.key!=y.coin.key&&x.coin.key!=offline_address.key&&y.coin.key!=offline_address.key);
 check(x.coin.note.size()==1349&&y.coin.note.size()==1349);
 auto rx=restored.scan(x.coin,0),ry=restored.scan(y.coin,0);
 check(rx&&ry&&rx->opening.amount==101&&ry->opening.amount==202);
 check(!other.scan(x.coin,0)&&!restored.scan(x.coin,1));
 check(scan_view(offline,cold.view(),{reusable},{x.coin,y.coin}).size()==2);
 auto ox=restored.recover(*rx),oy=restored.recover(*ry);
 check(offline.public_key(ox.secret)==x.coin.key&&offline.public_key(oy.secret)==y.coin.key);
 check(offline.tag(ox.secret)!=offline.tag(oy.secret));
 auto malformed=x.coin;malformed.note.back()^=1;check(!restored.scan(malformed,0));
 // Real native proof for a recovered one-time key.
 std::vector<Coin> offline_ring{x.coin,y.coin};
 for(unsigned i=2;i<64;++i)offline_ring.push_back(offline.coin(i+1,seed(4000+i),seed(5000+i),Bytes{1}).coin);
 auto ro=offline.blind(101,seed(6000));Input si{offline.tag(ox.secret),offline.commit(ro),{}};
 si.proof=offline.sign_member(offline_ring,{0,ox,ro},si,msg,seed(6001));
 check(offline.verify_member(offline_ring,si,msg));
 // Known limitation: payer can normalize tags for payments whose masks it knows.
 // Test this attack explicitly; do not mistake the experiment for Spark privacy.
 auto normalize=[&](const Owned& o,const Seed& mask){
    auto t=offline.tag(o.secret),m=offline.tag(offline.offline_mask(mask));
    for(size_t i=0;i<t.size();++i)t[i]=uint16_t((uint32_t(t[i])+bloom::P-m[i])%bloom::P);
    return t;};
 check(normalize(ox,rx->mask)==normalize(oy,ry->mask));
 std::cout<<"PASS "<<checks<<" wallet checks, genuine recovered-key BLOOM spend proof\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
