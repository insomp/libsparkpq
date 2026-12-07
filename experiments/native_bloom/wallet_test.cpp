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
 std::cout<<"PASS "<<checks<<" wallet checks, genuine recovered-key BLOOM spend proof\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
