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
 auto contact=decode_contact(encode_contact(bob.contact()));
 auto req=request_invoice(contact,123456789);auto response=bob.issue_invoice(req.wire,100);
 auto invoice=accept_invoice(req,response);check(invoice.key==bob.address(100).address.key);
 auto req2=request_invoice(contact,123456789);auto response2=bob.issue_invoice(req2.wire,101);check(accept_invoice(req2,response2).key!=invoice.key);
 bool wrong=false;try{(void)accept_invoice(req,response2);}catch(...){wrong=true;}check(wrong);
 auto corrupted_request=req.wire;corrupted_request.back()^=1;wrong=false;try{(void)bob.issue_invoice(corrupted_request,102);}catch(...){wrong=true;}check(wrong);
 auto payment=pay(suite,seed(3),invoice,123456789);check(bob.scan(payment.coin,100)->opening.amount==123456789);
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
 std::cout<<"PASS "<<checks<<" wallet checks, genuine recovered-key BLOOM spend proof\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
