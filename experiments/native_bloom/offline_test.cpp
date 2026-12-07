#include "wallet.hpp"
#include "carrier.hpp"
#include "offline_circuit.hpp"
#include <bloom/shake.h>
#include <openssl/evp.h>
#include <iostream>
#include <chrono>
#include <stdexcept>
#include <algorithm>
using namespace sparkpq::native_bloom;
using namespace sparkpq::native_bloom::wallet;
namespace{
unsigned nchecks=0;void check(bool b){if(!b)throw std::runtime_error("offline check "+std::to_string(nchecks+1));++nchecks;}
Seed seed(unsigned x){Seed s{};s[0]=uint8_t(x);s[1]=uint8_t(x>>8);s[2]=0x92;return s;}
template<size_t N>void put(std::vector<uint8_t>& a,size_t off,const std::array<uint8_t,N>& v){for(size_t i=0;i<N*8;++i)a[off+i]=(v[i/8]>>(i%8))&1;}
Seed openssl_hash(const Bytes& in){
 Seed out{};auto* c=EVP_MD_CTX_new();if(!c)throw std::runtime_error("EVP allocation");
 const bool ok=EVP_DigestInit_ex(c,EVP_shake256(),nullptr)==1&&EVP_DigestUpdate(c,in.data(),in.size())==1&&EVP_DigestFinalXOF(c,out.data(),out.size())==1;EVP_MD_CTX_free(c);
 if(!ok)throw std::runtime_error("SHAKE256");return out;
}
}
int main(int argc,char** argv){try{
 auto chain=seed(2);OfflineSuite s(carrier::setup_seed(chain,2));OfflineAddress a;
 {OfflineWallet offline_receiver(seed(3),chain,s);a=decode_offline_address(encode_offline_address(offline_receiver.address()));}
 // Receiver is destroyed. Sender has public address only, no request/reply.
 auto p1=pay_offline(s,chain,a,123456789),p2=pay_offline(s,chain,a,876543211);
 check(p1.coin.key!=p2.coin.key&&p1.coin.key!=a.master_public&&p2.coin.key!=a.master_public);
 check(p1.coin.note[0]==2&&p1.coin.note.size()==1317);
 OfflineWallet restored(seed(3),chain,s),other(seed(4),chain,s);
 check(encode_offline_address(restored.address())==encode_offline_address(a));
 auto one=restored.recover(p1.coin),two=restored.recover(p2.coin);
 check(one&&two&&one->opening.amount==123456789&&two->opening.amount==876543211);
 check(!other.recover(p1.coin)&&!other.recover(p2.coin));
 check(s.public_key(one->secret)==p1.coin.key&&s.public_key(two->secret)==p2.coin.key);
 auto v=restored.view();auto view=scan_offline(s,v,p2.coin);check(view&&view->opening.amount==876543211);
 auto bad=p1.coin;bad.note.back()^=1;check(!restored.recover(bad));bad=p1.coin;bad.key=p2.coin.key;check(!restored.recover(bad));
 bad=p1.coin;bad.commitment[0]=(bad.commitment[0]+1)%bloom::P;check(!restored.recover(bad));
 auto t1=s.tag(one->secret);check(std::all_of(t1.begin(),t1.end(),[](auto x){return x<=3;}));check(t1!=s.tag(two->secret));check(s.tag(one->secret)==s.tag(restored.recover(p1.coin)->secret));
 // The sender-known mask is not a spending witness: clear the recipient block.
 auto fake=one->secret;std::fill_n(fake.s.begin(),OFFLINE_BASE*bloom::D,0);check(s.public_key(fake)!=p1.coin.key);
 auto corrupted=encode_offline_address(a);corrupted.back()^=1;bool reject=false;try{(void)decode_offline_address(corrupted);}catch(...){reject=true;}check(reject);
 // Genuine arbitrary-value balance proof for the offline output commitments.
 Bytes msg{4,5,6};auto proof=s.values().prove_values({}, {p1.coin,p2.coin},1000000001,1,{p1.opening,p2.opening},msg,seed(8));
 check(s.values().verify_values({}, {p1.coin,p2.coin},1000000001,1,msg,proof));
 // Test keyed hash and complete witness against independent OpenSSL SHAKE256.
 auto key=seed(11);auto nonce=s.nonce(p1.coin.key);Bytes in{'F','i','r','o','P','Q','/','o','f','f','l','i','n','e','-','t','a','g','/','v','2'};
 in.insert(in.end(),key.begin(),key.end());in.insert(in.end(),nonce.begin(),nonce.end());
 auto expected=openssl_hash(in);check(offline_circuit::hash(key,nonce)==expected);
 std::vector<uint8_t> prefix(256+384+256);put(prefix,0,key);put(prefix,256,nonce);
 auto c=offline_circuit::build(prefix,0,256,640);check(offline_circuit::satisfied(c));
 for(size_t i=0;i<256;++i)check(c.bits[640+i]==((expected[i/8]>>(i%8))&1));
 auto blank=offline_circuit::build(std::vector<uint8_t>(prefix.size()),0,256,640);
 check(c.bits.size()==blank.bits.size()&&c.equations.size()==blank.equations.size());
 for(size_t i=0;i<c.equations.size();++i)if(c.equations[i].rhs!=blank.equations[i].rhs||c.equations[i].terms!=blank.equations[i].terms)throw std::runtime_error("secret-dependent circuit shape");
 c.bits[640]^=1;check(!offline_circuit::satisfied(c));c.bits[640]^=1;check(offline_circuit::satisfied(c));
 c.bits.back()^=1;check(!offline_circuit::satisfied(c));
 std::cout<<"PASS "<<nchecks<<" offline addressing, SHAKE256 and exact circuit checks; circuit_bits="<<c.bits.size()<<" equations="<<c.equations.size()<<std::endl;
 if(argc==2&&std::string(argv[1])=="--prove"){
    std::vector<Coin> ring{p1.coin,p2.coin};for(unsigned i=2;i<64;++i){auto k=s.master(seed(100+i));auto o=s.values().blind(i+1,seed(200+i));ring.push_back({s.diversify(k.pk,seed(300+i)),s.values().commit(o),Bytes{1}});}
    namespace pc=carrier;
    pc::State state;state.value=1000000000;for(unsigned i=2;i<64;++i)state.value+=i+1;
    for(auto& c:ring)state.coins.push_back({c.key,c.commitment,Bytes{1}});
    pc::Context context{chain,{seed(999)},0,false};
    auto p3=pay_offline(s,chain,a,one->opening.amount-10000);
    auto refresh=s.values().blind(one->opening.amount,seed(10));SpendPQ spend;spend.anchor=pc::root(chain,state,2);spend.fee=10000;
    spend.inputs={{s.tag(one->secret),s.values().commit(refresh),{}}};spend.coins={p3.coin};
    pc::Transition tx{state,spend,2};auto bound=pc::message(context,tx);
    auto start=std::chrono::steady_clock::now();spend.inputs[0].proof=s.sign_member(ring,{0,*one,refresh},spend.inputs[0],bound,seed(9));auto signed_at=std::chrono::steady_clock::now();
    check(s.verify_member(ring,spend.inputs[0],bound));auto verified_at=std::chrono::steady_clock::now();
    check(!s.verify_member(ring,spend.inputs[0],Bytes{4,5,7}));
    spend.value_proof=s.values().prove_values({spend.inputs[0].refreshed},spend.coins,0,10000,{refresh,p3.opening},bound,seed(12));tx.op=spend;
    auto wire=pc::encode(tx);auto decoded=pc::decode(wire);check(decoded.version==2&&pc::encode(decoded)==wire);
    auto after=pc::apply(s,context,decoded);check(after.value==state.value-10000&&after.tags.contains(spend.inputs[0].tag)&&after.coins.size()==65);
    check(pc::root(chain,after,2)!=pc::root(chain,after,1));auto replay=tx;replay.before=after;std::get<SpendPQ>(replay.op).anchor=pc::root(chain,after,2);
    bool denied=false;try{(void)pc::apply(s,context,replay);}catch(...){denied=true;}check(denied);
    check(restored.recover(p3.coin)->opening.amount==one->opening.amount-10000);
    std::cout<<"PASS genuine offline 64-member BLOOM proof bytes="<<spend.inputs[0].proof.size()<<" carrier_payload_bytes="<<wire.size()
       <<" sign_ms="<<std::chrono::duration_cast<std::chrono::milliseconds>(signed_at-start).count()
       <<" verify_ms="<<std::chrono::duration_cast<std::chrono::milliseconds>(verified_at-signed_at).count()<<std::endl;
 }
 return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
