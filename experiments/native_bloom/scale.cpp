#include "native.hpp"
#include <bloom/shake.h>
#include <string>
#include <chrono>
#include <iostream>
#include <stdexcept>
using namespace sparkpq::native_bloom;
// Explicitly synthetic decoy keys (not minted coins). Memory-budgeted opt-in.
int main(int argc,char** argv){try{
 unsigned k=argc>1?unsigned(std::stoul(argv[1])):2;
 if(k>5)throw std::invalid_argument("depth <=5");
 uint64_t cap=argc>2?std::stoull(argv[2]):(128ULL<<20);
 size_t n=size_t(64)<<(3*k);
 // Conservative estimate: objects, repeated copies, key sets, augmented ring,
 // digest and folds. Not a guarantee of process peak RSS.
 if(n>cap/2048){std::cout<<"SKIPPED ring "<<n<<" exceeds memory budget\n";return 77;}
 Seed setup{},a{},b{},c{},d{};setup[0]=1;a[0]=2;b[0]=3;c[0]=4;d[0]=5;
 Suite s(setup);auto owner=s.coin(1234567890,a,b,Bytes{1});
 auto refresh=s.blind(owner.opening.amount,c);Input in{s.tag(owner.secret),s.commit(refresh),{}};
 bloom::Shake128 rng(b);std::vector<Coin> ring;ring.reserve(n);
 for(size_t i=0;i<n;++i){Coin coin;coin.key.resize(2*bloom::D);for(auto& x:coin.key)x=uint16_t(rng.uniform_mod(bloom::P));
    for(auto& x:coin.commitment)x=rng.uniform_mod(bloom::P);coin.note={1};ring.push_back(std::move(coin));}
 ring[n/2]=owner.coin;Bytes msg{1,2,3};
 auto t0=std::chrono::steady_clock::now();in.proof=s.sign_member(ring,{n/2,owner,refresh},in,msg,d);auto t1=std::chrono::steady_clock::now();
 if(!s.verify_member(ring,in,msg))throw std::runtime_error("proof failed");auto t2=std::chrono::steady_clock::now();
 std::cout<<"members="<<n<<" proof_bytes="<<in.proof.size()<<" sign_ms="<<std::chrono::duration_cast<std::chrono::milliseconds>(t1-t0).count()
 <<" verify_ms="<<std::chrono::duration_cast<std::chrono::milliseconds>(t2-t1).count()<<'\n';return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
