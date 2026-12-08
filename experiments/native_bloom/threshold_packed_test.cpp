#include "threshold_packed.hpp"
#include "threshold_wire.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>

namespace n=sparkpq::native_bloom;
namespace t=n::threshold;
namespace p=t::packed;
namespace {
constexpr size_t D=bloom::D;
constexpr size_t prime=bloom::P;
void check(bool value,const char* msg){if(!value)throw std::runtime_error(msg);}
n::Seed seed(unsigned v){
    n::Seed s{};s[0]=uint8_t(v);s[1]=uint8_t(v>>8);s[2]=0x53;return s;
}
using Vector=std::array<int64_t,D>;
// Independent integer convolution in R_p instead of the prover's R_q arithmetic.
Vector product(const Vector& x,const Vector& y){
    Vector result{};
    for(size_t i=0;i<D;++i)for(size_t j=0;j<D;++j){
        if(i+j<D)result[i+j]+=x[i]*y[j];
        else result[i+j-D]-=x[i]*y[j];
    }
    for(auto& v:result){v%=int64_t(prime);if(v<0)v+=prime;}
    return result;
}
void add(Vector& a,const Vector& b){
    for(size_t i=0;i<D;++i)a[i]=(a[i]+b[i])%prime;
}
Vector reference(const n::Coin& coin,const bloom::SecretKey& owner){
    std::string domain="SPQ-PACKED-BINARY";
    n::Bytes bytes(domain.begin(),domain.end());
    bytes.push_back(1);bytes.push_back(8);
    auto append=[&](uint32_t x){bytes.push_back(uint8_t(x));bytes.push_back(uint8_t(x>>8));};
    for(auto x:coin.key)append(x);
    for(auto x:coin.commitment)append(x);
    bloom::Shake128 input(bytes),matrix(seed(9901));
    Vector total{};
    for(unsigned lane=0;lane<8;++lane){
        Vector h{},key{};
        for(auto& x:h)x=input.uniform_mod(2);
        for(size_t i=0;i<n::OFFLINE_BASE;++i){
            Vector a{},s{};
            for(auto& x:a)x=matrix.uniform_mod(prime);
            std::copy_n(owner.s.begin()+i*D,D,s.begin());
            add(key,product(a,s));
        }
        add(total,product(h,key));
    }
    return total;
}
}
void check_remainder_encoding(){
    // Enumerate all 256 possible bit patterns subject to the correction
    // equation for each public bucket. Every residue belongs to one bucket.
    std::array<int,bloom::P> canonical;
    canonical.fill(-1);
    for(unsigned bucket=0;bucket<256;++bucket){
        for(unsigned e=0;e<256;++e){
            unsigned d=(bucket==255 && e>=128);
            unsigned y=256*bucket+e-99*d;
            check(y<bloom::P,"weighted remainder wrapped modulo p");
            check(canonical[y]==-1 || canonical[y]==int(bucket),"duplicate nullifier bucket");
            canonical[y]=int(bucket);
        }
    }
    for(unsigned y=0;y<bloom::P;++y) check(canonical[y]==int(y/256),"incomplete bucket");
}
int main()try{
    check_remainder_encoding();
    n::OfflineSuite suite(seed(1));
    const auto master=suite.master(seed(2));
    std::vector<n::Owned> owners;
    std::vector<t::FundedCoin> cover;
    size_t wrap=D;
    // Search for a note on which a false top bucket with an 8-bit remainder
    // wraps past p and aliases a genuine bottom-bucket coefficient.
    for(unsigned attempt=0;owners.size()<2;++attempt){
        check(attempt<1024,"top-bucket boundary fixture");
        auto sk=suite.spend_key(master.sk,seed(10+attempt));
        auto opening=suite.values().blind(t::wire::fixed_principal,seed(2000+attempt));
        n::Coin coin{suite.public_key(sk),suite.values().commit(opening),{4,1,uint8_t(attempt)}};
        const auto words=reference(coin,sk);
        const auto bins=p::tag(suite,coin,sk);
        for(size_t c=0;c<D;++c) check(bins[c]==words[c]/256,"independent integer tag");
        if(owners.empty()){
            auto it=std::find_if(words.begin(),words.end(),[](auto x){return x<99;});
            if(it==words.end())continue;
            wrap=size_t(it-words.begin());
        }
        t::Policy roles;
        for(unsigned j=0;j<3;++j)
            roles[j]=suite.diversify(suite.master(seed(3000+3*owners.size()+j)).pk,seed(4000+3*owners.size()+j));
        cover.push_back({coin,roles});
        owners.push_back({coin,opening,sk});
    }
    n::SpendWitness w{0,owners[0],t::wire::refresh(suite,t::wire::fixed_principal)};
    n::Input in{p::tag(suite,w.owner.coin,w.owner.secret),suite.values().commit(w.refreshed),{}};
    check(in.tag!=p::tag(suite,owners[1].coin,owners[1].secret),"separate incoming tags");
    t::MaskWitness masks{{0,1},{seed(4000),seed(4001)},{seed(6000),seed(6001)}};
    t::AuthKeys auth;
    for(unsigned i=0;i<2;++i) auth[i]=suite.diversify(suite.master(seed(3000+i)).pk,masks.auth_masks[i]);
    const n::Bytes tx{'s','p','e','n','d'};
    const auto msg=p::transcript(auth,tx);
    auto ring=p::ring(suite,cover,in,auth);
    const auto hash=bloom::ring_digest(ring);
    for(bool optimized:{false,true}) {
        auto [index,key]=p::witness(suite,cover,w,in,auth,masks,optimized);
        auto pp=p::parameters(suite,in.tag,0,optimized);
        auto prove=[&](const auto& parameters,const auto& secret,size_t col,unsigned randomness){
            auto sig=bloom::sign(parameters,ring,hash,col,secret,msg,seed(randomness));
            check(sig.tag.empty() && !sig.proof.empty(),"raw packed proof");
            return sig;
        };
        const auto good=prove(pp,key,index,7000);
        in.proof=good.proof;
        check(p::verify_member(suite,cover,in,auth,tx,0,false,optimized),"public packed proof");
        check(!p::verify_member(suite,cover,in,auth,tx,0,false,!optimized),"cross-profile body accepted");
        if(optimized){
            check(pp.prm.m==258,"specialized witness width");
            auto changed=in;changed.refreshed[0]=(changed.refreshed[0]+1)%bloom::P;
            check(!p::verify_member(suite,cover,changed,auth,tx,0,false,true),"wrong public refresh");
            auto wrong_unit=key;wrong_unit.s[n::OFFLINE_KEY*D]=0;
            check(!bloom::verify(pp,ring,hash,msg,prove(pp,wrong_unit,index,7100)),"missing public unit");
            const auto ordinary=std::find_if(in.tag.begin(),in.tag.end(),[](auto t){return t!=255;});
            check(ordinary!=in.tag.end(),"ordinary bucket fixture");
            auto wrong_correction=key;
            wrong_correction.s[pp.packed_gate.top_correction*D+(ordinary-in.tag.begin())]=1;
            check(!bloom::verify(pp,ring,hash,msg,prove(pp,wrong_correction,index,7101)),"unauthorized correction");
        }
        check(!bloom::verify(pp,ring,hash,msg,prove(pp,key,6,7001)),"wrong selected funded row");
        auto wrong=key;
        wrong.s[pp.packed_gate.inputs*D]^=1;
        check(!bloom::verify(pp,ring,hash,msg,prove(pp,wrong,index,7002)),"counterfeit coin input");
        wrong=key;
        const auto pos=pp.packed_gate.inputs*D;
        wrong.s[pos]+=2;
        wrong.s[pos+D]-=1;
        check(!bloom::verify(pp,ring,hash,msg,prove(pp,wrong,index,7003)),"nonbinary packed lane alias");
        wrong=key;
        wrong.s[(pp.packed_gate.remainders+(optimized?9:16))*D]^=1;
        check(!bloom::verify(pp,ring,hash,msg,prove(pp,wrong,index,7004)),"counterfeit role mask");
        // The modular product alone admits this alias. Its remainder exceeds the
        // canonical ceiling of the final bucket, which the verifier must enforce.
        auto fake=in.tag;fake[wrap]=255;
        auto capped=p::parameters(suite,fake,0,optimized);
        wrong=key;
        const auto residue=reference(w.owner.coin,w.owner.secret)[wrap];
        const auto r=uint32_t(residue)+prime-255*256;
        check(r>=157 && r<=255,"top-bucket alias fixture");
        for(size_t i=0;i<8;++i){
            wrong.s[(capped.packed_gate.remainders+i)*D+wrap]=(r>>i)&1;
            if(!optimized) wrong.s[(capped.packed_gate.remainders+8+i)*D+wrap]=0;
        }
        if(optimized) wrong.s[capped.packed_gate.top_correction*D+wrap]=0;
        check(!bloom::verify(capped,ring,hash,msg,prove(capped,wrong,index,7005)),"top-bucket overflow accepted");
    }
    std::cout<<"PASS independent tag, funded role, hidden input and canonical upper bucket controls\n";
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
