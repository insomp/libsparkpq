#include "offline_circuit.hpp"
#include <bloom/shake.h>
#include <array>
#include <stdexcept>
#include <string_view>
#include <initializer_list>
#include <algorithm>

namespace sparkpq::native_bloom::offline_circuit {
namespace {
constexpr std::string_view DOMAIN="FiroPQ/offline-tag/v1";
constexpr uint64_t RC[]={0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
constexpr unsigned ROT[]={0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
using Bit=int32_t;
constexpr Bit ZERO=-1, ONE=-2;
Bit constant(unsigned b){return b?ONE:ZERO;}
uint16_t mod(int v){return uint16_t((v%int(bloom::P)+int(bloom::P))%int(bloom::P));}
struct Builder {
    Circuit c;
    unsigned val(Bit b)const{return b<0?unsigned(b==ONE):c.bits.at(size_t(b));}
    Bit wire(unsigned bit){if(bit>1||c.bits.size()>=400000)throw std::runtime_error("circuit bounds");c.bits.push_back(uint8_t(bit));return Bit(c.bits.size()-1);}
    void eq(const std::vector<std::pair<Bit,int>>& terms,int rhs){
        bloom::LinearConstraint e;
        for(auto [b,v]:terms){if(b<0)rhs-=int(val(b))*v;else if(v)e.terms.emplace_back(size_t(b),mod(v));}
        e.rhs=mod(rhs);c.equations.push_back(std::move(e));
    }
    Bit flip(Bit a){if(a<0)return constant(1-val(a));auto o=wire(1-val(a));eq({{a,1},{o,1}},1);return o;}
    Bit parity(std::initializer_list<Bit> a){
        std::vector<std::pair<Bit,int>> terms;unsigned fixed=0,sum=0,count=0;Bit single=ZERO;
        for(auto b:a){sum+=val(b);if(b<0)fixed+=val(b);else{terms.emplace_back(b,1);++count;single=b;}}
        if(count==0)return constant(sum&1);
        if(count==1)return (fixed&1)?flip(single):single;
        auto o=wire(sum&1);terms.emplace_back(o,-1);
        // sum(inputs) = XOR + 2*binary_carry. Bounds are < 16.
        auto carry=sum/2;
        for(unsigned weight=1;weight<=(count+fixed)/2;weight*=2){auto bit=wire((carry/weight)&1);terms.emplace_back(bit,-int(2*weight));}
        eq(terms,-int(fixed));return o;
    }
    Bit andnot(Bit b,Bit d){
        if(b<0)return b==ONE?ZERO:d;
        if(d<0)return d==ZERO?ZERO:flip(b);
        unsigned sum=1-val(b)+val(d);auto z=wire(sum/2),x=wire(sum&1);
        // 1-b+d = XOR(not b,d)+2*AND(not b,d).
        eq({{b,-1},{d,1},{x,-1},{z,-2}},-1);return z;
    }
};
}
Seed hash(const Seed& key,const OfflineNonce& nonce){
    Bytes msg(DOMAIN.begin(),DOMAIN.end());msg.insert(msg.end(),key.begin(),key.end());msg.insert(msg.end(),nonce.begin(),nonce.end());
    Seed result{};bloom::Shake256(msg).squeeze(result);return result;
}
Circuit build(std::vector<uint8_t> prefix,size_t key,size_t nonce,size_t result){
    if(key+256>prefix.size()||nonce+384>prefix.size()||result+256>prefix.size())throw std::invalid_argument("circuit input range");
    Builder w{{std::move(prefix),{}}};std::array<Bit,1600> a,b;a.fill(ZERO);
    auto pos=0u;for(auto c:DOMAIN)for(unsigned j=0;j<8;++j)a[pos++]=constant((uint8_t(c)>>j)&1);
    for(unsigned i=0;i<256;++i)a[pos++]=Bit(key+i);
    for(unsigned i=0;i<384;++i)a[pos++]=Bit(nonce+i);
    // SHAKE256 domain separation and pad10*1, one 136-byte rate block.
    for(unsigned i=0;i<8;++i)a[pos++]=constant((0x1f>>i)&1);
    a[136*8-1]=ONE;
    auto ix=[](unsigned x,unsigned y,unsigned z){return (x+5*y)*64+z;};
    std::array<Bit,320> c{};
    for(auto rc:RC){
        for(unsigned x=0;x<5;++x)for(unsigned z=0;z<64;++z)c[x*64+z]=w.parity({a[ix(x,0,z)],a[ix(x,1,z)],a[ix(x,2,z)],a[ix(x,3,z)],a[ix(x,4,z)]});
        for(unsigned x=0;x<5;++x)for(unsigned z=0;z<64;++z){
            auto d=w.parity({c[((x+4)%5)*64+z],c[((x+1)%5)*64+(z+63)%64]});
            for(unsigned y=0;y<5;++y)a[ix(x,y,z)]=w.parity({a[ix(x,y,z)],d});
        }
        for(unsigned x=0;x<5;++x)for(unsigned y=0;y<5;++y)for(unsigned z=0;z<64;++z)b[ix(y,(2*x+3*y)%5,(z+ROT[x+5*y])%64)]=a[ix(x,y,z)];
        for(unsigned x=0;x<5;++x)for(unsigned y=0;y<5;++y)for(unsigned z=0;z<64;++z)a[ix(x,y,z)]=w.parity({b[ix(x,y,z)],w.andnot(b[ix((x+1)%5,y,z)],b[ix((x+2)%5,y,z)])});
        for(unsigned z=0;z<64;++z)if((rc>>z)&1)a[z]=w.flip(a[z]);
    }
    for(unsigned j=0;j<256;++j){auto out=Bit(result+j);w.c.bits[result+j]=uint8_t(w.val(a[j]));w.eq({{out,1},{a[j],-1}},0);}
    return std::move(w.c);
}
bool satisfied(const Circuit& c){
    if(std::any_of(c.bits.begin(),c.bits.end(),[](auto b){return b>1;}))return false;
    for(auto& e:c.equations){uint64_t a=0;for(auto [i,v]:e.terms){if(i>=c.bits.size()||v>=bloom::P)return false;a=(a+uint64_t(v)*c.bits[i])%bloom::P;}if(a!=e.rhs)return false;}return true;
}
}
