#include "diversified_kyber.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <algorithm>
#include <initializer_list>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace sparkpq::shielded::dk {
namespace {
constexpr uint32_t q=3329;
constexpr size_t n=256, rank=3;
using Poly=std::array<uint16_t,n>;
using Vec=std::array<Poly,rank>;
using Matrix=std::array<Vec,rank>;
using Bytes=std::span<const uint8_t>;

template<class T> struct Erase {
    T& value;
    ~Erase() { OPENSSL_cleanse(&value,sizeof(value)); }
};

// The only rejection loop is the public SHAKE128 matrix expansion. Secret
// coefficient reductions use reciprocal multiplication with one correction.
constexpr uint32_t quotient(uint32_t x) {
    constexpr uint64_t reciprocal=(uint64_t(1)<<32)/q;
    const uint32_t approx=uint32_t((uint64_t(x)*reciprocal)>>32);
    const uint32_t remainder=x-approx*q;
    return approx+1-((remainder-q)>>31);
}
constexpr uint16_t reduce(uint32_t x) { return uint16_t(x-quotient(x)*q); }
constexpr uint16_t times(uint32_t x,uint32_t y) { return reduce(x*y); }

void xof(const EVP_MD* kind,std::initializer_list<Bytes> chunks,std::span<uint8_t> output,
         std::string_view label={}) {
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!ctx || EVP_DigestInit_ex(ctx.get(),kind,nullptr)!=1) throw std::runtime_error("Kyber XOF init");
    if(!label.empty()) {
        const uint8_t size=static_cast<uint8_t>(label.size());
        if(label.size()>255 || EVP_DigestUpdate(ctx.get(),&size,1)!=1 ||
            EVP_DigestUpdate(ctx.get(),label.data(),label.size())!=1) throw std::runtime_error("Kyber XOF label");
    }
    for(auto chunk:chunks)
        if(EVP_DigestUpdate(ctx.get(),chunk.data(),chunk.size())!=1) throw std::runtime_error("Kyber XOF input");
    if(EVP_DigestFinalXOF(ctx.get(),output.data(),output.size())!=1) throw std::runtime_error("Kyber XOF output");
}

constexpr unsigned reverse7(unsigned a) {
    unsigned r=0;
    for(unsigned j=0;j<7;++j) { r=(r<<1)|(a&1); a>>=1; }
    return r;
}
constexpr auto powers=[] {
    Poly out{};
    out[0]=1;
    for(size_t j=1;j<n;++j) out[j]=times(out[j-1],17);
    return out;
}();

// FIPS 203 Algorithms 9–12, in the natural (non-Montgomery) representation.
void ntt(Poly& f) {
    unsigned k=1;
    for(size_t len=128;len>=2;len/=2) for(size_t at=0;at<n;at+=2*len) {
        const auto zeta=powers[reverse7(k++)];
        for(size_t j=at;j<at+len;++j) {
            const auto t=times(zeta,f[j+len]), u=f[j];
            f[j]=reduce(u+t);
            f[j+len]=reduce(u+q-t);
        }
    }
}
void inv_ntt(Poly& f) {
    unsigned k=127;
    for(size_t len=2;len<=128;len*=2) for(size_t at=0;at<n;at+=2*len) {
        const auto zeta=powers[reverse7(k--)];
        for(size_t j=at;j<at+len;++j) {
            const auto u=f[j],v=f[j+len];
            f[j]=reduce(u+v);
            f[j+len]=times(zeta,v+q-u);
        }
    }
    for(auto& c:f) c=times(c,3303); // 128^{-1} mod 3329
}
void add_product(Poly& accumulator,const Poly& a,const Poly& b) {
    for(size_t i=0;i<n/2;++i) {
        const auto gamma=powers[2*reverse7(i)+1];
        const auto j=2*i;
        accumulator[j]=reduce(accumulator[j]+times(a[j],b[j])+times(gamma,times(a[j+1],b[j+1])));
        accumulator[j+1]=reduce(accumulator[j+1]+times(a[j],b[j+1])+times(a[j+1],b[j]));
    }
}

Matrix matrix(const D& address) {
    Key rho{};
    xof(EVP_shake256(),{address},rho,"PQSpark/divkyber/matrix/1");
    Matrix result{};
    for(uint8_t i=0;i<rank;++i) for(uint8_t j=0;j<rank;++j) {
        const std::array<uint8_t,2> index{j,i};
        // EVP 1.1.1 has no incremental squeeze. Extend the same public
        // prefix on demand instead of placing a cap on rejection sampling.
        std::vector<uint8_t> prefix(3*168);
        size_t used=0,read=0;
        while(used<n) {
            xof(EVP_shake128(),{rho,index},prefix);
            for(;read+2<prefix.size() && used<n;read+=3) {
                const uint16_t a=prefix[read]|((prefix[read+1]&15u)<<8);
                const uint16_t b=(prefix[read+1]>>4)|(prefix[read+2]<<4);
                if(a<q) result[i][j][used++]=a;
                if(b<q && used<n) result[i][j][used++]=b;
            }
            if(used<n) prefix.resize(prefix.size()+168);
        }
    }
    return result;
}

// FIPS 203 PRF and SamplePolyCBD_eta with eta1 = eta2 = 2. Encryption
// supplies the full 64-byte seed to every PRF call (the manuscript change).
void noise(Poly& out,Bytes seed,uint8_t nonce) {
    std::array<uint8_t,128> buf{};
    Erase guard{buf};
    xof(EVP_shake256(),{seed,Bytes(&nonce,1)},buf);
    for(size_t i=0;i<n;++i) {
        const unsigned bits=buf[i/2]>>(4*(i%2));
        out[i]=reduce(q+(bits&1u)+((bits>>1)&1u)-((bits>>2)&1u)-((bits>>3)&1u));
    }
}
void secret(Vec& s,const Key& zseed) {
    for(uint8_t i=0;i<rank;++i) { noise(s[i],zseed,i); ntt(s[i]); }
}

template<unsigned bits> void pack(const Poly& poly,std::span<uint8_t,n*bits/8> out) {
    uint32_t buffer=0;
    unsigned filled=0;
    size_t j=0;
    for(auto c:poly) {
        if constexpr(bits<12) c=uint16_t(quotient((uint32_t(c)<<bits)+q/2)&((1u<<bits)-1));
        buffer|=uint32_t(c)<<filled;
        filled+=bits;
        while(filled>=8) { out[j++]=uint8_t(buffer); buffer>>=8; filled-=8; }
    }
}
template<unsigned bits> void unpack(Poly& out,std::span<const uint8_t,n*bits/8> data) {
    uint32_t buffer=0;
    unsigned filled=0;
    size_t j=0;
    for(auto& c:out) {
        while(filled<bits) { buffer|=uint32_t(data[j++])<<filled; filled+=8; }
        const uint32_t v=buffer&((1u<<bits)-1);
        if constexpr(bits<12) c=uint16_t((v*q+(1u<<(bits-1)))>>bits);
        else c=uint16_t(v);
        buffer>>=bits;
        filled-=bits;
    }
}
template<unsigned width,class T> auto block(T& bytes,size_t i) {
    constexpr size_t len=n*width/8;
    return std::span(bytes).subspan(i*len,len).template first<len>();
}
}

Public public_key(const Key& zseed,const Key& error_root,const D& address) {
    Vec s{}; Erase clean_s{s};
    Key error_seed{}; Erase clean_e{error_seed};
    secret(s,zseed);
    xof(EVP_shake256(),{error_root,address},error_seed,"PQSpark/divkyber/noise/1");
    const auto a=matrix(address);
    Public out{};
    for(uint8_t i=0;i<rank;++i) {
        Poly t{}; Erase clean{t};
        noise(t,error_seed,i);
        ntt(t);
        for(size_t j=0;j<rank;++j) add_product(t,a[i][j],s[j]);
        pack<12>(t,block<12>(out,i));
    }
    return out;
}

bool canonical(const Public& pk) {
    Poly t{};
    for(size_t i=0;i<rank;++i) {
        unpack<12>(t,block<12>(pk,i));
        if(std::any_of(t.begin(),t.end(),[](uint16_t c){return c>=q;})) return false;
    }
    return true;
}

Cipher encrypt(const Public& pk,const D& address,const Key& message) {
    if(!canonical(pk)) throw std::invalid_argument("noncanonical diversified Kyber public key");
    Key recipient{};
    xof(EVP_shake256(),{address,pk},recipient,"PQSpark/divkyber/recipient/1");
    std::array<uint8_t,64> coins{}; Erase clean_coins{coins};
    xof(EVP_shake256(),{message,recipient},coins,"PQSpark/divkyber/coins/1");
    const auto a=matrix(address);
    Vec y{}; Erase clean_y{y};
    for(uint8_t i=0;i<rank;++i) { noise(y[i],coins,i); ntt(y[i]); }
    Cipher ct{};
    Poly err{},v{},t{}; Erase clean_err{err}; Erase clean_v{v};
    for(uint8_t i=0;i<rank;++i) {
        Poly u{}; Erase clean_u{u};
        for(size_t j=0;j<rank;++j) add_product(u,a[j][i],y[j]);
        inv_ntt(u);
        noise(err,coins,uint8_t(rank+i));
        for(size_t j=0;j<n;++j) u[j]=reduce(u[j]+err[j]);
        pack<10>(u,block<10>(ct,i));
        unpack<12>(t,block<12>(pk,i));
        add_product(v,t,y[i]);
    }
    inv_ntt(v);
    noise(err,coins,2*rank);
    for(size_t j=0;j<n;++j) {
        const uint32_t bit=(message[j/8]>>(j%8))&1u;
        v[j]=reduce(v[j]+err[j]+bit*((q+1)/2));
    }
    pack<4>(v,std::span(ct).last<128>());
    return ct;
}

Key decrypt(const Key& zseed,const Cipher& ct) {
    Vec s{}; Erase clean_s{s};
    secret(s,zseed);
    Poly product{},v{},u{}; Erase clean_product{product}; Erase clean_v{v};
    for(size_t i=0;i<rank;++i) {
        unpack<10>(u,block<10>(ct,i));
        ntt(u);
        add_product(product,s[i],u);
    }
    inv_ntt(product);
    unpack<4>(v,std::span(ct).last<128>());
    for(size_t j=0;j<n;++j) v[j]=reduce(v[j]+q-product[j]);
    Key m{};
    pack<1>(v,m);
    return m;
}
}
