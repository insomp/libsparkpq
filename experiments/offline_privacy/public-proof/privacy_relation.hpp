#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace privacy_relation {
inline constexpr size_t public_width=193, witness_width=1413;
using Bytes=std::vector<uint8_t>;
using Span=std::span<const uint8_t>;
inline uint64_t uint64be(Span bytes) {
    uint64_t n=0;
    for(auto b:bytes) n=(n<<8)|b;
    return n;
}
inline void validate(Span p) {
    if(p.size()!=public_width || p[0]!=1) throw std::invalid_argument("public encoding");
    const auto withdrawal=uint64be(p.subspan(129,8)), fee=uint64be(p.subspan(137,8));
    constexpr auto limit=uint64_t(1)<<63;
    if(!withdrawal || withdrawal>=limit || fee>=limit || withdrawal+fee>=limit)
        throw std::invalid_argument("public amount range");
}
inline std::vector<uint64_t> expected(Span p) {
    validate(p);
    std::vector<uint64_t> result;
    for(size_t offset=33;offset<129;offset+=8) {
        uint64_t lane=0;
        for(unsigned i=0;i<8;++i) lane|=uint64_t(p[offset+i])<<(8*i);
        result.push_back(lane);
    }
    return result;
}
inline Bytes text(std::string_view s){return Bytes(s.begin(),s.end());}
inline Bytes be(uint64_t v,unsigned n) {
    Bytes result(n);
    for(unsigned i=0;i<n;++i) result[n-1-i]=uint8_t(v>>(8*i));
    return result;
}
inline Bytes left_encode(uint64_t v) {
    unsigned n=1;
    while(n<8 && (v>>(8*n))!=0) ++n;
    Bytes result{uint8_t(n)};
    auto digits=be(v,n);result.insert(result.end(),digits.begin(),digits.end());return result;
}
inline Bytes encode_public_string(std::string_view s){
    auto result=left_encode(s.size()*8);result.insert(result.end(),s.begin(),s.end());return result;
}

template<class E,class W> class Circuit {
    using V=std::vector<W>;
    E& op;
    V pub(Span src) {
        V out;
        out.reserve(src.size());
        for(uint8_t b:src) out.push_back(op.constant(b));
        return out;
    }
    static void add(V& dst,const V& src){dst.insert(dst.end(),src.begin(),src.end());}
    V frame(std::initializer_list<V> parts){
        V out;
        for(const auto& part:parts){add(out,pub(be(part.size(),4)));add(out,part);}
        return out;
    }
    W word(std::span<const W> bytes){
        W w=op.constant(0);
        for(unsigned j=0;j<bytes.size();++j) w=op.xor_(w,op.shl(bytes[j],8*j));
        return w;
    }
    void permute(std::array<W,25>& a){
        static constexpr std::array<unsigned,25> rot{
             0, 1,62,28,27, 36,44, 6,55,20,  3,10,43,25,39,
            41,45,15,21, 8, 18, 2,61,56,14};
        static constexpr std::array<uint64_t,24> rc{
            0x0000000000000001ULL,0x0000000000008082ULL,0x800000000000808aULL,0x8000000080008000ULL,
            0x000000000000808bULL,0x0000000080000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
            0x000000000000008aULL,0x0000000000000088ULL,0x0000000080008009ULL,0x000000008000000aULL,
            0x000000008000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
            0x8000000000008002ULL,0x8000000000000080ULL,0x000000000000800aULL,0x800000008000000aULL,
            0x8000000080008081ULL,0x8000000000008080ULL,0x0000000080000001ULL,0x8000000080008008ULL};
        for(uint64_t round:rc){
            std::array<W,5> c,d;
            std::array<W,25> b;
            for(unsigned x=0;x<5;++x){
                c[x]=a[x];
                for(unsigned y=1;y<5;++y)c[x]=op.xor_(c[x],a[5*y+x]);
            }
            for(unsigned x=0;x<5;++x)d[x]=op.xor_(c[(x+4)%5],op.rotl(c[(x+1)%5],1));
            for(unsigned y=0;y<5;++y)for(unsigned x=0;x<5;++x){
                const auto i=x+5*y;
                b[y+5*((2*x+3*y)%5)]=op.rotl(op.xor_(a[i],d[x]),rot[i]);
            }
            for(unsigned y=0;y<5;++y)for(unsigned x=0;x<5;++x){
                const auto i=x+5*y;
                a[i]=op.xor_(b[i],op.and_(op.not_(b[(x+1)%5+5*y]),b[(x+2)%5+5*y]));
            }
            a[0]=op.xor_(a[0],op.constant(round));
        }
    }
    V sponge(V input,size_t rate,uint8_t suffix){
        size_t padding=rate-input.size()%rate;
        input.push_back(op.constant(suffix));
        for(size_t i=1;i<padding;++i)input.push_back(op.constant(0));
        input.back()=op.xor_(input.back(),op.constant(0x80));
        std::array<W,25> a;
        a.fill(op.constant(0));
        const std::span<const W> src=input;
        for(size_t offset=0;offset<input.size();offset+=rate){
            for(size_t i=0;i<rate/8;++i)a[i]=op.xor_(a[i],word(src.subspan(offset+8*i,8)));
            permute(a);
        }
        V out;
        for(unsigned i=0;i<48;++i)out.push_back(op.mask(op.shr(a[i/8],8*(i%8)),0xff));
        return out;
    }
    V hash(std::string_view label,std::initializer_list<V> fields){
        auto out=frame({pub(text("SparkPQ/independent/v1")),pub(text(label))});
        for(const auto& field:fields){add(out,pub(be(field.size(),4)));add(out,field);}
        return sponge(std::move(out),104,0x06);
    }
    V bytepad(V input){
        V out=pub(left_encode(136));add(out,input);
        while(out.size()%136)out.push_back(op.constant(0));
        return out;
    }
    V nullifier(const V& nk,const V& chain,const V& uid){
        auto pref=pub(encode_public_string("KMAC"));
        add(pref,pub(encode_public_string("SparkPQ/reference/spent/v1")));
        auto message=bytepad(std::move(pref));
        auto encoded_key=pub(left_encode(nk.size()*8)); add(encoded_key,nk);
        add(message,bytepad(std::move(encoded_key)));
        add(message,frame({chain,uid}));
        add(message,pub(Bytes{0x01,0x80,0x02}));  // SP 800-185 right_encode(384)
        return sponge(std::move(message),136,0x04);
    }
    V parent(const V& node,const V& sibling,W bit){
        // Expand a shared scalar bit to an eight-bit mask, then swap 48 private bytes.
        W mask=op.xor_(bit,op.shl(bit,1));
        mask=op.xor_(mask,op.shl(mask,2));
        mask=op.xor_(mask,op.shl(mask,4));
        V left(48),right(48);
        for(unsigned i=0;i<48;++i){
            auto swap=op.and_(op.xor_(node[i],sibling[i]),mask);
            left[i]=op.xor_(node[i],swap);right[i]=op.xor_(sibling[i],swap);
        }
        return hash("node",{left,right});
    }
public:
    explicit Circuit(E& engine):op(engine){}
    std::vector<W> run(std::span<const W> witness,Span p){
        validate(p);
        if(witness.size()!=witness_width) throw std::invalid_argument("witness width");
        auto field=[&](size_t off,size_t size){
            return V(witness.begin()+off,witness.begin()+off+size);
        };
        auto ask=field(0,32),nk=field(32,32),pk=field(64,1184),salt=field(1248,32),uid=field(1280,36);
        const auto chain=pub(p.subspan(1,32));
        auto owner=hash("anchor",{chain,pk,ask,nk});
        auto addr=pub(Bytes{1});add(addr,chain);add(addr,owner);add(addr,pk);
        auto amount=uint64be(p.subspan(129,8))+uint64be(p.subspan(137,8));
        auto opening=pub(be(amount,8));add(opening,salt);
        auto coin=hash("note",{addr,opening});
        auto node=hash("leaf",{chain,uid,coin});
        for(unsigned i=0;i<2;++i)
            node=parent(node,field(1316+i*48,48),op.mask(op.shr(witness[1412],i),1));
        auto n=nullifier(nk,chain,uid);
        add(node,n);
        std::span<const W> state(node);
        std::vector<W> result;
        for(unsigned i=0;i<12;++i) result.push_back(word(state.subspan(8*i,8)));
        return result;
    }
};
} // namespace privacy_relation
