#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

// Research framing for the unweighted, rank-eight Spark PQ lab profile.
// The old ANH1 Gaussian response blobs and every public statement remain intact.
// Public algebraic validation still goes through the original proof verifier.
namespace compact_wire {

using Bytes = std::vector<std::uint8_t>;
constexpr unsigned tag_bytes = 64, hint_count = 21 * 64;
constexpr unsigned old_marker = 0x31484e41, new_marker = 0x31433852; // ANH1, R8C1
constexpr std::size_t max_frame = 131072 + tag_bytes;

inline void require(bool ok) {
    if (!ok) throw std::invalid_argument("invalid compact rank-eight proof frame");
}
struct Reader {
    std::span<const std::uint8_t> b;
    std::size_t at = 0;
    std::uint32_t take(unsigned n) {
        require(n <= 32 && at <= b.size()*8 && n <= b.size()*8-at);
        std::uint32_t out = 0;
        for (unsigned i=0; i<n; ++i,++at)
            out |= std::uint32_t((b[at/8]>>(at%8))&1u) << i;
        return out;
    }
    void finish() {
        require((at+7)/8==b.size());
        while (at%8) require(take(1)==0);
    }
};
struct Writer {
    Bytes b;
    std::size_t at = 0;
    void put(std::uint32_t val,unsigned n) {
        require(n<=32 && at <= max_frame*8 && n <= max_frame*8-at);
        for(unsigned i=0;i<n;++i,++at) {
            if(at%8==0) b.push_back(0);
            b.back() |= std::uint8_t(((val>>i)&1u)<<(at%8));
        }
    }
};
inline void copy_bits(Reader& r, Writer& w, std::size_t n) {
    while(n) {
        unsigned width=unsigned(std::min<std::size_t>(n,32));
        w.put(r.take(width),width); n-=width;
    }
}
inline int read_rice(Reader& r,unsigned k) {
    unsigned q=0;
    while(r.take(1)) require(++q<=48);
    int a=int((q<<k)|r.take(k)); return a && r.take(1) ? -a : a;
}
inline void write_rice(Writer& w,int x,unsigned k) {
    unsigned a=unsigned(x<0 ? -x : x);
    for(unsigned i=0;i<(a>>k);++i) w.put(1,1);
    w.put(0,1); w.put(a,k); if(a) w.put(x<0,1);
}
struct Shape { unsigned k,m; };
inline void prefix(Reader& r,Writer& w,Shape p) {
    require(p.k<=6 && (p.m==131 || p.m==124 || p.m==123));
    copy_bits(r,w,hint_count*26 + 5*64*32);
    // floor(log2(sigma3)) from the original integer width ratio.
    unsigned rice=0;
    for(unsigned v=337*(p.m*64+p.k+2);v>=4;v/=4) ++rice;
    for(unsigned i=0;i<256;++i) write_rice(w,read_rice(r,rice),rice);
    copy_bits(r,w,(p.k*64 + 4*64 + 4*(64-2) + 2*64)*32 + 256);
}

inline std::uint32_t read_length(Reader& r) {
    std::uint32_t v=0;
    for(unsigned i=0;i<3;++i) {
        auto x=r.take(8); v|=(x&127u)<<(7*i);
        if(!(x&128u)) {require(!i || x>0); return v;}
    }
    throw std::invalid_argument("overlong frame length");
}
inline void write_length(Writer& w,std::uint32_t v) {
    do {auto x=v&127u; v>>=7; w.put(x|(v?128u:0u),8);} while(v);
}
// Fixed symmetric model. All 33 legal hint values have positive frequency.
// Profile frozen using a prior synthetic k=4 reference. No table travels on wire.
constexpr std::uint32_t scale_bits=14, scale=1u<<scale_bits, lower=1u<<23;
constexpr auto cdf=[] {
    std::array<unsigned,17> f{0,3830,1145,165,15,2,1,1,1,1,1,1,1,1,1,1,1};
    f[0]=scale;
    for(unsigned i=1;i<f.size();++i) f[0]-=2*f[i];
    std::array<unsigned,34> c{};
    for(int x=-16;x<=16;++x) c[x+17]=c[x+16]+f[x<0?-x:x];
    return c;
}();
static_assert(cdf.back()==scale);

inline void put_hints(Writer& w,const std::array<int,hint_count>& hints) {
    std::uint32_t state=lower;
    Bytes reversed;
    for(auto it=hints.rbegin();it!=hints.rend();++it) {
        require(*it>=-16 && *it<=16);
        unsigned sym=unsigned(*it+16), start=cdf[sym], f=cdf[sym+1]-start;
        const std::uint32_t limit=((lower>>scale_bits)<<8)*f;
        while(state>=limit) {reversed.push_back(std::uint8_t(state));state>>=8;}
        state=((state/f)<<scale_bits)+(state%f)+start;
    }
    w.put(state,32);
    for(auto it=reversed.rbegin();it!=reversed.rend();++it) w.put(*it,8);
}
inline void get_hints(Reader& r,Writer& w) {
    std::uint32_t state=r.take(32);
    require(state>=lower && state<(lower<<8));
    for(unsigned i=0;i<hint_count;++i) {
        unsigned slot=state&(scale-1u);
        unsigned sym=unsigned(std::upper_bound(cdf.begin(),cdf.end(),slot)-cdf.begin()-1);
        unsigned f=cdf[sym+1]-cdf[sym];
        state=f*(state>>scale_bits)+slot-cdf[sym];
        while(state<lower) state=(state<<8)|r.take(8);
        write_rice(w,int(sym)-16,1);
    }
    require(state==lower);
}

inline Bytes transcode(std::span<const std::uint8_t> src,Shape shape,bool compact) {
    require(src.size()<=max_frame && src.size()>=tag_bytes+4);
    Reader r{src}; Writer w;
    copy_bits(r,w,tag_bytes*8);
    require(r.take(32)==(compact?old_marker:new_marker));
    w.put(compact?new_marker:old_marker,32);
    prefix(r,w,shape);
    for(unsigned i=0;i<4;++i) {
        auto size=compact?r.take(32):read_length(r);
        require(size<=131072 && (i%2!=0 || size>=4));
        if(compact) write_length(w,size); else w.put(size,32);
        copy_bits(r,w,std::size_t(size)*8);
    }
    if(compact) {
        std::array<int,hint_count> hints{};
        for(auto& x:hints) x=read_rice(r,1);
        put_hints(w,hints);
    } else get_hints(r,w);
    r.finish();
    return std::move(w.b);
}
inline Bytes encode(std::span<const std::uint8_t> legacy,Shape shape) {
    return transcode(legacy,shape,true);
}
inline Bytes decode(std::span<const std::uint8_t> compact,Shape shape) {
    auto legacy=transcode(compact,shape,false);
    // Reject nonminimal rANS representations and any alternative framing.
    auto canonical=encode(legacy,shape);
    require(std::equal(compact.begin(),compact.end(),canonical.begin(),canonical.end()));
    return legacy;
}
} // namespace compact_wire
