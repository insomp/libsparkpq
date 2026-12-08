#include "joint_asset_lab.hpp"
#include <bloom/lrs.h>
#include <bloom/shake.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cmath>
#include <stdexcept>
#include <string>
#include <utility>
#include <sys/random.h>

namespace sparkpq::joint_lab {
namespace {
using namespace bloom;
constexpr size_t blinds = 24, key_width = 16;
struct Layout {
    bool compact;
    size_t blind_offset, stride, carry, signer, width;
    explicit Layout(unsigned version)
        : compact(version == 2), blind_offset(compact ? 3 : 5), stride(blind_offset + blinds),
          carry(4 * stride), signer(carry + (compact ? 2 : 1)),
          width(signer + (compact ? 2 : 3) * key_width + (compact ? 0 : 1)) {}
    size_t selector_bit(size_t i) const {
        return compact ? carry * D + 42 + i : (width - 1) * D + i;
    }
    size_t slack_bit(size_t note, size_t asset, unsigned b) const {
        return (carry + 1) * D + (2 * note + asset) * 7 + b;
    }
};
using Values = std::array<uint64_t, 4>;
using Assets = std::array<unsigned, 4>;
struct Statement {
    uint8_t version{};
    Seed context{};
    uint64_t fee{};
    std::array<Poly, 4> commitments{};
    std::array<std::vector<uint16_t>, 3> keys;
};
void require(bool ok, const char* message) {
    if (!ok) throw std::invalid_argument(message);
}
Seed fresh() {
    Seed seed{};
    size_t offset = 0;
    while (offset < seed.size()) {
        const auto n = getrandom(seed.data() + offset, seed.size() - offset, 0);
        if (n < 0 && errno == EINTR) continue;
        require(n > 0, "randomness");
        offset += size_t(n);
    }
    return seed;
}
Seed domain(const std::string& label) {
    Seed seed{};
    Shake128(Bytes(label.begin(), label.end())).squeeze(seed);
    return seed;
}
uint16_t field(int64_t x) {
    x %= int64_t(P);
    return uint16_t(x < 0 ? x + P : x);
}
void term(LinearConstraint& row, size_t index, int64_t value) {
    if (value != 0) row.terms.emplace_back(index, field(value));
}
size_t bit(size_t poly, size_t coefficient = 0) { return poly * D + coefficient; }
void append_word(Bytes& data, uint16_t x) {
    require(x < P, "noncanonical coefficient");
    data.push_back(uint8_t(x));
    data.push_back(uint8_t(x >> 8));
}
Bytes encode(const Statement& s) {
    Bytes data{'J','A','L',s.version};
    data.insert(data.end(), s.context.begin(), s.context.end());
    for (unsigned i = 0; i < 8; ++i) data.push_back(uint8_t(s.fee >> (8*i)));
    for (const auto& c : s.commitments) for (auto x : c) append_word(data, uint16_t(x));
    for (const auto& key : s.keys) {
        require(key.size() == 2*D, "key size");
        for (auto x : key) append_word(data, x);
    }
    return data;
}
Statement decode(const Bytes& data) {
    require(data.size() == statement_bytes && data[0]=='J' && data[1]=='A' && data[2]=='L' && (data[3]==1 || data[3]==2), "statement");
    Statement s;
    s.version=data[3];
    std::copy_n(data.begin()+4,32,s.context.begin());
    for (unsigned i=0; i<8; ++i) s.fee |= uint64_t(data[36+i]) << (8*i);
    size_t pos=44;
    auto read_word = [&]() {
        uint16_t x = uint16_t(data[pos] + 256u*data[pos+1]); pos+=2;
        require(x<P,"field range"); return x;
    };
    for (auto& c : s.commitments) for (auto& x : c) x=read_word();
    for (auto& key : s.keys) {
        key.resize(2*D);
        for (auto& x : key) x=read_word();
        require(std::any_of(key.begin(),key.end(),[](auto x){return x!=0;}),"zero key");
    }
    require(s.keys[0]!=s.keys[1] && s.keys[0]!=s.keys[2] && s.keys[1]!=s.keys[2],"duplicate policy key");
    return s;
}
PublicParams key_parameters() {
    return setup(make_params(1,0,true), domain("SparkPQ/JAL/authorization/v1"));
}
PublicParams parameters(const Statement& s) {
    const Layout layout(s.version);
    const auto [compact,blind_offset,stride,carry,signer,width] = layout;
    auto p = make_params(1,0,true);
    p.n=4; p.nB=0; p.m=width; p.m1=width+1;
    p.s1=1.2*140*std::sqrt(double(width*D+1));
    p.s3=std::sqrt(337.*(width*D+2));
    auto pp=setup(p,domain(compact ? "SparkPQ/JAL/joint/v2" : "SparkPQ/JAL/joint/v1"));
    pp.experimental=true;
    Shake128 x(domain("SparkPQ/JAL/value-generator/v1"));
    PolyVec generators(3+blinds);
    for (auto& g:generators) for (auto& c:g) c=x.uniform_mod(P);
    pp.A.assign(4*width,Poly{});
    for (size_t i=0;i<4;++i) {
        const size_t base=i*stride;
        for (size_t j=0;j<3;++j) pp.A[i*width+base+j]=generators[j];
        for (size_t j=0;j<blinds;++j) pp.A[i*width+base+blind_offset+j]=generators[3+j];
        if (compact) {
            // Binary coefficients give an exact integer Hamming weight in [0,64].
            // The inactive amount and its seven-bit slack must both be zero.
            for (size_t asset=0; asset<2; ++asset) {
                LinearConstraint row;
                for (size_t b=0; b<D; ++b) term(row,bit(base+asset,b),1);
                for (unsigned b=0; b<7; ++b) term(row,layout.slack_bit(i,asset,b),1<<b);
                term(row,bit(base+2),asset==0 ? int(D) : -int(D));
                row.rhs=asset==0 ? D : 0;
                pp.extra.push_back(std::move(row));
            }
        } else {
            for (size_t b=0;b<D;++b) {
                LinearConstraint a0,a1;
                term(a0,bit(base,b),1); term(a0,bit(base+3,b),1); term(a0,bit(base+2),1);
                a0.rhs=1; pp.extra.push_back(std::move(a0));
                term(a1,bit(base+1,b),1); term(a1,bit(base+4,b),1); term(a1,bit(base+2),-1);
                pp.extra.push_back(std::move(a1));
            }
        }
        LinearConstraint pad;
        for (size_t b=1;b<D;++b) term(pad,bit(base+2,b),1);
        pp.extra.push_back(std::move(pad));
    }
    pp.Ah=to_ntt(pp.A);
    for (unsigned asset=0;asset<2;++asset) {
        for (unsigned limb=0;limb<8;++limb) {
            LinearConstraint row;
            for (size_t i=0;i<4;++i) for(unsigned b=0;b<8;++b)
                term(row,bit(i*stride+asset,8*limb+b),(i<2?1:-1)*(1<<b));
            for (unsigned b=0;b<3;++b) {
                if(limb>0) term(row,bit(carry,asset*21+3*(limb-1)+b),1<<b);
                if(limb<7) term(row,bit(carry,asset*21+3*limb+b),-256*(1<<b));
            }
            const int fee_byte=asset==0?int((s.fee>>(8*limb))&255):0;
            row.rhs=field(fee_byte+(limb>0?4:0)-(limb<7?1024:0));
            pp.extra.push_back(std::move(row));
        }
    }
    const auto kp=key_parameters();
    LinearConstraint count;
    for (size_t i=0;i<3;++i) term(count,layout.selector_bit(i),1);
    count.rhs=compact ? 1 : 2;
    for (size_t slot=0;slot<(compact ? 2u : 3u);++slot) {
        for(size_t r=0;r<2;++r) for(size_t j=0;j<D;++j) {
            LinearConstraint eq;
            for(size_t l=0;l<key_width;++l) for(size_t b=0;b<D;++b) {
                const auto& a=kp.A[r*key_width+l];
                const int64_t coefficient=j>=b ? int64_t(a[j-b]) : -int64_t(a[D+j-b]);
                term(eq,bit(signer+slot*key_width+l,b),coefficient);
            }
            if (compact) {
                // e_i selects the omitted key. Map the two slots to the
                // remaining keys in increasing order, using one shared selector.
                for(size_t omitted=0;omitted<3;++omitted) {
                    const size_t selected=slot+(slot>=omitted);
                    term(eq,layout.selector_bit(omitted),-int64_t(s.keys[selected][r*D+j]));
                }
            } else {
                term(eq,layout.selector_bit(slot),-int64_t(s.keys[slot][r*D+j]));
            }
            pp.extra.push_back(std::move(eq));
        }
    }
    pp.extra.push_back(std::move(count));
#ifdef SPARKPQ_JOINT_HINTED
    enable_hints_lab(pp);
#endif
    return pp;
}
Ring ring_for(const Statement& s) {
    Ring r{4*D,{}};
    r.coeffs.reserve(64*4*D);
    for(size_t i=0;i<64;++i) for(const auto& c:s.commitments) for(auto x:c) r.coeffs.push_back(uint16_t(x));
    return r;
}
Poly commit_note(const PublicParams& pp,const SecretKey& sk,const Layout& layout,size_t i) {
    const size_t stride=layout.stride, width=layout.width, start=i*stride;
    Poly cm{};
    for(size_t j=0;j<stride;++j) {
        Poly v{};
        for(size_t b=0;b<D;++b) v[b]=sk.s[bit(start+j,b)];
        cm=poly_add(cm,poly_mul(pp.A[i*width+start+j],v));
    }
    for(auto& x:cm)x%=P;
    return cm;
}
int digit(uint64_t x,unsigned limb) { return int((x>>(8*limb))&255); }
}
static Fixture generate(unsigned variant, unsigned control, unsigned version) {
    require(version==1 || version==2,"fixture version");
    const Layout layout(version);
    const auto [compact,blind_offset,stride,carry,signer,width] = layout;
    require(variant <= 2,"fixture variant");
    Statement s;
    s.version=uint8_t(version);
    s.context=fresh(); s.fee=7;
    // Independent owner secrets; only the selected subset is copied.
    const auto kp=key_parameters();
    std::array<KeyPair,3> parties;
    for(size_t i=0;i<3;++i) { parties[i]=keygen(kp,fresh()); s.keys[i]=parties[i].pk; }
    auto pp=parameters(s);
    Values amounts{100007,250001,100000,250001};
    Assets assets{0,1,0,1};
    if (variant==1) amounts={7,UINT64_MAX,0,UINT64_MAX};
    if (variant==2) {
        amounts={UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX-7};
        assets={0,0,0,0};
    }
    SecretKey sk; sk.s.resize(width*D);
    Shake128 rng(fresh());
    for(size_t i=0;i<4;++i) {
        const size_t start=i*stride;
        sk.s[bit(start+2)]=assets[i];
        for(size_t b=0;b<D;++b) {
            const uint8_t digit_bit=(amounts[i]>>b)&1u;
            sk.s[bit(start+assets[i],b)]=digit_bit;
            if (compact) continue;
            sk.s[bit(start+3,b)]=1-assets[i]-sk.s[bit(start,b)];
            sk.s[bit(start+4,b)]=assets[i]-sk.s[bit(start+1,b)];
        }
        if (compact) {
            const unsigned slack=D-std::popcount(amounts[i]);
            for(unsigned b=0;b<7;++b) sk.s[layout.slack_bit(i,assets[i],b)]=(slack>>b)&1u;
        }
        for(size_t j=0;j<blinds;++j) for(size_t b=0;b<D;++b) sk.s[bit(start+blind_offset+j,b)]=rng.uniform_mod(2);
        s.commitments[i]=commit_note(pp,sk,layout,i);
    }
    for(unsigned asset=0;asset<2;++asset) {
        int c=0;
        for(unsigned limb=0;limb<8;++limb) {
            int total=c-(asset==0?digit(s.fee,limb):0);
            for(size_t i=0;i<4;++i) if (assets[i]==asset) total+=(i<2?1:-1)*digit(amounts[i],limb);
            require(total%256==0,"fixture balance"); c=total/256;
            require(c>=-4&&c<=3,"fixture carry");
            if(limb<7)for(unsigned b=0;b<3;++b)sk.s[bit(carry,asset*21+3*limb+b)]=((c+4)>>b)&1u;
        }
        require(c==0,"fixture top carry");
    }
    if (compact) sk.s[layout.selector_bit(variant)]=1;
    for(size_t i=0;i<3;++i) if(i!=variant) {
        const size_t slot=compact ? i-(i>variant) : i;
        if (!compact) sk.s[layout.selector_bit(i)]=1;
        std::copy(parties[i].sk.s.begin(),parties[i].sk.s.end(),sk.s.begin()+bit(signer+slot*key_width));
    }
    if (control==1) {
        // A second copy of the same secret cannot satisfy both distinct slots.
        const size_t first=compact ? 0 : 1, second=compact ? 1 : 2;
        std::copy_n(sk.s.begin()+bit(signer+first*key_width),key_width*D,
                    sk.s.begin()+bit(signer+second*key_width));
    } else if (control==2 || control==3) {
        // Recommit the invalid amounts so rejection cannot come from stale commitments.
        if (control==2) {
            sk.s[bit(2*stride,0)]^=1;
            sk.s[bit(3*stride+1,0)]^=1;
        } else {
            // The same forbidden asset bit on both sides preserves both balances.
            sk.s[bit(1)]=1;
            sk.s[bit(2*stride+1)]=1;
        }
        for(size_t i=0;i<4;++i) {
            const size_t start=i*stride;
            if (compact) {
                for(unsigned a=0;a<2;++a) {
                    unsigned weight=0;
                    for(unsigned b=0;b<D;++b) weight+=sk.s[bit(start+a,b)];
                    const unsigned slack=(assets[i]==a) ? D-weight : 0;
                    for(unsigned b=0;b<7;++b) sk.s[layout.slack_bit(i,a,b)]=(slack>>b)&1u;
                }
            } else if (control==2) {
                sk.s[bit(start+3)]=1-assets[i]-sk.s[bit(start)];
                sk.s[bit(start+4)]=assets[i]-sk.s[bit(start+1)];
            }
            s.commitments[i]=commit_note(pp,sk,layout,i);
        }
    } else if (control==4) {
        sk.s[layout.selector_bit(0)]^=1; // invalid selector count
    } else if (control==5) {
        // Keep the count valid, but claim another subset.
        std::swap(sk.s[layout.selector_bit(0)],sk.s[layout.selector_bit(1)]);
    }
    auto ring=ring_for(s);
    auto data=encode(s);
    SignStats stats;
    auto sig=sign(pp,ring,ring_digest(ring),0,sk,data,fresh(),&stats);
    require(sig.tag.empty(),"unexpected tag");
#ifdef SPARKPQ_JOINT_HINTED
    sig.proof=pack_hinted_lab(pp.prm,sig.proof);
#endif
    return {std::move(data),std::move(sig.proof),stats.attempts};
}
Fixture make_fixture(unsigned variant, unsigned version) { return generate(variant,0,version); }
bool verify(const Bytes& statement,const Bytes& proof) {
    if(proof.empty()||proof.size()>proof_limit) return false;
    try {
        const auto s=decode(statement);
        auto pp=parameters(s);
        auto ring=ring_for(s);
#ifdef SPARKPQ_JOINT_HINTED
        auto native=unpack_hinted_lab(pp.prm,proof);
        if(pack_hinted_lab(pp.prm,native)!=proof) return false;
        return bloom::verify(pp,ring,ring_digest(ring),statement,Signature{{},native});
#else
        return bloom::verify(pp,ring,ring_digest(ring),statement,Signature{{},proof});
#endif
    } catch(const std::exception&) { return false; }
}
void check_negative_controls() {
    for(unsigned version : {1u,2u}) for(unsigned control : {1u,2u,3u,4u,5u}) {
        auto bad=generate(0,control,version);
        require(!verify(bad.statement,bad.proof),"negative control accepted");
    }
}
}
