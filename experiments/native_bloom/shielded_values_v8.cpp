#include "shielded_values_v8.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::v8::values {
namespace detail {
using namespace bloom;
constexpr size_t notes=3, rows=v6::values::commitment_rows, blind=v6::values::blind_polys;
constexpr size_t stride=1+blind, carry_start=notes*stride*D, width=notes*stride+1;
static_assert(D==64 && rows==2);

void require(bool ok,const char* why) { if (!ok) throw std::invalid_argument(why); }
Bytes bytes(std::string_view label) { return Bytes(label.begin(),label.end()); }
size_t carry(size_t limb) { return carry_start+2*limb; }
int digit(uint64_t amount,size_t limb) { return int((amount>>(8*limb))&255); }
uint16_t field(int x) { return uint16_t(x<0 ? int(P)+x : x); }

// In the v6 coin equation, fixing the asset fixes the label polynomial to
// X^asset. Only the selected amount generator and the 16 blind generators
// then act on private bits. Each row uses the same opening.
PublicParams base_parameters(uint8_t asset) {
    auto p=make_params(1,0,true);
    p.n=notes*rows; p.nB=0; p.m=width; p.m1=width+1;
    p.s1=1.2*140*std::sqrt(double(width*D+1));
    p.s3=std::sqrt(337.*(width*D+2));
    auto label=bytes("SparkPQ/shielded/v8/balance/1in2out/parameters");
    label.push_back(asset);
    Seed seed{};
    Shake256(label).squeeze(seed);
    auto pp=setup(p,seed);
    pp.experimental=true;
    pp.A.assign(p.n*width,Poly{});
    for(size_t note=0;note<notes;++note) for(size_t row=0;row<rows;++row) {
        const size_t offset=(note*rows+row)*width+note*stride;
        pp.A[offset]=v6::values::amount_generator(row,asset);
        const auto& h=v6::values::blind_generators(row);
        std::copy(h.begin(),h.end(),pp.A.begin()+offset+1);
    }
    pp.Ah=to_ntt(pp.A);
    for(size_t j=0;j<8;++j) {
        LinearConstraint eq;
        for(size_t note=0;note<notes;++note) for(size_t b=0;b<8;++b)
            eq.terms.emplace_back(note*stride*D+8*j+b,field((note==0 ? 1 : -1)*(1<<b)));
        for(size_t bit=0;bit<2;++bit) {
            if(j) eq.terms.emplace_back(carry(j-1)+bit,field(-(1<<bit)));
            if(j<7) eq.terms.emplace_back(carry(j)+bit,field(256*(1<<bit)));
        }
        pp.extra.push_back(std::move(eq));
    }
    LinearConstraint padding;
    for(size_t i=14;i<D;++i) padding.terms.emplace_back(carry_start+i,1);
    pp.extra.push_back(std::move(padding));
    return pp;
}

PublicParams parameters(uint8_t asset,uint64_t fee) {
    require(asset<3,"unsupported fee asset");
    static const std::array<PublicParams,3> bases{
        base_parameters(0),base_parameters(1),base_parameters(2)};
    auto pp=bases[asset];
    for(size_t j=0;j<8;++j) pp.extra[j].rhs=uint16_t(digit(fee,j));
    return pp;
}

Ring ring_for(uint8_t asset,const Commitments& cm) {
    require(asset<3,"unsupported fee asset");
    static const std::array<Commitment,3> labels{commit({0,0,{}}),commit({1,0,{}}),commit({2,0,{}})};
    const auto& label=labels[asset];
    std::vector<uint16_t> column;
    column.reserve(notes*rows*D);
    for(const auto& c:cm) for(size_t j=0;j<c.size();j+=2) {
        unsigned x=c[j]+256u*c[j+1], offset=label[j]+256u*label[j+1];
        require(x<P,"noncanonical typed commitment");
        column.push_back(uint16_t((x+P-offset)%P));
    }
    // BLOOM's nonrecursive public opening statement uses the same known
    // column in every position. It contains exactly the three supplied coins.
    Ring ring{column.size(),{}};
    ring.coeffs.reserve(D*column.size());
    for(size_t j=0;j<D;++j) ring.coeffs.insert(ring.coeffs.end(),column.begin(),column.end());
    return ring;
}

SecretKey witness(uint8_t asset,uint64_t fee,const Openings& openings) {
    SecretKey sk;
    sk.s.resize(width*D);
    for(size_t i=0;i<notes;++i) {
        const auto& n=openings[i];
        require(n.asset==asset,"fee asset differs from note asset");
        const size_t off=i*stride*D;
        for(size_t j=0;j<D;++j) sk.s[off+j]=(n.amount>>j)&1;
        for(size_t j=0;j<blind*D;++j) sk.s[off+D+j]=(n.blind[j/8]>>(j%8))&1;
    }
    unsigned incoming=0;
    for(size_t j=0;j<8;++j) {
        const unsigned sum=incoming+digit(openings[1].amount,j)+digit(openings[2].amount,j)+digit(fee,j);
        require((sum&255)==unsigned(digit(openings[0].amount,j)),"asset balance");
        incoming=sum>>8;
        if(j<7) {
            sk.s[carry(j)]=incoming&1;
            sk.s[carry(j)+1]=(incoming>>1)&1;
        }
    }
    require(incoming==0,"terminal asset balance");
    return sk;
}

Bytes message(const Seed& intent,uint8_t asset,uint64_t fee,const Commitments& cm) {
    auto result=bytes("SparkPQ/shielded/v8/balance/1in2out/statement");
    result.insert(result.end(),intent.begin(),intent.end());
    result.push_back(asset);
    for(size_t j=0;j<8;++j) result.push_back(uint8_t(fee>>(8*j)));
    for(const auto& c:cm) result.insert(result.end(),c.begin(),c.end());
    return result;
}
} // namespace detail

Bytes prove_balance(const Seed& intent,uint8_t asset,uint64_t fee,const Commitments& cm,
                    const Openings& openings,const Seed& randomness) {
    for(size_t j=0;j<cm.size();++j)
        detail::require(commit(openings[j])==cm[j],"wrong typed note opening");
    auto pp=detail::parameters(asset,fee);
    auto ring=detail::ring_for(asset,cm);
    auto sk=detail::witness(asset,fee,openings);
    auto sig=bloom::sign(pp,ring,bloom::ring_digest(ring),0,sk,
                         detail::message(intent,asset,fee,cm),randomness);
    return std::move(sig.proof);
}

bool verify_balance(const Seed& intent,uint8_t asset,uint64_t fee,const Commitments& cm,const Bytes& body) {
    if(body.empty() || body.size()>128*1024) return false;
    try {
        auto pp=detail::parameters(asset,fee);
        auto ring=detail::ring_for(asset,cm);
        return bloom::verify(pp,ring,bloom::ring_digest(ring),detail::message(intent,asset,fee,cm),{{},body});
    } catch(const std::exception&) {return false;}
}
} // namespace sparkpq::shielded::v8::values
