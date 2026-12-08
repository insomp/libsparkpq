#include "shielded_values_v6.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <bit>
#include <cmath>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::v6::values {
namespace detail {
using namespace bloom;
constexpr size_t types = 3, inputs = 3, notes = 7;
constexpr size_t label = types, blind_start = types + 1, stride = blind_start + blind_polys;
constexpr size_t aux_start = notes * stride * D;
constexpr size_t carry_bits = types * 7 * 3;
constexpr size_t slack_bits = notes * types * 7;
constexpr size_t width = notes * stride + (carry_bits + slack_bits + D - 1) / D;
static_assert(D == 64 && sizeof(Blind)*8 == blind_polys*D);
static_assert(sizeof(Commitment) == commitment_rows*D*2);

void require(bool ok, const char* reason) {
    if (!ok) throw std::invalid_argument(reason);
}
Bytes bytes(std::string_view s) { return Bytes(s.begin(),s.end()); }
Seed domain(std::string_view label_value) {
    Seed out{};
    Shake256(bytes(label_value)).squeeze(out);
    return out;
}
// The matrix changes at the suite boundary. Each output row is sampled with a
// distinct domain and has independent generators for the same binary opening.
const PolyVec& generators(size_t row) {
    static const auto matrix = [] {
        std::array<PolyVec,commitment_rows> result;
        for (size_t i=0;i<commitment_rows;++i) {
            Bytes label_bytes=bytes("SparkPQ/shielded/v6/typed-commitment/FIRO8-USDC6-USDT6");
            label_bytes.push_back(uint8_t(i));
            Shake256 stream(label_bytes);
            result[i].resize(stride);
            for (auto& poly:result[i])
                for (auto& coefficient:poly) coefficient=stream.uniform_mod(P);
        }
        return result;
    }();
    return matrix.at(row);
}
uint8_t blind_bit(const Blind& b,size_t i) { return (b[i/8]>>(i%8))&1u; }
uint8_t amount_bit(uint64_t amount,size_t i) { return (amount>>i)&1u; }
int digit(uint64_t value,size_t limb) { return (value>>(8*limb))&255u; }
size_t carry(size_t a,size_t limb) { return aux_start + (a*7+limb)*3; }
size_t slack(size_t i,size_t a) { return aux_start + carry_bits + (i*types+a)*7; }
uint16_t field(int x) { return uint16_t(x<0 ? int(P)+x : x); }
void term(LinearConstraint& c,size_t i,int k) { c.terms.emplace_back(i,field(k)); }

void put_note(Bytes& witness,size_t offset,const Opening& opening) {
    require(opening.asset<types,"unknown shielded asset");
    witness[offset+label*D+opening.asset]=1;
    for (size_t b=0;b<D;++b)
        witness[offset+opening.asset*D+b]=amount_bit(opening.amount,b);
    for (size_t b=0;b<blind_polys*D;++b)
        witness[offset+blind_start*D+b]=blind_bit(opening.blind,b);
}

const PublicParams& base_parameters() {
    static const auto pp = []{
        auto p=make_params(1,0,true);
        p.n=notes*commitment_rows; p.nB=0; p.m=width; p.m1=width+1;
        p.s1=1.2*140*std::sqrt(double(width*D+1));
        p.s3=std::sqrt(337.*(width*D+2));
        auto params=setup(p,domain("SparkPQ/shielded/v6/typed-balance/3in4out/FIRO8-USDC6-USDT6"));
        params.experimental=true;
        params.A.assign(p.n*width,Poly{});
        for (size_t i=0;i<notes;++i) {
            const size_t base=i*stride*D;
            for (size_t row=0;row<commitment_rows;++row) {
                const auto& g=generators(row);
                const size_t offset=(i*commitment_rows+row)*width+i*stride;
                std::copy(g.begin(),g.end(),params.A.begin()+offset);
            }
            LinearConstraint one, pad;
            for (size_t a=0;a<types;++a) {
                term(one,base+label*D+a,1);
                LinearConstraint gate;
                for (size_t b=0;b<D;++b) term(gate,base+a*D+b,1);
                for (size_t b=0;b<7;++b) term(gate,slack(i,a)+b,1<<b);
                term(gate,base+label*D+a,-int(D));
                params.extra.push_back(std::move(gate));
            }
            one.rhs=1;
            for (size_t b=types;b<D;++b) term(pad,base+label*D+b,1);
            params.extra.push_back(std::move(one));
            params.extra.push_back(std::move(pad));
        }
        params.Ah=to_ntt(params.A);
        for (size_t a=0;a<types;++a) for (size_t j=0;j<8;++j) {
            LinearConstraint row;
            for (size_t i=0;i<notes;++i) for (size_t b=0;b<8;++b)
                term(row,(i*stride+a)*D+j*8+b,(i<inputs?1:-1)*(1<<b));
            for (size_t b=0;b<3;++b) {
                if (j>0) term(row,carry(a,j-1)+b,1<<b);
                if (j<7) term(row,carry(a,j)+b,-256*(1<<b));
            }
            row.rhs=field((j>0?4:0)-(j<7?1024:0));
            params.extra.push_back(std::move(row));
        }
        return params;
    }();
    return pp;
}

PublicParams parameters(uint64_t fee) {
    auto pp=base_parameters();
    // The eight FIRO balance rows start the trailing block of 24 balance rows.
    const size_t start=pp.extra.size()-8*types;
    for (size_t j=0;j<8;++j)
        pp.extra[start+j].rhs=(uint32_t(pp.extra[start+j].rhs)+digit(fee,j))%P;
    return pp;
}
Bytes message(const Seed& intent,uint64_t fee,const Commitments& cm) {
    auto m=bytes("SparkPQ/shielded/v6/typed-balance/statement");
    m.insert(m.end(),intent.begin(),intent.end());
    for (unsigned i=0;i<8;++i) m.push_back(uint8_t(fee>>(8*i)));
    for (const auto& c:cm) m.insert(m.end(),c.begin(),c.end());
    return m;
}
Ring ring_for(const Commitments& cm) {
    std::vector<uint16_t> column;
    column.reserve(notes*commitment_rows*D);
    for (const auto& c:cm) for(size_t i=0;i<commitment_rows*D;++i) {
        const uint16_t x=c[2*i]+256u*c[2*i+1];
        require(x<P,"noncanonical shielded commitment");
        column.push_back(x);
    }
    Ring r{column.size(),{}};
    r.coeffs.reserve(64*r.nd);
    for (size_t k=0;k<64;++k) r.coeffs.insert(r.coeffs.end(),column.begin(),column.end());
    return r;
}
SecretKey witness(uint64_t fee,const Openings& openings) {
    SecretKey sk;
    sk.s.resize(width*D);
    for (size_t i=0;i<notes;++i) {
        const auto& o=openings[i];
        put_note(sk.s,i*stride*D,o);
        unsigned weight_slack=D-std::popcount(o.amount);
        for (size_t b=0;b<7;++b) sk.s[slack(i,o.asset)+b]=(weight_slack>>b)&1u;
    }
    for (size_t a=0;a<types;++a) {
        int c=0;
        for (size_t j=0;j<8;++j) {
            int total=c-(a==0 ? digit(fee,j) : 0);
            for (size_t i=0;i<notes;++i) if (openings[i].asset==a)
                total+=(i<inputs ? 1 : -1)*digit(openings[i].amount,j);
            require(total%256==0,"asset balance");
            c=total/256;
            require(c>=-4 && c<=3,"asset balance carry");
            if(j<7) for (size_t b=0;b<3;++b) sk.s[carry(a,j)+b]=((c+4)>>b)&1u;
        }
        require(c==0,"terminal asset balance");
    }
    return sk;
}
} // namespace detail
using namespace detail;

const bloom::Poly& amount_generator(size_t row,size_t asset) {
    require(asset<types,"unknown shielded value asset");
    return generators(row).at(asset);
}

const bloom::PolyVec& blind_generators(size_t row) {
    static const auto blinding=[] {
        std::array<bloom::PolyVec,commitment_rows> result;
        for (size_t i=0;i<commitment_rows;++i) {
            const auto& g=generators(i);
            result[i].assign(g.begin()+blind_start,g.end());
        }
        return result;
    }();
    return blinding.at(row);
}

Commitment commit(const Opening& opening) {
    Bytes note(stride*D);
    put_note(note,0,opening);
    Commitment out{};
    for (size_t row=0;row<commitment_rows;++row) {
        const auto& g=generators(row);
        bloom::Poly result{};
        for (size_t j=0;j<stride;++j) {
            bloom::Poly v{};
            std::copy_n(note.begin()+j*D,D,v.begin());
            result=bloom::poly_add(result,bloom::poly_mul(g[j],v));
        }
        for (size_t b=0;b<D;++b) {
            const uint16_t x=result[b]%P;
            const size_t pos=2*(row*D+b);
            out[pos]=uint8_t(x);
            out[pos+1]=uint8_t(x>>8);
        }
    }
    return out;
}

Bytes prove_balance(const Seed& intent,uint64_t fee,const Commitments& cm,const Openings& openings,const Seed& coins) {
    for (size_t i=0;i<notes;++i) require(commit(openings[i])==cm[i],"wrong typed note opening");
    auto pp=parameters(fee);
    auto ring=ring_for(cm);
    const auto sk=witness(fee,openings);
    auto sig=bloom::sign(pp,ring,bloom::ring_digest(ring),0,sk,message(intent,fee,cm),coins);
    return std::move(sig.proof);
}

bool verify_balance(const Seed& intent,uint64_t fee,const Commitments& cm,const Bytes& proof) {
    if (proof.empty() || proof.size()>256*1024) return false;
    try {
        auto pp=parameters(fee);
        auto ring=ring_for(cm);
        return bloom::verify(pp,ring,bloom::ring_digest(ring),message(intent,fee,cm),bloom::Signature{{},proof});
    } catch (const std::exception&) { return false; }
}
} // namespace sparkpq::shielded::v6::values
