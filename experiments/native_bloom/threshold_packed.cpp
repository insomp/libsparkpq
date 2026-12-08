#include "threshold_packed.hpp"
#include "threshold_member_internal.hpp"
#include "threshold_wire.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <string_view>

namespace sparkpq::native_bloom::threshold::packed {
namespace {
using bloom::D;
using bloom::P;
using bloom::Poly;
using bloom::PolyVec;
constexpr size_t value=OFFLINE_KEY, input_blind=value+1, refresh_blind=input_blind+R;
struct Layout {
    size_t factors,rem,slack,masks_start,width;
    explicit Layout(bool optimized): factors(optimized ? refresh_blind : refresh_blind+R),
        rem(factors+rank),slack(rem+8),masks_start(slack+(optimized ? 1 : 8)),
        width(masks_start+4*OFFLINE_MASK) {}
};
constexpr std::array<std::array<unsigned,2>,6> pairs{{{0,1},{0,2},{1,0},{1,2},{2,0},{2,1}}};

void check(bool ok,const char* err) {
    if(!ok) throw std::invalid_argument(err);
}
Seed setup_seed(const OfflineSuite& suite,bool optimized) {
    const std::string_view label=optimized ? "SparkPQ/threshold/funded-packed-module-lwr/fixed-v2"
                                           : "SparkPQ/threshold/funded-packed-module-lwr/v1";
    Bytes data(label.begin(),label.end());
    data.insert(data.end(),suite.seed().begin(),suite.seed().end());
    Seed seed{};
    bloom::Shake256(data).squeeze(seed);
    return seed;
}

// Bit-exact input and matrix domains of the packed-rank-8 research prototype.
// Public coin coefficients are little-endian and canonical on admission.
PolyVec coin_factors(const Coin& coin) {
    check(coin.key.size()==2*D,"packed owner public key width");
    Bytes b={'S','P','Q','-','P','A','C','K','E','D','-','B','I','N','A','R','Y',1,rank};
    auto absorb=[&](uint32_t x) {
        check(x<P,"noncanonical packed coin");
        b.push_back(uint8_t(x));
        b.push_back(uint8_t(x>>8));
    };
    for(auto x:coin.key) absorb(x);
    for(auto x:coin.commitment) absorb(x);
    bloom::Shake128 h(b);
    PolyVec hs(rank);
    for(auto& a:hs) for(auto& bit:a) bit=h.uniform_mod(2);
    return hs;
}
const PolyVec& key_matrix() {
    static const auto matrix=[] {
        Seed seed{};seed[0]=uint8_t(9901);seed[1]=uint8_t(9901>>8);seed[2]=0x53;
        bloom::Shake128 h(seed);
        PolyVec out(rank*OFFLINE_BASE);
        for(auto& a:out) for(auto& x:a) x=h.uniform_mod(P);
        return out;
    }();
    return matrix;
}
Poly evaluate(const PolyVec& hs,const bloom::SecretKey& key) {
    check(key.s.size()==OFFLINE_KEY*D,"packed ownership witness width");
    check(std::all_of(key.s.begin(),key.s.end(),[](auto b){return b<=1;}),"nonbinary packed owner");
    Poly total{};
    for(size_t lane=0;lane<rank;++lane) {
        Poly part{};
        for(size_t i=0;i<OFFLINE_BASE;++i) {
            Poly s{};
            std::copy_n(key.s.begin()+i*D,D,s.begin());
            part=bloom::poly_add(part,bloom::poly_mul(key_matrix()[lane*OFFLINE_BASE+i],s));
        }
        total=bloom::poly_add(total,bloom::poly_mul(hs[lane],part));
    }
    for(auto& x:total) x%=P;
    return total;
}
Coeffs buckets(const Poly& evaluated) {
    Coeffs result;
    for(auto x:evaluated) result.push_back(uint16_t(x>>8));
    return result;
}
uint32_t upper_remainder(uint16_t octet) {
    return std::min(255u,P-1-uint32_t(octet)*256u);
}
void set_poly(Bytes& bytes,size_t index,const Poly& poly) {
    for(size_t c=0;c<D;++c) {
        check(poly[c]<=1,"nonbinary packed witness");
        bytes[index*D+c]=uint8_t(poly[c]);
    }
}
}

bloom::PolyVec binary_factors(const Coin& coin) { return coin_factors(coin); }
bloom::Poly evaluate_tag(const bloom::PolyVec& hs, const bloom::SecretKey& key) { return evaluate(hs,key); }

Coeffs tag(const OfflineSuite& suite,const Coin& coin,const bloom::SecretKey& key) {
    check(coin.key==suite.public_key(key),"packed note secret does not open funded key");
    return buckets(evaluate(coin_factors(coin),key));
}

Bytes transcript(const AuthKeys& auth,const Bytes& message) {
    constexpr std::string_view label="SparkPQ/threshold/packed-member/authorized-intent/v1";
    Bytes b(label.begin(),label.end());
    for(const auto& key:auth) {
        check(key.size()==2*D,"packed authorization key width");
        for(auto v:key) {
            check(v<P,"packed authorization coefficient");
            b.push_back(uint8_t(v));b.push_back(uint8_t(v>>8));
        }
    }
    b.insert(b.end(),message.begin(),message.end());
    return b;
}

bloom::PublicParams parameters(const OfflineSuite& suite,const Coeffs& public_tag,unsigned k,bool optimized) {
    const auto [factors,rem,slack,masks_start,width]=Layout(optimized);
    check(k<=7,"packed recursion level");
    check(public_tag.size()==D && std::all_of(public_tag.begin(),public_tag.end(),[](auto c){return c<256;}),
          "packed tag is 64 octets");
    auto p=bloom::make_params(1,k,true);
    p.n=rows;p.nB=0;p.m=width;p.m1=p.m+k+1;
    p.s1=1.2*140*std::sqrt(double(width*D+k+1));
    p.s3=std::sqrt(337.0*double(width*D+k+2));
    auto pp=bloom::setup(p,setup_seed(suite,optimized));
    pp.experimental=true;
    pp.A.assign(rows*width,Poly{});
    auto set=[&](size_t row,size_t col,const Poly& a){pp.A[row*width+col]=a;};
    for(size_t r=0;r<2;++r) {
        for(size_t j=0;j<OFFLINE_BASE;++j) set(r,j,suite.master_matrix()[r*OFFLINE_BASE+j]);
        for(size_t j=0;j<OFFLINE_MASK;++j) set(r,OFFLINE_BASE+j,suite.mask_matrix()[r*OFFLINE_MASK+j]);
    }
    if(optimized) {
        // The spending statement fixes both the denomination and refresh opening.
        // Substitute their known polynomials. Only the funded input blind stays private.
        Poly amount_bits{};
        for(size_t c=0;c<D;++c) amount_bits[c]=((wire::fixed_principal-1)>>c)&1;
        auto public_value=bloom::poly_mul(suite.value_generator(),amount_bits);
        for(auto& x:public_value) x%=P;
        set(2,value,public_value);
        set(3,value,suite.values().commit(wire::refresh(suite,wire::fixed_principal)));
        // Binary coefficients and D < p make these two constraints equivalent to w[value]=1.
        pp.extra.push_back({{{value*D,1}},1});
        bloom::LinearConstraint unit;
        for(size_t c=0;c<D;++c)unit.terms.emplace_back(value*D+c,1);
        unit.rhs=1;pp.extra.push_back(std::move(unit));
    } else {
        set(2,value,suite.value_generator());
        set(3,value,suite.value_generator());
    }
    for(size_t j=0;j<R;++j) {
        set(2,input_blind+j,suite.blind_generators()[j]);
        if(!optimized) set(3,refresh_blind+j,suite.blind_generators()[j]);
    }
    for(size_t j=0;j<rank;++j) {Poly bit{};bit[0]=1u<<j;set(4,factors+j,bit);}
    for(size_t pos=0;pos<2;++pos) for(size_t r=0;r<2;++r) {
        const size_t start=masks_start+2*pos*OFFLINE_MASK;
        for(size_t j=0;j<OFFLINE_MASK;++j) {
            const auto& a=suite.mask_matrix()[r*OFFLINE_MASK+j];
            Poly minus{};
            for(size_t c=0;c<D;++c) minus[c]=(P-a[c])%P;
            set(5+2*pos+r,start+j,a);
            set(5+2*pos+r,start+OFFLINE_MASK+j,minus);
        }
    }
    pp.Ah=bloom::to_ntt(pp.A);
    pp.packed_gate.inputs=factors;
    pp.packed_gate.remainders=rem;
    pp.packed_gate.matrix=key_matrix();
    if(optimized) pp.packed_gate.top_correction=slack;
    for(size_t c=0;c<D;++c) {
        pp.packed_gate.bucket_start[c]=uint32_t(public_tag[c])*256;
        bloom::LinearConstraint bound;
        if(optimized) {
            // Lower the weight of the top bit from 128 to 29 only in the last
            // bucket. The resulting representable interval is exactly [0,156].
            bound.terms.emplace_back(slack*D+c,1);
            if(public_tag[c]==255) bound.terms.emplace_back((rem+7)*D+c,P-1);
        } else {
            bound.rhs=upper_remainder(public_tag[c]);
            for(size_t j=0;j<8;++j) {
                bound.terms.emplace_back((rem+j)*D+c,1u<<j);
                bound.terms.emplace_back((slack+j)*D+c,1u<<j);
            }
        }
        pp.extra.push_back(std::move(bound));
    }
    return pp;
}

bloom::Ring ring(const OfflineSuite& s,const std::vector<FundedCoin>& cover,const Input& in,const AuthKeys& auth) {
    // Preserve the original admission rules and the exact six ordered, distinct
    // role pairs. Replace the six SHAKE nonce rows with one packed public row.
    const auto original=MemberBuilder::ring(s,cover,in,auth);
    std::vector<Coeffs> packed;
    for(const auto& record:cover) {
        Coeffs words(D,0);
        const auto hs=coin_factors(record.coin);
        for(size_t j=0;j<rank;++j) for(size_t c=0;c<D;++c) words[c]|=uint16_t(hs[j][c]<<j);
        packed.push_back(std::move(words));
    }
    bloom::Ring result{rows*D,{}};
    result.coeffs.reserve(original.size()*result.nd);
    for(size_t i=0;i<original.size();++i) {
        const auto column=original.coeffs.begin()+i*original.nd;
        const size_t record=(i%(cover.size()*pairs.size()))/pairs.size();
        result.coeffs.insert(result.coeffs.end(),column,column+4*D);
        result.coeffs.insert(result.coeffs.end(),packed[record].begin(),packed[record].end());
        result.coeffs.insert(result.coeffs.end(),column+10*D,column+original.nd);
    }
    return result;
}

std::pair<size_t,bloom::SecretKey> witness(const OfflineSuite& s,const std::vector<FundedCoin>& cover,
        const SpendWitness& w,const Input& in,const AuthKeys& auth,const MaskWitness& masks,bool optimized) {
    const auto [factors,rem,slack,masks_start,width]=Layout(optimized);
    check(w.index<cover.size(),"packed witness index");
    const auto& record=cover[w.index];
    check(w.owner.coin.key==record.coin.key && w.owner.coin.commitment==record.coin.commitment &&
          w.owner.coin.note==record.coin.note && s.public_key(w.owner.secret)==record.coin.key,"packed funded ownership");
    const auto amount=w.owner.opening.amount;
    check(amount>=1 && amount<=MAX_AMOUNT && amount==w.refreshed.amount &&
          s.values().commit(w.owner.opening)==record.coin.commitment && s.values().commit(w.refreshed)==in.refreshed,
          "packed value opening");
    const auto selected=std::find(pairs.begin(),pairs.end(),masks.slots);
    check(selected!=pairs.end(),"two distinct funded roles required");
    const auto hs=coin_factors(record.coin);
    const auto y=evaluate(hs,w.owner.secret);
    check(buckets(y)==in.tag,"packed rounded tag mismatch");
    Bytes bits(width*D);
    std::copy(w.owner.secret.s.begin(),w.owner.secret.s.end(),bits.begin());
    if(optimized) {
        check(amount==wire::fixed_principal &&
              s.values().commit(wire::refresh(s,amount))==in.refreshed,"wrong public denomination or refresh");
        bits[value*D]=1;
    } else {
        for(size_t c=0;c<D;++c) bits[value*D+c]=uint8_t(((amount-1)>>c)&1);
    }
    for(size_t j=0;j<R;++j) {
        set_poly(bits,input_blind+j,w.owner.opening.randomness.at(j));
        if(!optimized) set_poly(bits,refresh_blind+j,w.refreshed.randomness.at(j));
    }
    for(size_t j=0;j<rank;++j) set_poly(bits,factors+j,hs[j]);
    for(size_t c=0;c<D;++c) {
        const auto lo=y[c]&255u;
        const auto rest=upper_remainder(in.tag[c])-lo;
        if(optimized) {
            const unsigned correction=(in.tag[c]==255 && lo>=128);
            const auto encoded=lo+99*correction;
            for(size_t j=0;j<8;++j) bits[(rem+j)*D+c]=(encoded>>j)&1;
            bits[slack*D+c]=correction;
        } else {
            for(size_t j=0;j<8;++j) {
                bits[(rem+j)*D+c]=(lo>>j)&1;
                bits[(slack+j)*D+c]=(rest>>j)&1;
            }
        }
    }
    for(size_t pos=0;pos<2;++pos) {
        const auto& funded=record.roles[masks.slots[pos]];
        // The mask transition is checked again in the public membership rows.
        check(auth[pos].size()==2*D && funded.size()==2*D,"packed role key width");
        const auto a=s.mask_polynomials(masks.note_masks[pos]);
        const auto b=s.mask_polynomials(masks.auth_masks[pos]);
        for(size_t j=0;j<OFFLINE_MASK;++j) {
            const auto start=masks_start+2*pos*OFFLINE_MASK;
            set_poly(bits,start+j,a[j]);
            set_poly(bits,start+OFFLINE_MASK+j,b[j]);
        }
    }
    return {w.index*pairs.size()+size_t(selected-pairs.begin()),bloom::SecretKey{std::move(bits)}};
}

Bytes sign_member(const OfflineSuite& s,const std::vector<FundedCoin>& cover,const SpendWitness& w,
                  const Input& in,const AuthKeys& a,const MaskWitness& masks,const Bytes& msg,const Seed& randomness,
                  unsigned benchmark_depth,bool synthetic,bool optimized) {
    auto r=packed::ring(s,cover,in,a);
    auto [index,key]=packed::witness(s,cover,w,in,a,masks,optimized);
    if(synthetic) {
        bloom::distinct_note_ring_for_size_bench(r,benchmark_depth,cover.size());
        // Six ordered roles in each original record become six role-major bands.
        index=(index%pairs.size())*(r.size()/8)+index/pairs.size();
    } else {
        bloom::repeat_ring_for_size_bench(r,benchmark_depth);
    }
    const auto pp=packed::parameters(s,in.tag,benchmark_depth,optimized);
    auto sig=bloom::sign(pp,r,bloom::ring_digest(r),index,key,packed::transcript(a,msg),randomness);
    check(sig.tag.empty() && !sig.proof.empty() && sig.proof.size()<=member_proof_limit,"packed member size");
    return std::move(sig.proof);
}
bool verify_member(const OfflineSuite& s,const std::vector<FundedCoin>& cover,const Input& in,
                   const AuthKeys& a,const Bytes& message,unsigned benchmark_depth,bool synthetic,bool optimized) {
    try {
        if(in.proof.empty() || in.proof.size()>member_proof_limit) return false;
        auto r=packed::ring(s,cover,in,a);
        if(synthetic) bloom::distinct_note_ring_for_size_bench(r,benchmark_depth,cover.size());
        else bloom::repeat_ring_for_size_bench(r,benchmark_depth);
        auto pp=packed::parameters(s,in.tag,benchmark_depth,optimized);
        return bloom::verify(pp,r,bloom::ring_digest(r),packed::transcript(a,message),{{},in.proof});
    } catch(const std::exception&) {return false;}
}
}
