#include "shielded_member.hpp"
#include "threshold_packed.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <set>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::member {
namespace {
namespace packed = nb::threshold::packed;
using bloom::D;
using bloom::P;
using bloom::Poly;
constexpr auto pairs = std::array<std::array<unsigned,2>,6>{{
    {0,1},{0,2},{1,0},{1,2},{2,0},{2,1}}};
// These witness slots deliberately retain the existing row ordering of the
// variable-opening packed experiment. Row 3 forces its old amount slot to zero.
constexpr size_t unit = nb::OFFLINE_KEY;
constexpr size_t old_blind = unit+1, new_blind = old_blind+nb::R;
constexpr size_t factor_bits = new_blind+nb::R, remainder = factor_bits+packed::rank;
constexpr size_t slack = remainder+8, masks = slack+8, width = masks+4*nb::OFFLINE_MASK;
void need(bool ok,const char* message) { if (!ok) throw std::invalid_argument(message); }
Bytes bytes(std::string_view text) { return {text.begin(),text.end()}; }
void number(Bytes& b, uint64_t n) { for(unsigned j=0;j<8;++j) b.push_back(uint8_t(n>>(j*8))); }
template<class Range> void words(Bytes& b,const Range& range) {
    for(auto x:range) { need(x<P,"noncanonical membership field"); b.push_back(uint8_t(x)); b.push_back(uint8_t(x>>8)); }
}
Seed digest(const Bytes& b) { Seed s{}; bloom::Shake256(b).squeeze(s); return s; }
void key(const Coeffs& c) {
    need(c.size()==2*D && std::any_of(c.begin(),c.end(),[](auto x){return x!=0;}) &&
         std::all_of(c.begin(),c.end(),[](auto x){return x<P;}),"invalid shielded policy key");
}
void policy(const AuthKeys& auth) {
    key(auth[0]); key(auth[1]); need(auth[0]!=auth[1],"repeated shielded authorization key");
}
void header(const FundedCoin& n) {
    key(n.coin.key);
    for(const auto& k:n.roles) key(k);
    need(n.roles[0]!=n.roles[1] && n.roles[1]!=n.roles[2] && n.roles[0]!=n.roles[2],"repeated shielded note roles");
}
uint16_t diff(uint32_t a,uint32_t b) {
    need(a<P && b<P,"shielded commitment range");
    return uint16_t((a+P-b)%P);
}
uint32_t word(const Commitment& c,size_t n) { return c[2*n]+(uint32_t(c[2*n+1])<<8); }
void put_blind(Bytes& dst,size_t offset,const values::Blind& blind) {
    for(size_t j=0;j<nb::R*D;++j) dst[offset*D+j]=(blind[j/8]>>(j%8))&1u;
}
Bytes message(const Seed& intent) {
    auto b=bytes("SparkPQ/shielded/member/opening-and-two-roles/v1");
    b.insert(b.end(),intent.begin(),intent.end());return b;
}
}

unsigned depth(size_t count) {
    need(count>0 && count<=(1u<<24),"shielded cover count out of range");
    unsigned k=0;
    while(capacity(k)<count) ++k;
    return k;
}
size_t capacity(unsigned k) { need(k<=7,"unsupported shielded depth"); return size_t(8)<<(3*k); }

Coeffs tag(const OfflineSuite& suite,const FundedCoin& n,const bloom::SecretKey& s) {
    return packed::tag(suite,n.coin,s);
}
Coeffs factors(const FundedCoin& n) {
    const auto h=packed::binary_factors(n.coin);
    Coeffs res(D);
    for(size_t j=0;j<h.size();++j) for(size_t c=0;c<D;++c) res[c]|=uint16_t(h[j][c]<<j);
    return res;
}
bloom::PublicParams parameters(const OfflineSuite& suite,const Coeffs& tag,unsigned k) {
    auto pp=packed::parameters(suite,tag,k,false);
    need(pp.prm.m==width && pp.A.size()==rows*width,"unexpected packed membership dimensions");
    const auto& H=values::blind_generators();
    need(H.size()==nb::R,"typed commitment blinding rank");
    std::fill_n(pp.A.begin()+2*width,2*width,Poly{});
    pp.A[3*width+unit][0]=1;
    for(size_t j=0;j<H.size();++j) {
        pp.A[2*width+old_blind+j]=H[j];
        auto negative=H[j];
        for(auto& c:negative) c=(P-c)%P;
        pp.A[2*width+new_blind+j]=negative;
    }
    pp.Ah=bloom::to_ntt(pp.A);
    return pp;
}
Coeffs column(const FundedCoin& n,const Coeffs& factors,const Commitment& fresh,const AuthKeys& auth,unsigned pair) {
    need(pair<8 && factors.size()==D,"invalid shielded column");
    header(n); policy(auth);
    Coeffs c;c.reserve(rows*D);
    c.insert(c.end(),n.coin.key.begin(),n.coin.key.end());
    for(size_t j=0;j<D;++j) c.push_back(diff(n.coin.commitment[j],word(fresh,j)));
    c.resize(4*D,0);
    c.insert(c.end(),factors.begin(),factors.end());
    for(unsigned i=0;i<2;++i) {
        const auto& role=n.roles[pairs[pair%6][i]];
        for(size_t j=0;j<2*D;++j) c.push_back(diff(role[j],auth[i][j]));
    }
    return c;
}
std::pair<size_t,bloom::SecretKey> witness(const OfflineSuite& s,const FundedCoin& n,size_t count,
    const Coeffs& nullifier,const Commitment& refreshed,const AuthKeys& auth,const Witness& w) {
    const size_t candidates=capacity(depth(count));
    need(w.index<count && w.original.asset==w.refreshed.asset && w.original.amount==w.refreshed.amount,
         "mismatched shielded input opening");
    need(w.tracking.s.size()==nb::OFFLINE_KEY*D && s.public_key(w.tracking)==n.coin.key,"shielded tracking witness");
    const auto original=values::commit(w.original);
    for(size_t i=0;i<D;++i) need(word(original,i)==n.coin.commitment[i],"funded commitment opening");
    need(values::commit(w.refreshed)==refreshed,"refresh commitment opening");
    const auto pair=std::find(pairs.begin(),pairs.end(),w.masks.slots);
    need(pair!=pairs.end(),"two distinct shielded roles required");
    policy(auth);
    const auto h=packed::binary_factors(n.coin);
    const auto v=packed::evaluate_tag(h,w.tracking);
    need(nullifier.size()==D,"shielded nullifier width");
    Bytes bits(width*D);
    std::copy(w.tracking.s.begin(),w.tracking.s.end(),bits.begin());
    put_blind(bits,old_blind,w.original.blind);put_blind(bits,new_blind,w.refreshed.blind);
    for(size_t c=0;c<D;++c) {
        need((v[c]>>8)==nullifier[c],"shielded nullifier mismatch");
        const unsigned lo=v[c]&255u;
        const unsigned hi=std::min(255u,P-1-uint32_t(nullifier[c])*256u)-lo;
        for(size_t j=0;j<8;++j) {
            bits[(factor_bits+j)*D+c]=uint8_t(h[j][c]);
            bits[(remainder+j)*D+c]=(lo>>j)&1u;
            bits[(slack+j)*D+c]=(hi>>j)&1u;
        }
    }
    for(size_t i=0;i<2;++i) {
        const auto note=s.mask_polynomials(w.masks.note_masks[i]);
        const auto session=s.mask_polynomials(w.masks.auth_masks[i]);
        const size_t offset=masks+2*i*nb::OFFLINE_MASK;
        for(size_t j=0;j<nb::OFFLINE_MASK;++j) for(size_t c=0;c<D;++c) {
            bits[(offset+j)*D+c]=uint8_t(note[j][c]);
            bits[(offset+nb::OFFLINE_MASK+j)*D+c]=uint8_t(session[j][c]);
        }
    }
    return {size_t(pair-pairs.begin())*candidates+w.index,bloom::SecretKey{std::move(bits)}};
}
Seed header_fingerprint(const FundedCoin& n) {
    header(n); Bytes b;b.reserve(1152);words(b,n.coin.key);words(b,n.coin.commitment);
    for(const auto& k:n.roles) words(b,k);
    return digest(b);
}
Seed header_digest(const std::vector<FundedCoin>& ledger) {
    (void)depth(ledger.size());
    auto b=bytes("SparkPQ/shielded/cover/v1");number(b,ledger.size());
    for(const auto& n:ledger) {
        const auto h=header_fingerprint(n);b.insert(b.end(),h.begin(),h.end());
    }
    return digest(b);
}
Seed statement_digest(const Seed& headers,size_t count,const Commitment& fresh,const AuthKeys& auth) {
    policy(auth);
    auto b=bytes("SparkPQ/shielded/member/statement/v1");number(b,count);
    b.insert(b.end(),headers.begin(),headers.end()); b.insert(b.end(),fresh.begin(),fresh.end());
    for(const auto& a:auth) words(b,a);
    return digest(b);
}
bloom::Ring ring(const std::vector<FundedCoin>& ledger,const Commitment& fresh,const AuthKeys& auth) {
    const size_t cap=capacity(depth(ledger.size()));
    bloom::Ring r{rows*D,{}};
    r.coeffs.reserve(8*cap*r.nd);
    std::vector<Coeffs> packed;
    std::set<Coeffs> keys;
    for(const auto& n:ledger) {
        need(keys.insert(n.coin.key).second,"repeated shielded tracking key");
        packed.push_back(factors(n));
    }
    for(unsigned pair=0;pair<8;++pair) for(size_t i=0;i<cap;++i) {
        const size_t id=i%ledger.size();
        const auto c=column(ledger[id],packed[id],fresh,auth,pair);
        r.coeffs.insert(r.coeffs.end(),c.begin(),c.end());
    }
    return r;
}
Bytes sign_ring(const OfflineSuite& suite,const bloom::Ring& r,const Seed& headers,size_t count,
            const FundedCoin& n,const Coeffs& tag,const Commitment& fresh,const AuthKeys& auth,
            const Witness& w,const Seed& intent,const Seed& coins) {
    const auto k=depth(count);need(r.nd==rows*D && r.size()==8*capacity(k),"shielded prover ring size");
    auto [idx,sk]=witness(suite,n,count,tag,fresh,auth,w);
    auto pp=parameters(suite,tag,k);
    auto sig=bloom::sign(pp,r,statement_digest(headers,count,fresh,auth),idx,sk,message(intent),coins);
    need(sig.tag.empty() && !sig.proof.empty() && sig.proof.size()<=nb::threshold::member_proof_limit,"shielded member proof size");
    return std::move(sig.proof);
}
bool verify_ring(const OfflineSuite& suite,const bloom::Ring& r,const Seed& headers,size_t count,
                 const Coeffs& tag,const Commitment& fresh,const AuthKeys& auth,const Seed& intent,const Bytes& proof) {
    try {
        const auto k=depth(count);
        if(r.nd!=rows*D || r.size()!=8*capacity(k) || proof.empty() || proof.size()>nb::threshold::member_proof_limit) return false;
        return bloom::verify(parameters(suite,tag,k),r,statement_digest(headers,count,fresh,auth),message(intent),{{},proof});
    } catch(const std::exception&) {return false;}
}
Bytes sign(const OfflineSuite& suite,const std::vector<FundedCoin>& ledger,const Coeffs& tag,
           const Commitment& fresh,const AuthKeys& auth,const Witness& w,const Seed& intent,const Seed& coins) {
    return sign_ring(suite,ring(ledger,fresh,auth),header_digest(ledger),ledger.size(),
                     ledger.at(w.index),tag,fresh,auth,w,intent,coins);
}
bool verify(const OfflineSuite& suite,const std::vector<FundedCoin>& ledger,const Coeffs& tag,
            const Commitment& fresh,const AuthKeys& auth,const Seed& intent,const Bytes& proof) {
    try {return verify_ring(suite,ring(ledger,fresh,auth),header_digest(ledger),ledger.size(),tag,fresh,auth,intent,proof);}
    catch(const std::exception&){return false;}
}
}
