#include "shielded_member_v6.hpp"
#include <cmath>
#include <bloom/shake.h>
#include <algorithm>
#include <set>
#include <stdexcept>
#include <string_view>

namespace sparkpq::shielded::v6::member {
namespace {

using bloom::D;
using bloom::P;
using bloom::Poly;
constexpr auto pairs = std::array<std::array<unsigned,2>,6>{{
    {0,1},{0,2},{1,0},{1,2},{2,0},{2,1}}};
constexpr size_t spending=0, nk=spending+12, delta=nk+8, original_blind=delta+12;
constexpr size_t fresh_blind=original_blind+16, remainder=fresh_blind+16, masks=remainder+11;
constexpr size_t width=masks+6*nb::OFFLINE_MASK;
static_assert(P-1==42*1558);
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
template<size_t N>
void put_bits(Bytes& out,size_t offset,const std::array<uint8_t,N>& packed) {
    for(size_t i=0;i<8*N;++i) out[offset*D+i]=(packed[i/8]>>(i%8))&1u;
}
bloom::PolyVec field_polys(const Coeffs& selected) {
    need(selected.size()==8*D,"nullifier factor count");
    bloom::PolyVec result(8);
    for(size_t j=0;j<8;++j) std::copy_n(selected.begin()+j*D,D,result[j].begin());
    return result;
}
Poly evaluate(const bloom::PolyVec& h,const NullifierKey& key) {
    Poly total{};
    for(size_t j=0;j<8;++j) {
        Poly bit{};
        for(size_t i=0;i<D;++i) bit[i]=(key[(j*D+i)/8]>>(i%8))&1u;
        total=bloom::poly_add(total,bloom::poly_mul(h.at(j),bit));
    }
    for(auto& c:total) c%=P;
    return total;
}
void digits(const Coeffs& tag) {
    need(tag.size()==D && std::all_of(tag.begin(),tag.end(),[](auto c){return c<=42;}),
         "invalid 48-byte nullifier digit");
}
Bytes message(const Seed& intent) {
    auto b=bytes("SparkPQ/shielded/member/opening-and-two-roles/v6");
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

PackedTag pack_tag(const Coeffs& tag) {
    digits(tag);
    PackedTag bytes{};
    for(size_t i=0;i<D;++i) for(size_t bit=0;bit<6;++bit)
        bytes[(6*i+bit)/8]|=uint8_t(((tag[i]>>bit)&1u)<<((6*i+bit)%8));
    return bytes;
}
Coeffs unpack_tag(const PackedTag& packed) {
    Coeffs tag(D);
    for(size_t i=0;i<D;++i) for(size_t bit=0;bit<6;++bit)
        tag[i]|=uint16_t(((packed[(6*i+bit)/8]>>((6*i+bit)%8))&1u)<<bit);
    digits(tag);
    return tag;
}
Coeffs factors(const FundedCoin& note) {
    need(note.coin.key.size()==2*D,"nullifier owner key width");
    auto input=bytes("SparkPQ/shielded/v6/Hc");
    words(input,note.coin.key); words(input,note.coin.commitment);
    bloom::Shake256 stream(input);
    Coeffs result(8*D);
    for(auto& c:result) {
        do {
            std::array<uint8_t,2> sample{};
            stream.squeeze(sample);
            c=uint16_t(sample[0]|(uint16_t(sample[1])<<8));
        } while(c>=P);
    }
    return result;
}
Coeffs tag(const OfflineSuite&,const FundedCoin& note,const NullifierKey& key) {
    const auto evaluated=evaluate(field_polys(factors(note)),key);
    Coeffs out;
    for(auto c:evaluated) out.push_back(uint16_t(c/1558));
    return out;
}
bloom::PublicParams parameters(const OfflineSuite& suite,const Coeffs& tag,unsigned k) {
    digits(tag);
    need(k<=7,"unsupported v6 membership depth");
    auto p=bloom::make_params(1,k,true);
    p.uniform_nullifier=true;
    p.n=rows;p.nB=0;p.m=width;p.m1=width+k+1;
    // Add one randomness column per extra BDLOP message to preserve the
    // backend's effective number of hiding dimensions.
    p.m2+=8;
    p.s1=1.2*140*std::sqrt(double(width*D+k+1));
    p.s2=1.2*140*std::sqrt(double(p.m2*D));
    p.s3=std::sqrt(337.0*double(width*D+k+2));
    auto domain=bytes("SparkPQ/shielded/v6/member-parameters");
    domain.insert(domain.end(),suite.seed().begin(),suite.seed().end());
    auto pp=bloom::setup(p,digest(domain));
    pp.experimental=true;
    pp.A.assign(rows*width,Poly{});
    const auto& owners=owner::matrices(suite);
    const auto& mask=suite.mask_matrix();
    for(size_t row=0;row<2;++row) {
        auto image=[&](size_t offset,size_t n,const bloom::PolyVec& matrix) {
            std::copy_n(matrix.begin()+row*n,n,pp.A.begin()+row*width+offset);
        };
        image(spending,12,owners.spend);image(nk,8,owners.nullifier);
        image(delta,12,owners.diversifier);image(original_blind,16,owners.blind);
        const auto& blinds=values::blind_generators(row);
        for(size_t j=0;j<16;++j) {
            pp.A[(2+row)*width+original_blind+j]=blinds[j];
            auto negative=blinds[j];
            for(auto& c:negative) c=(P-c)%P;
            pp.A[(2+row)*width+fresh_blind+j]=negative;
        }
        for(size_t slot=0;slot<2;++slot) for(size_t j=0;j<nb::OFFLINE_MASK;++j) {
            const auto& positive=mask[row*nb::OFFLINE_MASK+j];
            auto negative=positive;
            for(auto& c:negative)c=(P-c)%P;
            const auto offset=(12+2*slot+row)*width + masks + slot*3*nb::OFFLINE_MASK;
            pp.A[offset+j]=positive;
            pp.A[offset+nb::OFFLINE_MASK+j]=positive;
            pp.A[offset+2*nb::OFFLINE_MASK+j]=negative;
        }
    }
    pp.uniform_gate.key=nk;pp.uniform_gate.remainders=remainder;pp.uniform_gate.first_field_row=4;
    for(size_t i=0;i<D;++i) {
        pp.uniform_gate.bucket_start[i]=1558u*tag[i];
        if(tag[i]==42) {
            // Binary digits with zero sum are individually zero at the singleton top bucket.
            bloom::LinearConstraint zero;
            for(size_t j=0;j<11;++j)zero.terms.emplace_back((remainder+j)*D+i,1);
            pp.extra.push_back(std::move(zero));
        }
    }
    pp.Ah=bloom::to_ntt(pp.A);
    return pp;
}
Coeffs column(const FundedCoin& n,const Coeffs& h,const Commitment& fresh,const AuthKeys& auth,unsigned pair) {
    need(pair<8 && h.size()==8*D,"invalid shielded column");
    header(n);policy(auth);
    Coeffs c;c.reserve(rows*D);
    c.insert(c.end(),n.coin.key.begin(),n.coin.key.end());
    for(size_t j=0;j<2*D;++j)c.push_back(diff(n.coin.commitment[j],word(fresh,j)));
    c.insert(c.end(),h.begin(),h.end());
    for(unsigned i=0;i<2;++i) {
        const auto& role=n.roles[pairs[pair%6][i]];
        for(size_t j=0;j<2*D;++j)c.push_back(diff(role[j],auth[i][j]));
    }
    return c;
}
std::pair<size_t,bloom::SecretKey> witness(const OfflineSuite& suite,const FundedCoin& n,size_t count,
    const Coeffs& nullifier,const Commitment& refreshed,const AuthKeys& auth,const Witness& w) {
    const size_t candidates=capacity(depth(count));
    need(w.index<count && w.original.asset==w.refreshed.asset && w.original.amount==w.refreshed.amount,
         "mismatched shielded input opening");
    auto master=master_image(suite,w.spending,w.nk);
    need(note_image(suite,address_image(suite,master,w.delta),w.original.blind)==n.coin.key,
         "spend/nullifier key not bound to funded owner");
    const auto original=values::commit(w.original);
    for(size_t i=0;i<2*D;++i)need(word(original,i)==n.coin.commitment[i],"funded commitment opening");
    need(values::commit(w.refreshed)==refreshed,"refresh commitment opening");
    const auto pair=std::find(pairs.begin(),pairs.end(),w.masks.slots);
    need(pair!=pairs.end(),"two distinct shielded roles required");
    policy(auth);digits(nullifier);
    auto h=field_polys(factors(n));
    auto y=evaluate(h,w.nk);
    Bytes bits(width*D);
    put_bits(bits,spending,w.spending);put_bits(bits,nk,w.nk);put_bits(bits,delta,w.delta);
    put_bits(bits,original_blind,w.original.blind);put_bits(bits,fresh_blind,w.refreshed.blind);
    for(size_t i=0;i<D;++i) {
        need(y[i]/1558==nullifier[i],"shielded nullifier mismatch");
        const auto rem=y[i]%1558;
        const bool last=rem>=1024;
        const auto low=rem-534*last;
        for(size_t j=0;j<10;++j)bits[(remainder+j)*D+i]=uint8_t((low>>j)&1);
        bits[(remainder+10)*D+i]=uint8_t(last);
    }
    for(size_t i=0;i<2;++i) {
        const std::array<Seed,3> seeds={w.address_masks[i],w.masks.note_masks[i],w.masks.auth_masks[i]};
        for(size_t t=0;t<seeds.size();++t) {
            const auto polys=suite.mask_polynomials(seeds[t]);
            const auto offset=masks+(3*i+t)*nb::OFFLINE_MASK;
            for(size_t j=0;j<nb::OFFLINE_MASK;++j) for(size_t c=0;c<D;++c)
                bits[(offset+j)*D+c]=uint8_t(polys[j][c]);
        }
    }
    return {size_t(pair-pairs.begin())*candidates+w.index,bloom::SecretKey{std::move(bits),std::move(h)}};
}
Seed header_fingerprint(const FundedCoin& n) {
    header(n); Bytes b;b.reserve(1152);words(b,n.coin.key);words(b,n.coin.commitment);
    for(const auto& k:n.roles) words(b,k);
    return digest(b);
}
Seed header_digest(const std::vector<FundedCoin>& ledger) {
    (void)depth(ledger.size());
    auto b=bytes("SparkPQ/shielded/cover/v6");number(b,ledger.size());
    for(const auto& n:ledger) {
        const auto h=header_fingerprint(n);b.insert(b.end(),h.begin(),h.end());
    }
    return digest(b);
}
Seed statement_digest(const Seed& headers,size_t count,const Commitment& fresh,const AuthKeys& auth) {
    policy(auth);
    auto b=bytes("SparkPQ/shielded/member/statement/v6");number(b,count);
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
