#include "shielded_scale.hpp"
#include <bloom/shake.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <exception>
#include <numeric>
#include <stdexcept>
#include <string_view>
#include <thread>

namespace sparkpq::shielded::scale {
namespace {
using namespace member;
using bloom::D;
using bloom::P;
constexpr size_t width = rows*D;
constexpr size_t coin_words=3*D;
constexpr size_t header_bytes=2*9*D;
using CoinPart=std::array<uint16_t,coin_words>;
using ColumnDots=std::array<std::array<uint16_t,8>,8>;
constexpr std::string_view cover_domain="SparkPQ/shielded/cover/v1";
constexpr std::string_view factor_domain="SPQ-PACKED-BINARY";

void require(bool ok,const char* why) { if(!ok) throw std::invalid_argument(why); }

template<class F> void ranges(size_t count,F f) {
    const size_t n=count<4096?1:4;
    std::array<std::exception_ptr,4> errors{};
    {
        std::vector<std::jthread> threads;
        for(size_t j=0;j<n;++j)
            threads.emplace_back([&,j] {
                try { f(count*j/n,count*(j+1)/n); }
                catch(...) { errors[j]=std::current_exception(); }
            });
    }
    for(const auto& e:errors) if(e) std::rethrow_exception(e);
}
void le16(uint8_t* out,uint16_t w) { out[0]=uint8_t(w);out[1]=uint8_t(w>>8); }
uint16_t word(const uint8_t* p) { return p[0]+(uint16_t(p[1])<<8); }
Seed seed(unsigned label,unsigned digit,unsigned value) {
    constexpr std::string_view d="SparkPQ/shielded/benchmark/three-digits/v1";
    Bytes b(d.begin(),d.end());
    b.insert(b.end(),{uint8_t(label),uint8_t(digit),uint8_t(value)});
    Seed out{};bloom::Shake256(b).squeeze(out);return out;
}
uint8_t digit(size_t id,size_t j) {return uint8_t(id>>(8*j));}

class Xof {
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(),EVP_MD_CTX_free};
public:
    void run(const EVP_MD* md,std::span<const uint8_t> in,std::span<uint8_t> out) {
        require(ctx && EVP_DigestInit_ex(ctx.get(),md,nullptr)==1 &&
                EVP_DigestUpdate(ctx.get(),in.data(),in.size())==1 &&
                EVP_DigestFinalXOF(ctx.get(),out.data(),out.size())==1,"benchmark SHAKE failure");
    }
};

struct Catalogue {
    // The three digits occupy disjoint blocks of binary tracking and blinding
    // witnesses. Their public matrix images add modulo P. Only the low digit
    // contributes the typed amount and asset selector.
    std::array<std::array<CoinPart,256>,3> parts{};
    std::array<nb::threshold::Policy,256> roles;
    explicit Catalogue(const OfflineSuite& suite) {
        const auto zero=values::commit({0,0,{}});
        std::array<Coeffs,3> masters;
        for(size_t r=0;r<3;++r) masters[r]=suite.master(seed(2,r,0)).pk;
        for(size_t v=0;v<256;++v) {
            for(size_t r=0;r<3;++r) roles[v][r]=suite.diversify(masters[r],seed(3,r,v));
            for(size_t j=0;j<3;++j) {
                bloom::SecretKey s{Bytes(nb::OFFLINE_KEY*D)};
                const size_t lo=s.s.size()*j/3,hi=s.s.size()*(j+1)/3;
                bloom::Shake128(seed(0,j,v)).squeeze(std::span(s.s).subspan(lo,hi-lo));
                for(auto& b:s.s) b&=1;
                const auto pk=suite.public_key(s);
                auto& p=parts[j][v];std::copy(pk.begin(),pk.end(),p.begin());
                values::Opening op{uint8_t(j?0:v%3),j?0:v+1,{}};
                bloom::Shake128(seed(1,j,v)).squeeze(std::span(op.blind).subspan(64*j,64));
                auto cm=values::commit(op);
                for(size_t c=0;c<D;++c) p[2*D+c]=uint16_t((word(cm.data()+2*c)+P-
                    (j?word(zero.data()+2*c):0))%P);
            }
        }
    }
    CoinPart coin(size_t id) const {
        CoinPart c{};
        const auto& a=parts[0][digit(id,0)];const auto& b=parts[1][digit(id,1)];
        const auto& d=parts[2][digit(id,2)];
        for(size_t j=0;j<c.size();++j) c[j]=uint16_t((unsigned(a[j])+b[j]+d[j])%P);
        return c;
    }
    FundedCoin header(size_t id) const {
        const auto c=coin(id);FundedCoin n;
        n.coin.key.assign(c.begin(),c.begin()+2*D);
        std::copy_n(c.begin()+2*D,D,n.coin.commitment.begin());
        n.roles=roles[digit(id,0)];return n;
    }
};
uint16_t dot(std::span<const uint16_t> a,std::span<const uint16_t> b) {
    uint64_t result=0;
    for(size_t i=0;i<a.size();++i) result+=uint64_t(a[i])*b[i];
    return uint16_t(result%P);
}
uint64_t prefix(std::span<const uint16_t> w) {
    uint64_t a=0;for(size_t j=0;j<4;++j)a|=uint64_t(w[j])<<(16*j);
    return a;
}
}

struct Population::Data {
    size_t count;
    std::vector<FundedCoin> real;
    Catalogue catalogue;
    std::vector<uint8_t> packed;
    Seed digest{};
    Data(const OfflineSuite& suite,const std::vector<FundedCoin>& base,unsigned k):
            count(capacity(k)),real(base),catalogue(suite),packed(count*D) {
        require(!base.empty() && base.size()<=count,"invalid real benchmark prefix");
        Bytes leaves(cover_domain.size()+8+count*32);
        std::copy(cover_domain.begin(),cover_domain.end(),leaves.begin());
        for(size_t j=0;j<8;++j) leaves[cover_domain.size()+j]=uint8_t(uint64_t(count)>>(8*j));
        auto* hashes=leaves.data()+cover_domain.size()+8;
        std::vector<uint64_t> keys(count),commitments(count);
        ranges(count,[&](size_t lo,size_t hi) {
            Xof hash;
            std::array<uint8_t,header_bytes> header{};
            std::array<uint8_t,factor_domain.size()+2+2*coin_words> message{};
            std::array<uint8_t,2*8*D> stream{};
            std::copy(factor_domain.begin(),factor_domain.end(),message.begin());
            message[factor_domain.size()]=1;message[factor_domain.size()+1]=8;
            for(size_t i=lo;i<hi;++i) {
                if(i<real.size()) {
                    const auto& n=real[i];const auto fp=header_fingerprint(n);
                    std::copy(fp.begin(),fp.end(),hashes+32*i);
                    const auto h=factors(n);std::copy(h.begin(),h.end(),packed.data()+D*i);
                    keys[i]=prefix(n.coin.key);
                    std::array<uint16_t,4> cm{};std::copy_n(n.coin.commitment.begin(),4,cm.begin());
                    commitments[i]=prefix(cm);continue;
                }
                const auto coin=catalogue.coin(i);
                keys[i]=prefix(coin);commitments[i]=prefix(std::span(coin).subspan(2*D));
                for(size_t j=0;j<coin_words;++j) le16(header.data()+2*j,coin[j]);
                size_t p=2*coin_words;
                for(const auto& role:catalogue.roles[digit(i,0)]) {
                    for(auto v:role) {le16(header.data()+p,v);p+=2;}
                }
                hash.run(EVP_shake256(),header,{hashes+32*i,32});
                std::copy_n(header.begin(),2*coin_words,message.end()-2*coin_words);
                hash.run(EVP_shake128(),message,stream);
                for(size_t j=0;j<D;++j) {
                    uint8_t bits=0;
                    for(size_t s=0;s<8;++s) bits|=uint8_t((stream[2*(s*D+j)]&1) << s);
                    packed[i*D+j]=bits;
                }
            }
        });
        // Distinct comparable four-word prefixes certify distinct full values.
        // Reject even a benign prefix collision rather than silently undercounting.
        for(auto* v:{&keys,&commitments}) {
            std::sort(v->begin(),v->end());
            require(std::adjacent_find(v->begin(),v->end())==v->end(),"benchmark key/commitment prefix collision");
        }
        Xof{}.run(EVP_shake256(),leaves,digest);
    }
};
struct Population::Source : bloom::RingSource {
    std::shared_ptr<const Data> data;
    Commitment fresh;
    AuthKeys auth;
    Source(std::shared_ptr<const Data> d,const Commitment& c,const AuthKeys& keys):
        data(std::move(d)),fresh(c),auth(keys) {}
    size_t columns() const override {return 8*data->count;}

    std::vector<uint16_t> first_fold(std::span<const uint16_t> phi) const override {
        require(phi.size()==8*width,"shielded scale fold dimensions");
        const auto& db=data->catalogue;
        std::array<std::array<ColumnDots,256>,3> partial{};
        const Coeffs zero(D);
        for(size_t v=0;v<256;++v) {
            auto n=db.header(v);
            const auto& p0=db.parts[0][v];
            n.coin.key.assign(p0.begin(),p0.begin()+2*D);
            std::copy_n(p0.begin()+2*D,D,n.coin.commitment.begin());
            for(size_t band=0;band<8;++band) {
                const auto c=column(n,zero,fresh,auth,band);
                for(size_t r=0;r<8;++r)
                    partial[0][v][r][band]=dot(phi.subspan(r*width,width),c);
            }
            for(size_t j=1;j<3;++j) for(size_t r=0;r<8;++r)
                partial[j][v][r].fill(dot(phi.subspan(r*width,coin_words),db.parts[j][v]));
        }
        std::vector<uint16_t> out(data->count*D);
        ranges(data->count,[&](size_t lo,size_t hi) {
            for(size_t i=lo;i<hi;++i) {
                const auto* h=data->packed.data()+i*D;
                auto* y=out.data()+i*D;
                if(i<data->real.size()) {
                    Coeffs factors(h,h+D);
                    for(size_t band=0;band<8;++band) {
                        auto c=column(data->real[i],factors,fresh,auth,band);
                        for(size_t r=0;r<8;++r) y[8*r+band]=dot(phi.subspan(r*width,width),c);
                    }
                    continue;
                }
                const auto& a=partial[0][digit(i,0)];
                const auto& b=partial[1][digit(i,1)];
                const auto& d=partial[2][digit(i,2)];
                for(size_t r=0;r<8;++r) {
                    uint32_t sum=0;const auto* row=phi.data()+r*width+4*D;
                    for(size_t j=0;j<D;++j) sum+=uint32_t(h[j])*row[j];
                    sum+=b[r][0]+d[r][0];
                    for(size_t band=0;band<8;++band) y[8*r+band]=uint16_t((sum+a[r][band])%P);
                }
            }
        });
        return out;
    }
};
Population::Population(const OfflineSuite& suite,const std::vector<FundedCoin>& n,unsigned k)
    :data_(std::make_shared<Data>(suite,n,k)) {}
size_t Population::size()const {return data_->count;}
const Seed& Population::digest()const {return data_->digest;}
FundedCoin Population::header(size_t i)const {
    require(i<size(),"benchmark index out of range");
    return i<data_->real.size()?data_->real[i]:data_->catalogue.header(i);
}
bloom::Ring Population::ring(const Commitment& c,const AuthKeys& a)const {
    if(size()==8) {
        std::vector<FundedCoin> notes;for(size_t i=0;i<8;++i) notes.push_back(header(i));
        return member::ring(notes,c,a);
    }
    bloom::Ring r{width,{}};r.source=std::make_shared<Source>(data_,c,a);return r;
}
}
