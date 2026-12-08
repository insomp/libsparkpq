#include "native.hpp"
#include "offline.hpp"
#include "offline_circuit.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <type_traits>

namespace sparkpq::native_bloom {
namespace {
using namespace bloom;
constexpr std::size_t KEY=16, KEY_ROWS=2, MAX_PROOF=128*1024, MAX_HISTORY=64, MAX_BLOCK_OPS=32;
constexpr uint16_t mod(int64_t v){v%=P;return uint16_t(v<0?v+P:v);}
bool canonical(const Poly& p){return std::all_of(p.begin(),p.end(),[](auto x){return x<P;});}
bool residues(const Coeffs& a,std::size_t n){return a.size()==n&&std::all_of(a.begin(),a.end(),[](auto x){return x<P;});}
bool nonzero(const Seed& s){return std::any_of(s.begin(),s.end(),[](auto x){return x!=0;});}
void require(bool v,const char* msg){if(!v)throw std::invalid_argument(msg);}
void append(Bytes& a,std::span<const uint8_t> b){a.insert(a.end(),b.begin(),b.end());}
void number(Bytes& a,uint64_t v,unsigned n=8){for(unsigned i=0;i<n;++i)a.push_back(uint8_t(v>>(8*i)));}
void field(Bytes& a,std::span<const uint8_t> b){number(a,b.size(),4);append(a,b);}
void poly_bytes(Bytes& a,const Poly& p){for(auto x:p)number(a,x,2);}
void coeff_bytes(Bytes& a,const Coeffs& p){for(auto x:p)number(a,x,2);}
Bytes domain(std::string_view label,const Seed& seed){Bytes a(label.begin(),label.end());append(a,seed);return a;}
Seed hash(const Bytes& a){Seed h{};Shake128(a).squeeze(h);return h;}
Poly bits(Amount v){Poly p{};for(unsigned i=0;i<D;++i)p[i]=uint32_t((v>>i)&1);return p;}
bool binary(const Poly& p){return std::all_of(p.begin(),p.end(),[](auto x){return x<=1;});}
PolyVec binary_polys(const SecretKey& s,std::size_t n){
    require(s.s.size()==n*D,"secret size");PolyVec a(n);
    for(std::size_t i=0;i<s.s.size();++i){require(s.s[i]<=1,"secret bit");a[i/D][i%D]=s.s[i];}
    return a;
}
SecretKey flatten(const PolyVec& a){SecretKey s;for(const auto& p:a){require(binary(p),"nonbinary witness");for(auto v:p)s.s.push_back(uint8_t(v));}return s;}
Poly reduce(Poly a){for(auto& v:a)v%=P;return a;}
Poly product(const Poly& a,const Poly& b){return reduce(poly_mul(a,b));}
Poly plus(const Poly& a,const Poly& b){return reduce(poly_add(a,b));}
Poly eval(const PolyVec& m,const PolyVec& w,std::size_t row){Poly out{};for(std::size_t i=0;i<w.size();++i)out=plus(out,product(m[row*w.size()+i],w[i]));return out;}
void set(PolyVec& a,std::size_t cols,std::size_t row,std::size_t col,const Poly& v){a.at(row*cols+col)=v;}
void rehash(PublicParams& pp){pp.Ah=to_ntt(pp.A);pp.Bh=to_ntt(pp.B);}
Params custom(unsigned k,std::size_t n,std::size_t nB,std::size_t m){
    require(k<=5&&n<=4&&nB<=2&&m>0&&m<=128,"experimental parameter bounds");
    auto p=make_params(1,k,true);p.n=n;p.nB=nB;p.m=m;p.m1=m+k+1;
    // Formula from upstream, NOT a new security estimate.
    p.s1=1.2*140*std::sqrt(double(m*D+k+1));p.s3=std::sqrt(337.0)*std::sqrt(double(m*D+k+2));return p;
}
unsigned depth(std::size_t n){for(unsigned k=0;k<=5;++k)if(n==(std::size_t(64)<<(3*k)))return k;throw std::invalid_argument("requires exact 64*8^k real coins (k<=5)");}
bool add(Amount& a,Amount b){if(a>MAX_AMOUNT||b>MAX_AMOUNT-a)return false;a+=b;return true;}
void put_coin(Bytes& a,const Coin& c){coeff_bytes(a,c.key);poly_bytes(a,c.commitment);field(a,c.note);}
std::vector<Poly> refreshes(const SpendPQ& t){std::vector<Poly> out;for(const auto& i:t.inputs)out.push_back(i.refreshed);return out;}

struct ValueRelation {
    PublicParams pp;
    Ring ring;
    PolyVec witness;
};
// Extra relations are sparse linear equations modulo p, on unsigned bits.
// All integer carry equation magnitudes are < 128, so modular equality
// implies the exact coefficient equality. No modular balance shortcut.
ValueRelation value_relation(const Seed& seed,const PolyVec& H,const Poly& G,
                             const std::vector<Poly>& ins,const std::vector<Coin>& outs,
                             Amount public_in,Amount public_out,const std::vector<Opening>* openings){
    require(ins.size()<=MAX_ITEMS&&outs.size()<=MAX_ITEMS&&(!ins.empty()||!outs.empty()),"value counts");
    require(public_in<=MAX_AMOUNT&&public_out<=MAX_AMOUNT,"public amount bounds");
    const std::size_t count=ins.size()+outs.size(), stride=R+3, carry=count*stride;
    const std::size_t m=carry+4; // 4 binary polys encode each signed balance carry (-8..7)
    auto pp=setup(custom(0,1,1,m),seed);pp.experimental=true;
    pp.A.assign(m,Poly{});pp.B.assign(m,Poly{});rehash(pp);
    PolyVec witness(m);
    if(openings)require(openings->size()==count,"value opening count");
    auto term=[](LinearConstraint& e,std::size_t poly,std::size_t bit,int64_t a){if(mod(a))e.terms.emplace_back(poly*D+bit,mod(a));};
    auto equation=[&](LinearConstraint e,int64_t rhs){e.rhs=mod(rhs);pp.extra.push_back(std::move(e));};
    auto convolution=[&](LinearConstraint& e,const Poly& a,std::size_t pos,std::size_t row){
        for(std::size_t j=0;j<D;++j){const auto k=(row+D-j)%D;term(e,pos,j,j>row?-int64_t(a[k]):int64_t(a[k]));}
    };
    for(std::size_t i=0;i<count;++i){
        const auto& C=i<ins.size()?ins[i]:outs[i-ins.size()].commitment;
        require(canonical(C),"commitment encoding");const auto pos=i*stride;
        // C = G*w + sum H_j*r_j, w = amount-1.
        for(std::size_t j=0;j<D;++j){LinearConstraint e;convolution(e,G,pos,j);for(std::size_t h=0;h<R;++h)convolution(e,H[h],pos+1+h,j);equation(std::move(e),C[j]);}
        // w + slack = MAX_AMOUNT-1 using unsigned binary carries.
        for(std::size_t j=0;j<D;++j){LinearConstraint e;term(e,pos,j,1);term(e,pos+R+1,j,1);
            if(j)term(e,pos+R+2,j,1);
            if(j+1<D)term(e,pos+R+2,j+1,-2);
            equation(std::move(e),int64_t(((MAX_AMOUNT-1)>>j)&1));}
        if(openings){
            const auto& o=(*openings)[i];require(o.amount>0&&o.amount<=MAX_AMOUNT&&o.randomness.size()==R,"amount opening");
            witness[pos]=bits(o.amount-1);witness[pos+R+1]=bits(MAX_AMOUNT-o.amount);
            for(std::size_t j=0;j<R;++j){require(binary(o.randomness[j]),"blinding bits");witness[pos+1+j]=o.randomness[j];}
            int64_t c=0;for(std::size_t j=0;j<D;++j){
                const int64_t a=int64_t(witness[pos][j])+witness[pos+R+1][j]+c-int64_t(((MAX_AMOUNT-1)>>j)&1);
                require(a>=0&&a%2==0&&a/2<=1,"range carry");c=a/2;
                if(j+1<D)witness[pos+R+2][j+1]=uint32_t(c);}
            require(c==0,"range overflow");
        }
    }
    // sum(w_in) + public_in + n_in = sum(w_out) + public_out + n_out.
    // Exact conservation over all 64 bit positions, final carry = zero.
    const Amount left=public_in+ins.size(),right=public_out+outs.size();
    for(std::size_t j=0;j<D;++j){
        LinearConstraint e;
        for(std::size_t i=0;i<count;++i)term(e,i*stride,j,i<ins.size()?1:-1);
        for(std::size_t b=0;b<4;++b){
            if(j)term(e,carry+b,j,int64_t(1)<<b);
            if(j+1<D)term(e,carry+b,j+1,-(int64_t(2)<<b));}
        const int64_t constant=int64_t((left>>j)&1)-int64_t((right>>j)&1);
        equation(std::move(e),-constant+(j?8:0)-(j+1<D?16:0));
    }
    if(openings){
        int64_t c=0;for(std::size_t j=0;j<D;++j){
            int64_t a=c+int64_t((left>>j)&1)-int64_t((right>>j)&1);
            for(std::size_t i=0;i<count;++i)a+=(i<ins.size()?1:-1)*int64_t(witness[i*stride][j]);
            require(a%2==0&&a/2>=-8&&a/2<=7,"balance carry");c=a/2;
            if(j+1<D)for(std::size_t b=0;b<4;++b)witness[carry+b][j+1]=uint32_t(((c+8)>>b)&1);}
        require(c==0,"balance overflow");
        // Check every equation independently before calling the research prover.
        auto flat=flatten(witness);
        for(const auto& e:pp.extra){uint64_t a=0;for(const auto& [i,v]:e.terms)a=(a+uint64_t(v)*flat.s.at(i))%P;require(a==e.rhs,"unsatisfied amount relation");}
    }
    return {std::move(pp),Ring{D,Coeffs(D*D,0)},std::move(witness)};
}
}

Seed funding_id(const Seed& chain,const Seed& txid,uint32_t vout){
    require(nonzero(chain)&&nonzero(txid),"funding outpoint domain");
    Bytes b{'P','Q','F',1};append(b,chain);append(b,txid);number(b,vout,4);return hash(b);
}
Suite::Suite(Seed setup_seed):seed_(setup_seed),base_(bloom::setup(bloom::make_params(1,0,true),setup_seed)){
    require(nonzero(seed_),"zero setup seed");
    bloom::Shake128 x(domain("FiroPQ/value-matrix/experimental/v1",seed_));
    H_.resize(R);for(auto& h:H_)for(auto& a:h)a=x.uniform_mod(bloom::P);
    for(auto& a:G_)a=x.uniform_mod(bloom::P);
}
Opening Suite::blind(Amount amount,const Seed& rnd)const{
    require(amount>0&&amount<=MAX_AMOUNT,"amount");bloom::Shake128 x(domain("FiroPQ/blind/experimental/v1",rnd));
    Opening o{amount,bloom::PolyVec(R)};for(auto& h:o.randomness)for(auto& a:h)a=x.uniform_mod(2);return o;
}
bloom::Poly Suite::commit(const Opening& o)const{
    require(o.amount>0&&o.amount<=MAX_AMOUNT&&o.randomness.size()==R,"opening");
    auto C=product(G_,bits(o.amount-1));for(std::size_t i=0;i<R;++i){require(binary(o.randomness[i]),"opening bits");C=plus(C,product(H_[i],o.randomness[i]));}return C;
}
Owned Suite::coin(Amount amount,const Seed& key_seed,const Seed& blind_seed,Bytes note)const{
    auto key=bloom::keygen(base_,key_seed);auto o=blind(amount,blind_seed);
    Coin c{std::move(key.pk),commit(o),std::move(note)};require(valid_coin(c),"coin encoding");return {std::move(c),std::move(o),std::move(key.sk)};
}
bool Suite::valid_coin(const Coin& c)const{
    return residues(c.key,KEY_ROWS*bloom::D)&&std::any_of(c.key.begin(),c.key.end(),[](auto x){return x!=0;})&&canonical(c.commitment)&&!c.note.empty()&&c.note.size()<=4096;
}
Coeffs Suite::tag(const bloom::SecretKey& s)const{
    auto w=binary_polys(s,KEY);Coeffs out;
    for(std::size_t i=0;i<KEY_ROWS;++i){auto p=eval(base_.B,w,i);for(auto x:p)out.push_back(uint16_t(x));}return out;
}
bloom::PublicParams Suite::member_params(unsigned k)const{
    using namespace bloom;
    const std::size_t m=KEY+1+2*R;
    auto pp=setup(custom(k,4,2,m),seed_);pp.experimental=true;pp.A.assign(4*m,Poly{});pp.B.assign(2*m,Poly{});
    // Original Set I key/tag matrices unchanged; extra witness coefficients
    // do not affect the tag. Two extra rows prove old and refreshed commitment
    // open to the SAME hidden amount, in the SAME recursive membership proof.
    for(std::size_t i=0;i<2;++i)for(std::size_t j=0;j<KEY;++j){set(pp.A,m,i,j,base_.A[i*KEY+j]);set(pp.B,m,i,j,base_.B[i*KEY+j]);}
    set(pp.A,m,2,KEY,G_);set(pp.A,m,3,KEY,G_);
    for(std::size_t j=0;j<R;++j){set(pp.A,m,2,KEY+1+j,H_[j]);set(pp.A,m,3,KEY+1+R+j,H_[j]);}
    rehash(pp);return pp;
}
bloom::Ring Suite::member_ring(const std::vector<Coin>& coins,const bloom::Poly& D,unsigned k)const{
    require(coins.size()==(std::size_t(64)<<(3*k))&&canonical(D),"ring shape");
    bloom::Ring ring{4*bloom::D,{}};ring.coeffs.reserve(coins.size()*ring.nd);
    std::set<Coeffs> keys;
    for(const auto& c:coins){require(valid_coin(c)&&keys.insert(c.key).second,"ring key");
        ring.coeffs.insert(ring.coeffs.end(),c.key.begin(),c.key.end());
        for(auto x:c.commitment)ring.coeffs.push_back(uint16_t(x));
        for(auto x:D)ring.coeffs.push_back(uint16_t(x));}
    return ring;
}
Bytes Suite::sign_member(const std::vector<Coin>& coins,const SpendWitness& w,const Input& in,const Bytes& msg,const Seed& rnd)const{
    require(w.index<coins.size()&&w.owner.coin.key==coins[w.index].key&&w.owner.coin.commitment==coins[w.index].commitment,"owner mismatch");
    require(w.owner.opening.amount==w.refreshed.amount&&commit(w.owner.opening)==coins[w.index].commitment&&commit(w.refreshed)==in.refreshed&&tag(w.owner.secret)==in.tag,"same-value opening");
    const auto k=depth(coins.size());auto pp=member_params(k);auto ring=member_ring(coins,in.refreshed,k);
    auto s=binary_polys(w.owner.secret,KEY);s.push_back(bits(w.refreshed.amount-1));
    s.insert(s.end(),w.owner.opening.randomness.begin(),w.owner.opening.randomness.end());s.insert(s.end(),w.refreshed.randomness.begin(),w.refreshed.randomness.end());
    for(std::size_t row=0;row<4;++row){auto p=eval(pp.A,s,row);for(std::size_t j=0;j<bloom::D;++j)require(p[j]==ring.coeffs[w.index*ring.nd+row*bloom::D+j],"membership relation");}
    auto sig=bloom::sign(pp,ring,bloom::ring_digest(ring),w.index,flatten(s),msg,rnd);
    require(sig.tag==in.tag&&sig.proof.size()<=MAX_PROOF,"unexpected tag or proof size");return sig.proof;
}
bool Suite::verify_member(const std::vector<Coin>& coins,const Input& in,const Bytes& msg)const{
    try{if(!residues(in.tag,2*bloom::D)||in.proof.empty()||in.proof.size()>MAX_PROOF)return false;
        auto k=depth(coins.size());auto pp=member_params(k);auto ring=member_ring(coins,in.refreshed,k);
        return bloom::verify(pp,ring,bloom::ring_digest(ring),msg,{in.tag,in.proof});
    }catch(...){return false;}
}
Bytes Suite::prove_values(const std::vector<bloom::Poly>& ins,const std::vector<Coin>& outs,Amount pi,Amount po,const std::vector<Opening>& o,const Bytes& msg,const Seed& rnd)const{
    auto v=value_relation(seed_,H_,G_,ins,outs,pi,po,&o);
    auto sig=bloom::sign(v.pp,v.ring,bloom::ring_digest(v.ring),0,flatten(v.witness),msg,rnd);
    require(sig.proof.size()<=MAX_PROOF&&sig.tag==Coeffs(bloom::D,0),"value proof size/tag");return sig.proof;
}
bool Suite::verify_values(const std::vector<bloom::Poly>& ins,const std::vector<Coin>& outs,Amount pi,Amount po,const Bytes& msg,const Bytes& proof)const{
    try{if(proof.empty()||proof.size()>MAX_PROOF)return false;auto v=value_relation(seed_,H_,G_,ins,outs,pi,po,nullptr);
        return bloom::verify(v.pp,v.ring,bloom::ring_digest(v.ring),msg,{Coeffs(bloom::D,0),proof});
    }catch(...){return false;}
}


namespace {
constexpr size_t OFF_NONCE_COL=OFFLINE_NONCE_POLY, OFF_RESULT_COL=OFFLINE_RESULT_POLY, OFF_PREFIX=OFFLINE_PREFIX_POLYS*D;
constexpr size_t OFF_PROOF_CAP=2*1024*1024;
Seed offline_seed(const Seed& in){
    Seed out{};auto b=domain("FiroPQ/offline-suite/research/v2",in);bloom::Shake256(b).squeeze(out);return out;
}
PolyVec offmask(const Seed& suite,const Seed& seed){
    auto b=domain("FiroPQ/offline-mask/v1",suite);append(b,seed);bloom::Shake256 x(b);
    PolyVec r(OFFLINE_MASK);for(auto& p:r)for(auto& a:p)a=x.uniform_mod(2);return r;
}
Seed prf_key(const SecretKey& s){
    require(s.s.size()==OFFLINE_KEY*D,"offline secret width");Seed r{};for(size_t i=0;i<256;++i){require(s.s[i]<=1,"secret bit");r[i/8]|=uint8_t(s.s[i]<<(i%8));}return r;
}
template<size_t N> void byte_bits(std::vector<uint8_t>& w,size_t off,const std::array<uint8_t,N>& a){
    require(off+N*8<=w.size(),"bit layout");for(size_t i=0;i<N*8;++i)w[off+i]=(a[i/8]>>(i%8))&1;
}
void append_bits(Coeffs& out,const OfflineNonce& a){for(size_t i=0;i<a.size()*8;++i)out.push_back(uint16_t((a[i/8]>>(i%8))&1));}
}
Seed OfflineSuite::suite_id(const Seed& seed){return offline_seed(seed);}
OfflineSuite::OfflineSuite(Seed seed):values_(suite_id(seed)){
    require(nonzero(seed),"offline setup seed");
    bloom::Shake256 x(domain("FiroPQ/offline-matrix/v1",values_.seed()));
    A_mask_.resize(2*OFFLINE_MASK);for(auto& p:A_mask_)for(auto& a:p)a=x.uniform_mod(P);
    // No linear master or mask component in the public tag.
}
bloom::KeyPair OfflineSuite::master(const Seed& seed)const{return bloom::keygen(values_.base_,seed);}
PolyVec OfflineSuite::mask_polynomials(const Seed& mask_seed)const{return offmask(seed(),mask_seed);}
Coeffs OfflineSuite::diversify(const Coeffs& master_public,const Seed& mask_seed)const{
    require(residues(master_public,2*D)&&std::any_of(master_public.begin(),master_public.end(),[](auto x){return x!=0;}),"master key");
    const auto r=offmask(seed(),mask_seed);Coeffs out=master_public;
    for(size_t i=0;i<2;++i){auto a=eval(A_mask_,r,i);for(size_t j=0;j<D;++j)out[i*D+j]=mod(int64_t(out[i*D+j])+a[j]);}return out;
}
SecretKey OfflineSuite::spend_key(const SecretKey& s,const Seed& mask_seed)const{
    auto w=binary_polys(s,OFFLINE_BASE);auto r=offmask(seed(),mask_seed);w.insert(w.end(),r.begin(),r.end());return flatten(w);
}
Coeffs OfflineSuite::public_key(const SecretKey& s)const{
    auto w=binary_polys(s,OFFLINE_KEY);PolyVec a(w.begin(),w.begin()+OFFLINE_BASE),b(w.begin()+OFFLINE_BASE,w.end());Coeffs out;
    for(size_t i=0;i<2;++i){auto p=plus(eval(values_.base_.A,a,i),eval(A_mask_,b,i));for(auto x:p)out.push_back(uint16_t(x));}return out;
}
OfflineNonce OfflineSuite::nonce(const Coeffs& key)const{
    require(residues(key,2*D),"offline public key");auto b=domain("FiroPQ/offline-output-nonce/v1",seed());coeff_bytes(b,key);
    OfflineNonce n{};bloom::Shake256(b).squeeze(n);return n;
}
Coeffs OfflineSuite::tag(const SecretKey& s)const{
    auto z=offline_circuit::hash(prf_key(s),nonce(public_key(s)));
    auto bit=[&](size_t i){return uint16_t((z[i/8]>>(i%8))&1);};
    // Injective 2-bit packing of z, preserving BLOOM's tag dimensions.
    Coeffs out;out.reserve(2*D);
    for(size_t i=0;i<2;++i)for(size_t j=0;j<D;++j)out.push_back(uint16_t(bit((2*i)*D+j)+2*bit((2*i+1)*D+j)));
    return out;
}
bloom::PublicParams OfflineSuite::parameters(std::vector<bloom::LinearConstraint> equations,size_t m,size_t rows,const Seed* proof_seed)const{
    require(rows==10 || rows==14,"offline row dimensions");
    require(m>=OFF_PREFIX/D&&m<=6250,"offline circuit dimensions");
    auto p=make_params(1,0,true);p.n=rows;p.nB=2;p.m=m;p.m1=m+1;
    p.s1=1.2*140*std::sqrt(double(m*D+1));p.s3=std::sqrt(337.0)*std::sqrt(double(m*D+2));
    // No security estimate is available for this very large witness.
    auto gen=p;gen.n=1;gen.nB=1;auto pp=setup(gen,proof_seed?*proof_seed:seed());pp.prm=p;pp.experimental=true;pp.extra=std::move(equations);
    pp.A.assign(p.n*m,Poly{});pp.B.assign(p.nB*m,Poly{});
    pp.Ah.assign(p.n*m,NttPoly{});pp.Bh.assign(p.nB*m,NttPoly{});
    auto A=[&](size_t row,size_t col,const Poly& a){pp.A[row*m+col]=a;pp.Ah[row*m+col]=to_ntt(a);};
    auto B=[&](size_t row,size_t col,const Poly& a){pp.B[row*m+col]=a;pp.Bh[row*m+col]=to_ntt(a);};
    for(size_t i=0;i<2;++i){
        for(size_t j=0;j<OFFLINE_BASE;++j)A(i,j,values_.base_.A[i*OFFLINE_BASE+j]);
        for(size_t j=0;j<OFFLINE_MASK;++j)A(i,OFFLINE_BASE+j,A_mask_[i*OFFLINE_MASK+j]);
        Poly one{},two{};one[0]=1;two[0]=2;
        B(i,OFF_RESULT_COL+2*i,one);B(i,OFF_RESULT_COL+2*i+1,two);
    }
    A(2,OFFLINE_KEY,values_.G_);A(3,OFFLINE_KEY,values_.G_);
    for(size_t j=0;j<R;++j){A(2,OFFLINE_KEY+1+j,values_.H_[j]);A(3,OFFLINE_KEY+1+R+j,values_.H_[j]);}
    Poly one{};one[0]=1;for(size_t j=0;j<6;++j)A(4+j,OFF_NONCE_COL+j,one);
    return pp;
}
bloom::Ring OfflineSuite::ring(const std::vector<Coin>& coins,const Poly& refreshed)const{
    require(coins.size()==64&&canonical(refreshed),"offline ring size");Ring r{10*D,{}};r.coeffs.reserve(coins.size()*r.nd);std::set<Coeffs> keys;std::set<OfflineNonce> nonces;
    for(auto& c:coins){require(values_.valid_coin(c)&&keys.insert(c.key).second,"ring key");auto n=nonce(c.key);require(nonces.insert(n).second,"ring nonce collision");
        r.coeffs.insert(r.coeffs.end(),c.key.begin(),c.key.end());for(auto x:c.commitment)r.coeffs.push_back(uint16_t(x));for(auto x:refreshed)r.coeffs.push_back(uint16_t(x));append_bits(r.coeffs,n);}
    return r;
}
std::vector<uint8_t> OfflineSuite::member_prefix(const SpendWitness& w,const Input& in)const{
    require(public_key(w.owner.secret)==w.owner.coin.key,"offline ownership");
    require(w.owner.opening.amount==w.refreshed.amount&&values_.commit(w.owner.opening)==w.owner.coin.commitment&&values_.commit(w.refreshed)==in.refreshed&&tag(w.owner.secret)==in.tag,"offline value/tag");
    auto polys=binary_polys(w.owner.secret,OFFLINE_KEY);polys.push_back(bits(w.refreshed.amount-1));
    polys.insert(polys.end(),w.owner.opening.randomness.begin(),w.owner.opening.randomness.end());polys.insert(polys.end(),w.refreshed.randomness.begin(),w.refreshed.randomness.end());
    auto prefix=flatten(polys).s;prefix.resize(OFF_PREFIX);byte_bits(prefix,OFF_NONCE_COL*D,nonce(w.owner.coin.key));
    return prefix;
}
Bytes OfflineSuite::sign_member(const std::vector<Coin>& coins,const SpendWitness& w,const Input& in,const Bytes& msg,const Seed& rnd)const{
    require(w.index<coins.size()&&w.owner.coin.key==coins[w.index].key&&w.owner.coin.commitment==coins[w.index].commitment,"offline ownership");
    auto prefix=member_prefix(w,in);
    auto circuit=offline_circuit::build(std::move(prefix),0,OFF_NONCE_COL*D,OFF_RESULT_COL*D);
    require(offline_circuit::satisfied(circuit),"offline PRF circuit");size_t m=(circuit.bits.size()+D-1)/D;circuit.bits.resize(m*D);
    auto pp=parameters(std::move(circuit.equations),m);auto r=ring(coins,in.refreshed);
    auto sig=bloom::sign(pp,r,bloom::ring_digest(r),w.index,SecretKey{std::move(circuit.bits)},msg,rnd);
    require(sig.tag==in.tag&&sig.proof.size()<=OFF_PROOF_CAP,"offline proof/tag");return sig.proof;
}
bool OfflineSuite::verify_member(const std::vector<Coin>& coins,const Input& in,const Bytes& msg)const{
    try{if(!residues(in.tag,2*D)||std::any_of(in.tag.begin(),in.tag.end(),[](auto x){return x>3;})||in.proof.empty()||in.proof.size()>OFF_PROOF_CAP)return false;
        auto r=ring(coins,in.refreshed);auto circuit=offline_circuit::build(std::vector<uint8_t>(OFF_PREFIX),0,OFF_NONCE_COL*D,OFF_RESULT_COL*D);
        auto pp=parameters(std::move(circuit.equations),(circuit.bits.size()+D-1)/D);
        return bloom::verify(pp,r,bloom::ring_digest(r),msg,{in.tag,in.proof});
    }catch(...){return false;}
}

LabPool::LabPool(Suite s,Seed chain,Seed genesis,std::map<Seed,Amount> funding):suite_(std::move(s)),chain_(chain){
    require(nonzero(chain)&&nonzero(genesis)&&funding.size()<=MAX_RING,"lab setup");
    Amount total=0;for(const auto& [id,a]:funding)require(nonzero(id)&&a>0&&native_bloom::add(total,a),"funding fixture");
    state_.tip=genesis;state_.funding=std::move(funding);
}
Bytes LabPool::message(const MintPQ& tx)const{
    require(tx.coins.size()>=1&&tx.coins.size()<=MAX_ITEMS&&tx.fee<=MAX_AMOUNT,"mint shape");
    Bytes b=domain("FiroPQ/native-bloom/mint/v1",suite_.seed());append(b,chain_);append(b,tx.funding);number(b,tx.fee);
    auto f=state_.funding.find(tx.funding);require(f!=state_.funding.end(),"funding");number(b,f->second);number(b,tx.coins.size(),4);
    for(const auto& c:tx.coins){require(suite_.valid_coin(c),"coin");put_coin(b,c);}return b;
}
std::vector<Coin> LabPool::cover(const SpendPQ& tx)const{
    require(tx.anchor==state_.tip&&(tx.cover_count==64||tx.cover_count==512||tx.cover_count==4096)&&
        tx.cover_start<=state_.coins.size()&&tx.cover_count<=state_.coins.size()-tx.cover_start,"cover window");
    auto start=state_.coins.begin()+static_cast<std::ptrdiff_t>(tx.cover_start);
    return {start,start+static_cast<std::ptrdiff_t>(tx.cover_count)};
}
Bytes LabPool::message(const SpendPQ& tx)const{
    require(tx.anchor==state_.tip&&tx.inputs.size()>=1&&tx.inputs.size()<=MAX_ITEMS&&tx.coins.size()<=MAX_ITEMS&&tx.exits.size()<=MAX_ITEMS&&(!tx.coins.empty()||!tx.exits.empty())&&tx.fee<=MAX_AMOUNT,"spend shape");
    Bytes b=domain("FiroPQ/native-bloom/spend/v1",suite_.seed());append(b,chain_);append(b,tx.anchor);
    const auto selected=cover(tx);number(b,tx.cover_start,4);number(b,tx.cover_count,4);
    Bytes ring;number(ring,selected.size(),4);for(const auto& c:selected)put_coin(ring,c);append(b,hash(ring));
    number(b,tx.fee);number(b,tx.inputs.size(),4);
    for(const auto& i:tx.inputs){require(residues(i.tag,2*bloom::D)&&canonical(i.refreshed),"input encoding");coeff_bytes(b,i.tag);poly_bytes(b,i.refreshed);}
    number(b,tx.coins.size(),4);for(const auto& c:tx.coins){require(suite_.valid_coin(c),"coin");put_coin(b,c);}
    number(b,tx.exits.size(),4);for(const auto& e:tx.exits){require(e.amount>0&&e.amount<=MAX_AMOUNT&&!e.script.empty()&&e.script.size()<=1024,"exit");number(b,e.amount);field(b,e.script);}return b;
}
Result LabPool::add(State& next,const std::vector<Coin>& coins)const{
    for(const auto& c:coins){if(!suite_.valid_coin(c))return Result::Invalid;if(next.coins.size()>=MAX_RING)return Result::Limit;
        if(!next.keys.insert(c.key).second)return Result::DuplicateKey;next.coins.push_back(c);}return Result::Ok;
}
Result LabPool::mint(State& next,const MintPQ& t)const{
    auto f=next.funding.find(t.funding);if(f==next.funding.end())return Result::Funding;
    if(t.fee>=f->second)return Result::Balance;
    auto msg=message(t);if(!suite_.verify_values({},t.coins,f->second,t.fee,msg,t.value_proof))return Result::InvalidProof;
    auto r=add(next,t.coins);if(r!=Result::Ok)return r;
    if(!native_bloom::add(next.outstanding,f->second-t.fee))return Result::Balance;next.funding.erase(f);return Result::Ok;
}
Result LabPool::spend(State& next,const SpendPQ& t)const{
    auto msg=message(t);Amount public_out=t.fee;for(const auto& e:t.exits)if(!native_bloom::add(public_out,e.amount))return Result::Balance;
    if(public_out>next.outstanding)return Result::Balance;
    const auto selected=cover(t);
    for(const auto& i:t.inputs){if(next.tags.contains(i.tag))return Result::DuplicateTag;
        if(!suite_.verify_member(selected,i,msg))return Result::InvalidProof;next.tags.insert(i.tag);}
    if(!suite_.verify_values(refreshes(t),t.coins,0,public_out,msg,t.value_proof))return Result::InvalidProof;
    auto r=add(next,t.coins);if(r!=Result::Ok)return r;next.outstanding-=public_out;return Result::Ok;
}
Result LabPool::connect(const Block& b){
    if(state_.height==std::numeric_limits<uint64_t>::max()||b.parent!=state_.tip||b.height!=state_.height+1||!nonzero(b.id)||b.id==b.parent)return Result::BadTip;
    if(b.ops.size()>MAX_BLOCK_OPS)return Result::Limit;
    try{auto next=state_;for(const auto& op:b.ops){auto r=std::visit([&](const auto& t){using T=std::decay_t<decltype(t)>;if constexpr(std::is_same_v<T,MintPQ>)return mint(next,t);else return spend(next,t);},op);if(r!=Result::Ok)return r;}
        next.tip=b.id;next.height=b.height;undo_.push_back(state_);if(undo_.size()>MAX_HISTORY)undo_.erase(undo_.begin());state_=std::move(next);return Result::Ok;
    }catch(...){return Result::Invalid;}
}
Result LabPool::disconnect(const Seed& id){if(id!=state_.tip||undo_.empty())return Result::BadTip;state_=std::move(undo_.back());undo_.pop_back();return Result::Ok;}
}
