#include "native.hpp"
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
    require(k<=6&&n<=4&&nB<=2&&m>0&&m<=128,"experimental parameter bounds");
    auto p=make_params(1,k,true);p.n=n;p.nB=nB;p.m=m;p.m1=m+k+1;
    // Formula from upstream, NOT a new security estimate.
    p.s1=1.2*140*std::sqrt(double(m*D+k+1));p.s3=std::sqrt(337.0)*std::sqrt(double(m*D+k+2));return p;
}
unsigned depth(std::size_t n){for(unsigned k=0;k<=6;++k)if(n==(std::size_t(64)<<(3*k)))return k;throw std::invalid_argument("requires exact 64*8^k coins (k<=6)");}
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
                             Amount public_in,Amount public_out,const std::vector<Opening>* openings,bool hidden_first=false){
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
        if(!(hidden_first&&i==0))for(std::size_t j=0;j<D;++j){LinearConstraint e;convolution(e,G,pos,j);for(std::size_t h=0;h<R;++h)convolution(e,H[h],pos+1+h,j);equation(std::move(e),C[j]);}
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
// Compact one-input/one-output relation: input range + positive output +
// exact integer conservation imply output <= input <= MAX_AMOUNT.
// All equations are on bits, with fixed zero boundary carries.
ValueRelation compact_value(const Seed& seed,const PolyVec& H,const Poly& G,
    const std::vector<Coin>& outs,Amount public_out,const std::vector<Opening>* openings){
    require(outs.size()==1&&public_out<=MAX_AMOUNT,"compact single-output shape");
    constexpr std::size_t slack=R+1, rc=R+2, out=R+3, bc=out+R+1, m=bc+1;
    auto pp=setup(custom(0,1,1,m),seed);pp.experimental=true;
    pp.A.assign(m,Poly{});pp.B.assign(m,Poly{});rehash(pp);PolyVec w(m);
    auto term=[](LinearConstraint& e,std::size_t p,std::size_t j,int64_t a){if(mod(a))e.terms.emplace_back(p*D+j,mod(a));};
    auto eq=[&](LinearConstraint e,int64_t rhs){e.rhs=mod(rhs);pp.extra.push_back(std::move(e));};
    auto conv=[&](LinearConstraint& e,const Poly& a,std::size_t pos,std::size_t row){
        for(std::size_t j=0;j<D;++j){auto k=(row+D-j)%D;term(e,pos,j,j>row?-int64_t(a[k]):int64_t(a[k]));}
    };
    require(canonical(outs[0].commitment),"compact output encoding");
    for(std::size_t j=0;j<D;++j){
        LinearConstraint e;conv(e,G,out,j);for(std::size_t h=0;h<R;++h)conv(e,H[h],out+1+h,j);
        eq(std::move(e),outs[0].commitment[j]);
        LinearConstraint r;term(r,0,j,1);term(r,slack,j,1);
        if(j)term(r,rc,j,1);if(j+1<D)term(r,rc,j+1,-2);
        eq(std::move(r),((MAX_AMOUNT-1)>>j)&1);
        // w_out + public_out = w_in exactly. Addition carry is binary.
        LinearConstraint b;term(b,out,j,1);term(b,0,j,-1);
        if(j)term(b,bc,j,1);if(j+1<D)term(b,bc,j+1,-2);
        eq(std::move(b),-int64_t((public_out>>j)&1));
    }
    if(openings){
        require(openings->size()==2,"compact opening count");
        const auto& a=(*openings)[0];const auto& b=(*openings)[1];
        require(a.amount>0&&a.amount<=MAX_AMOUNT&&b.amount>0&&b.amount<=MAX_AMOUNT&&
          a.amount>=b.amount&&a.amount-b.amount==public_out&&a.randomness.size()==R&&b.randomness.size()==R,"compact balance");
        w[0]=bits(a.amount-1);w[slack]=bits(MAX_AMOUNT-a.amount);w[out]=bits(b.amount-1);
        for(std::size_t j=0;j<R;++j){require(binary(a.randomness[j])&&binary(b.randomness[j]),"compact blinding");w[j+1]=a.randomness[j];w[out+j+1]=b.randomness[j];}
        int64_t c=0,d=0;
        for(std::size_t j=0;j<D;++j){
            int64_t x=int64_t(w[0][j])+w[slack][j]+c-int64_t(((MAX_AMOUNT-1)>>j)&1);
            int64_t y=int64_t(w[out][j])+int64_t((public_out>>j)&1)+d-w[0][j];
            require(x>=0&&x<=2&&x%2==0&&y>=0&&y<=2&&y%2==0,"compact carry");c=x/2;d=y/2;
            if(j+1<D){w[rc][j+1]=uint32_t(c);w[bc][j+1]=uint32_t(d);}
        }
        require(c==0&&d==0,"compact carry overflow");
        auto flat=flatten(w);for(const auto& e:pp.extra){uint64_t a=0;for(const auto& [i,v]:e.terms)a=(a+uint64_t(v)*flat.s.at(i))%P;require(a==e.rhs,"compact unsatisfied");}
    }
    return {std::move(pp),Ring{D,Coeffs(D*D,0)},std::move(w)};
}
// Eliminate two virtual binary polynomials by substitution. All derived
// expressions are ring-linear in signed witness and sign polynomial.
ValueRelation derived_value(const Seed& seed,const PolyVec& H,const Poly& G,
    const std::vector<Coin>& outs,Amount public_out,const std::vector<Opening>* openings){
    auto old=compact_value(seed,H,G,outs,public_out,openings);
    constexpr std::size_t slack=R+1,rc=R+2,out=R+3,bc=out+R+1,m=bc-1;
    auto pp=setup(custom(0,1,1,m),seed);pp.experimental=true;
    pp.A.assign(m,Poly{});pp.B.assign(m,Poly{});rehash(pp);
    // old index -> compact index. Removed slack and output amount.
    auto idx=[](std::size_t i){return i-(i>slack?1:0)-(i>out?1:0);};
    auto term=[](LinearConstraint& e,std::size_t poly,std::size_t j,int64_t a){if(mod(a))e.terms.emplace_back(poly*D+j,mod(a));};
    // K is the constant term; multiplier polys have coefficients modulo Q,
    // not p, to make the derived binary check an R_Q-linear identity.
    Poly negone{};negone[0]=bloom::Q-1;Poly one{};one[0]=1;
    Poly carry{};carry[0]=bloom::Q-1;carry[D-1]=bloom::Q-2; // -1+2 X^-1
    Poly negfee=bits(public_out);for(auto& x:negfee)if(x)x=bloom::Q-1;
    pp.derived.push_back({{{0,negone},{idx(rc),carry}},bits(MAX_AMOUNT-1)});
    pp.derived.push_back({{{0,one},{idx(bc),carry}},negfee});
    // Substitute coefficientwise in output commitment equations and retain
    // zero incoming carry explicitly. The old range/balance equations become
    // identities and are not needed. Virtual binary constraints replace them.
    for(std::size_t j=0;j<D;++j){
        const auto& src=old.pp.extra[3*j];LinearConstraint e;
        int64_t rhs=src.rhs;
        for(const auto& [i,a]:src.terms){
            const auto poly=i/D,bit=i%D;
            if(poly==out){
                term(e,0,bit,a);
                term(e,idx(bc),bit,-int64_t(a));
                if(bit+1<D)term(e,idx(bc),bit+1,2*int64_t(a));
                rhs+=int64_t(a)*((public_out>>bit)&1);
            }else{require(poly!=slack,"derived substitution");term(e,idx(poly),bit,a);}
        }
        e.rhs=mod(rhs);pp.extra.push_back(std::move(e));
    }
    for(auto i:{idx(rc),idx(bc)}){LinearConstraint e;term(e,i,0,1);e.rhs=0;pp.extra.push_back(std::move(e));}
    PolyVec w(m);
    if(openings){
        for(std::size_t i=0;i<old.witness.size();++i)if(i!=slack&&i!=out)w[idx(i)]=old.witness[i];
        for(std::size_t i=0;i<pp.derived.size();++i){
            auto v=pp.derived[i].constant;
            for(const auto& [j,a]:pp.derived[i].terms)v=poly_add(v,poly_mul(a,w[j]));
            require(v==old.witness[i?out:slack],"virtual amount polynomial");
        }
        auto flat=flatten(w);for(const auto& e:pp.extra){uint64_t a=0;for(const auto& [i,v]:e.terms)a=(a+uint64_t(v)*flat.s.at(i))%P;require(a==e.rhs,"derived linear equation");}
    }
    return {std::move(pp),Ring{D,Coeffs(D*D,0)},std::move(w)};
}
}

Seed funding_id(const Seed& chain,const Seed& txid,uint32_t vout){
    require(nonzero(chain)&&nonzero(txid),"funding outpoint domain");
    Bytes b{'P','Q','F',1};append(b,chain);append(b,txid);number(b,vout,4);return hash(b);
}
Suite::Suite(Seed setup_seed,bool offline_experiment):
    seed_(offline_experiment?hash(domain("FiroPQ/offline-split/experimental/v2",setup_seed)):setup_seed),
    offline_(offline_experiment),
    base_(bloom::setup(offline_?custom(0,2,2,key_columns()):bloom::make_params(1,0,true),seed_)){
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
Coeffs Suite::public_key(const bloom::SecretKey& s)const{
    auto w=binary_polys(s,key_columns());Coeffs out;
    for(std::size_t i=0;i<KEY_ROWS;++i){auto p=eval(base_.A,w,i);for(auto x:p)out.push_back(uint16_t(x));}return out;
}
bloom::SecretKey Suite::offline_recipient(const Seed& seed)const{
    require(offline_&&nonzero(seed),"offline recipient suite/seed");
    bloom::Shake128 x(domain("FiroPQ/offline-recipient/v2",seed));
    bloom::SecretKey s;s.s.resize(key_columns()*bloom::D);
    for(std::size_t i=0;i<KEY*bloom::D;++i)s.s[i]=uint8_t(x.uniform_mod(2));
    require(std::any_of(s.s.begin(),s.s.end(),[](auto a){return a!=0;}),"zero recipient witness");return s;
}
bloom::SecretKey Suite::offline_mask(const Seed& seed)const{
    require(offline_&&nonzero(seed),"offline mask suite/seed");
    bloom::Shake128 x(domain("FiroPQ/offline-mask/v2",seed));
    bloom::SecretKey s;s.s.resize(key_columns()*bloom::D);
    for(std::size_t i=KEY*bloom::D;i<s.s.size();++i)s.s[i]=uint8_t(x.uniform_mod(2));
    require(std::any_of(s.s.begin(),s.s.end(),[](auto a){return a!=0;}),"zero mask witness");return s;
}
Coeffs Suite::masked_key(const Coeffs& recipient,const Seed& mask)const{
    require(residues(recipient,KEY_ROWS*bloom::D)&&
      std::any_of(recipient.begin(),recipient.end(),[](auto a){return a!=0;}),"recipient key");
    auto out=public_key(offline_mask(mask));
    for(std::size_t i=0;i<out.size();++i)out[i]=mod(int64_t(out[i])+recipient[i]);
    return out;
}
bloom::SecretKey Suite::offline_recover(const Seed& recipient,const Seed& mask)const{
    auto s=offline_recipient(recipient);auto r=offline_mask(mask);
    for(std::size_t i=0;i<s.s.size();++i)s.s[i]|=r.s[i];
    return s;
}
Coeffs Suite::tag(const bloom::SecretKey& s)const{
    auto w=binary_polys(s,key_columns());Coeffs out;
    for(std::size_t i=0;i<KEY_ROWS;++i){auto p=eval(base_.B,w,i);for(auto x:p)out.push_back(uint16_t(x));}return out;
}
bloom::PublicParams Suite::member_params(unsigned k)const{
    using namespace bloom;
    const std::size_t KEY=key_columns(), m=KEY+1+2*R;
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
    auto s=binary_polys(w.owner.secret,key_columns());s.push_back(bits(w.refreshed.amount-1));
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
// A single recursive selector binds the input key AND old commitment.
 // All ranges and conservation equations use the very same signed binary witness.
 // No refreshed commitment or separate value proof. The linear tag is deliberately
 // retained only for measuring this optimization. Never activate this suite.
bloom::PublicParams Suite::unified_params(unsigned k,const std::vector<Coin>& outputs,Amount public_out,bool compact,bool derived)const{
    require(!derived||compact,"derived requires compact");
    require(outputs.size()<=1&&public_out<=MAX_AMOUNT&&(!outputs.empty()||public_out>0),"unified shape");
    for(const auto& c:outputs)require(valid_coin(c),"unified output");
    auto v=derived?derived_value(seed_,H_,G_,outputs,public_out,nullptr):compact?compact_value(seed_,H_,G_,outputs,public_out,nullptr):value_relation(seed_,H_,G_,{bloom::Poly{}},outputs,0,public_out,nullptr,true);
    const auto key=key_columns(), m=key+v.pp.prm.m;
    auto pp=setup(custom(k,4,2,m),seed_);pp.experimental=true;
    pp.A.assign(4*m,bloom::Poly{});pp.B.assign(2*m,bloom::Poly{});
    for(std::size_t row=0;row<2;++row)for(std::size_t j=0;j<key;++j){
        set(pp.A,m,row,j,base_.A[row*key+j]);set(pp.B,m,row,j,base_.B[row*key+j]);}
    set(pp.A,m,2,key,G_);
    for(std::size_t j=0;j<R;++j)set(pp.A,m,2,key+1+j,H_[j]);
    // Row four is an all-zero padding row to preserve the tested ring layout.
    pp.extra=std::move(v.pp.extra);
    for(auto& e:pp.extra)for(auto& t:e.terms)t.first+=key*bloom::D;
    pp.derived=std::move(v.pp.derived);for(auto& d:pp.derived)for(auto& t:d.terms)t.first+=key;
    rehash(pp);return pp;
}
bloom::Ring Suite::unified_ring(const std::vector<Coin>& coins)const{
    return member_ring(coins,bloom::Poly{},depth(coins.size()));
}
Bytes Suite::unified_message(const std::vector<Coin>& ring,const std::vector<Coin>& outputs,
        Amount public_out,const Coeffs& t,const Bytes& msg)const{
    require(msg.size()<=65536&&residues(t,2*bloom::D),"unified message");
    Bytes b=domain("FiroPQ/unified/linear-tag/lab/v1",seed_);
    number(b,public_out);coeff_bytes(b,t);field(b,msg);number(b,outputs.size(),4);
    for(const auto& c:outputs)put_coin(b,c);
    Bytes encoded;number(encoded,ring.size(),4);for(const auto& c:ring)put_coin(encoded,c);
    append(b,hash(encoded));return b;
}
Bytes Suite::prove_unified(const std::vector<Coin>& coins,std::size_t index,const Owned& input,
        const std::vector<Coin>& outputs,const std::vector<Opening>& openings,
        Amount public_out,const Coeffs& t,const Bytes& msg,const Seed& rnd)const{
    require(index<coins.size()&&input.coin.key==coins[index].key&&
      input.coin.commitment==coins[index].commitment&&input.coin.note==coins[index].note&&
      public_key(input.secret)==input.coin.key&&tag(input.secret)==t&&
      commit(input.opening)==input.coin.commitment&&openings.size()==outputs.size(),"unified input");
    auto pp=unified_params(depth(coins.size()),outputs,public_out);auto ring=unified_ring(coins);
    std::vector<Opening> all{input.opening};all.insert(all.end(),openings.begin(),openings.end());
    auto v=value_relation(seed_,H_,G_,{bloom::Poly{}},outputs,0,public_out,&all,true);
    auto w=binary_polys(input.secret,key_columns());w.insert(w.end(),v.witness.begin(),v.witness.end());
    for(std::size_t row=0;row<4;++row){auto p=eval(pp.A,w,row);
        for(std::size_t j=0;j<bloom::D;++j)require(p[j]==ring.coeffs[index*ring.nd+row*bloom::D+j],"unified membership");}
    const auto m=unified_message(coins,outputs,public_out,t,msg);
    auto sig=bloom::sign(pp,ring,bloom::ring_digest(ring),index,flatten(w),m,rnd);
    require(sig.tag==t&&!sig.proof.empty()&&sig.proof.size()<=MAX_PROOF,"unified proof shape");return sig.proof;
}
bool Suite::verify_unified(const std::vector<Coin>& coins,const std::vector<Coin>& outputs,
        Amount public_out,const Coeffs& t,const Bytes& msg,const Bytes& proof)const{
    try{
        if(proof.empty()||proof.size()>MAX_PROOF||!residues(t,2*bloom::D))return false;
        auto pp=unified_params(depth(coins.size()),outputs,public_out);auto ring=unified_ring(coins);
        return bloom::verify(pp,ring,bloom::ring_digest(ring),
          unified_message(coins,outputs,public_out,t,msg),{t,proof});
    }catch(...){return false;}
}
namespace {
Bytes packed_context(const Seed& suite,const Seed& digest,const std::vector<Coin>& outputs,Amount public_out,const Coeffs& t,bool compact){
    require(residues(t,2*bloom::D),"packed tag");
    Bytes m=domain(compact?"FiroPQ/unified/packed-compact-synthetic/v1":"FiroPQ/unified/packed-synthetic-only/v1",suite);
    append(m,digest);number(m,public_out);coeff_bytes(m,t);number(m,outputs.size(),4);
    for(const auto& c:outputs)put_coin(m,c);return m;
}
}
Bytes Suite::prove_packed_lab(const bloom::Ring& ring,const Seed& digest,std::size_t index,const Owned& input,
        const std::vector<Coin>& outputs,const std::vector<Opening>& openings,Amount public_out,
        const Coeffs& t,const Seed& rnd,bool compact,bool hinted,bool derived)const{
    require(ring.nd==4*bloom::D&&ring.coeffs.size()%ring.nd==0&&index<ring.size()&&
      public_key(input.secret)==input.coin.key&&tag(input.secret)==t&&
      commit(input.opening)==input.coin.commitment&&openings.size()==outputs.size(),"packed input");
    auto pp=unified_params(depth(ring.size()),outputs,public_out,compact,derived);
    if(hinted)bloom::enable_hints_lab(pp);
    std::vector<Opening> all{input.opening};all.insert(all.end(),openings.begin(),openings.end());
    auto v=derived?derived_value(seed_,H_,G_,outputs,public_out,&all):compact?compact_value(seed_,H_,G_,outputs,public_out,&all):value_relation(seed_,H_,G_,{bloom::Poly{}},outputs,0,public_out,&all,true);
    auto w=binary_polys(input.secret,key_columns());w.insert(w.end(),v.witness.begin(),v.witness.end());
    for(std::size_t row=0;row<4;++row){auto p=eval(pp.A,w,row);
        for(std::size_t j=0;j<bloom::D;++j)require(p[j]==ring.coeffs[index*ring.nd+row*bloom::D+j],"packed membership");}
    auto sig=bloom::sign(pp,ring,digest,index,flatten(w),packed_context(seed_,digest,outputs,public_out,t,compact),rnd);
    require(sig.tag==t&&!sig.proof.empty()&&sig.proof.size()<=MAX_PROOF,"packed proof shape");return sig.proof;
}
bool Suite::verify_packed_lab(const bloom::Ring& ring,const Seed& digest,const std::vector<Coin>& outputs,
        Amount public_out,const Coeffs& t,const Bytes& proof,bool compact,bool hinted,bool derived)const{
    try{
        if(ring.nd!=4*bloom::D||ring.coeffs.size()%ring.nd!=0||proof.empty()||proof.size()>MAX_PROOF||!residues(t,2*bloom::D))return false;
        auto pp=unified_params(depth(ring.size()),outputs,public_out,compact,derived);
    if(hinted)bloom::enable_hints_lab(pp);
        return bloom::verify(pp,ring,digest,packed_context(seed_,digest,outputs,public_out,t,compact),{t,proof});
    }catch(...){return false;}
}
Bytes Suite::pack_response_lab(unsigned k,const std::vector<Coin>& o,Amount fee,const Bytes& proof,bool compact)const{
    return bloom::pack_response_lab(unified_params(k,o,fee,compact).prm,proof);
}
Bytes Suite::unpack_response_lab(unsigned k,const std::vector<Coin>& o,Amount fee,const Bytes& proof,bool compact)const{
    return bloom::unpack_response_lab(unified_params(k,o,fee,compact).prm,proof);
}
std::array<std::size_t,3> Suite::proof_bits_lab(unsigned k,const std::vector<Coin>& o,Amount fee,const Bytes& proof,bool compact)const{
    return bloom::proof_bits_lab(unified_params(k,o,fee,compact).prm,proof);
}
void Suite::export_hinted_response_lab(unsigned k,const std::vector<Coin>& o,Amount fee,const Bytes& proof,std::ostream& out)const{
    bloom::export_hinted_response_lab(unified_params(k,o,fee,true).prm,proof,out);
}
Bytes Suite::pack_hinted_lab(unsigned k,const std::vector<Coin>& o,Amount fee,const Bytes& proof,bool derived)const{
    return bloom::pack_hinted_lab(unified_params(k,o,fee,true,derived).prm,proof);
}
Bytes Suite::unpack_hinted_lab(unsigned k,const std::vector<Coin>& o,Amount fee,const Bytes& proof,bool derived)const{
    return bloom::unpack_hinted_lab(unified_params(k,o,fee,true,derived).prm,proof);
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
