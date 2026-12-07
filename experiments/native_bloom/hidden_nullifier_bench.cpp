#include "native.hpp"
#include "hidden_nullifier.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace bloom;
namespace {
using Clock=std::chrono::steady_clock;
using Bytes=std::vector<uint8_t>;
using Amount=uint64_t;
constexpr Amount MAX=21000000ULL*100000000ULL;
void check(bool b,const char* s){if(!b)throw std::runtime_error(s);}
Seed seed(unsigned n){Seed s{};s[0]=uint8_t(n);s[1]=uint8_t(n>>8);s[2]=0x53;return s;}
double ms(Clock::time_point a,Clock::time_point b){return std::chrono::duration<double,std::milli>(b-a).count();}
uint16_t mod(int64_t x){x%=P;return uint16_t(x<0?x+P:x);}
uint64_t mix(uint64_t& x){uint64_t z=(x+=0x9e3779b97f4a7c15ULL);z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL;z=(z^(z>>27))*0x94d049bb133111ebULL;return z^(z>>31);}
Poly bits(Amount x){Poly a{};for(size_t j=0;j<D;++j)a[j]=(x>>j)&1;return a;}
Poly randomp(Shake128& x){Poly a{};for(auto& c:a)c=x.uniform_mod(P);return a;}
Poly sum(const PolyVec& a,const PolyVec& w,size_t start=0){Poly p{};for(size_t j=0;j<a.size();++j)p=poly_add(p,poly_mul(a[j],w[start+j]));for(auto& x:p)x%=P;return p;}
Poly eval(const PolyVec& a,size_t m,size_t row,const PolyVec& w){return sum(PolyVec(a.begin()+row*m,a.begin()+(row+1)*m),w);}
struct Profile {const char* id;unsigned alphabet,r,mask,blind;bool shared;bool group,weighted;};
constexpr Profile profiles[]={
    {"norm64-baseline",64,3,10,5,true,false,false},
    {"norm64-weighted",64,3,10,5,true,false,true},
    {"norm16-group-weighted",16,4,12,5,true,true,true},
    {"norm32-group-weighted",32,3,10,5,true,true,true},
    {"norm64-group-isotropic",64,3,9,4,true,true,false},
    {"norm64-group-weighted",64,3,9,4,true,true,true}
};
double domain_bits(unsigned a){
    if(!a)return D;
    return D+(std::lgamma(D+1)-a*std::lgamma(D/a+1))/std::log(2.0);
}
uint64_t square(unsigned a){if(!a)return D;return D/a*uint64_t(a)*(a+1)*(2*a+1)/6;}
void sample(PolyVec& w,size_t pos,size_t count,unsigned a,const Seed& sd,bool group){
    if(group&&a){
        Shake128 rng(sd);std::vector<int> v(count*D);for(size_t i=0;i<v.size();++i)v[i]=int(i%a)+1;
        for(size_t i=v.size()-1;i>0;--i)std::swap(v[i],v[rng.uniform_mod(uint32_t(i+1))]);
        for(size_t i=0;i<v.size();++i)w[pos+i/D][i%D]=from_int(rng.uniform_mod(2)?v[i]:-v[i]);return;
    }
    Shake128 rng(sd);
    for(size_t j=pos;j<pos+count;++j){
        if(!a){for(auto& c:w[j])c=rng.uniform_mod(2);continue;}
        std::array<int,D> v{};for(size_t i=0;i<D;++i)v[i]=int(i%a)+1;
        for(size_t i=D-1;i>0;--i)std::swap(v[i],v[rng.uniform_mod(uint32_t(i+1))]);
        for(size_t i=0;i<D;++i)w[j][i]=from_int(rng.uniform_mod(2)?v[i]:-v[i]);
    }
}
void u64(Bytes& b,uint64_t x){for(unsigned i=0;i<8;++i)b.push_back(uint8_t(x>>(8*i)));}
void pp_encode(Bytes& b,const Poly& a){for(auto x:a)u64(b,x);}
struct Fixture {PublicParams pp;SecretKey sk;PolyVec w;Bytes message;std::vector<uint16_t> tag,column;double domain;hn::Public bridge;std::vector<uint8_t> opening;};
Fixture fixture(const Profile& f,unsigned profile,unsigned k,Amount input,Amount fee){
    check(input>fee&&input<=MAX,"amount");
    const auto output=input-fee;
    const size_t kp=f.r+f.mask,ib=f.shared?f.r:kp,ob=kp+(f.shared?0:f.blind),u=ob+f.blind,rc=u+1,bc=u+2,bridge=u+3,m=bridge+40;
    check(!f.shared||f.mask>=f.blind,"shared subset");
    auto p=make_params(1,k,true);p.n=4;p.nB=0;p.m=m;p.m1=m+k+1;
    const uint64_t norm=f.alphabet?(u*square(f.alphabet)+3*D+k+1):(m*D+k+1);
    p.witness_norm2_lab=f.alphabet?norm:0;
    p.s1=1.2*140*std::sqrt(double(norm));p.s3=std::sqrt(337.0)*std::sqrt(double(norm+1));
    if(f.weighted){
        p.response_weights_lab.assign(p.m1,1);
        for(size_t j=0;j<u;++j)p.response_weights_lab[j]=square(f.alphabet);
        for(size_t j=u;j<m;++j)p.response_weights_lab[j]=D;
    }
    auto pp=setup(p,seed(100+profile));pp.experimental=true;
    PolyVec w(m);
    sample(w,0,f.r,f.alphabet,seed(1000+profile),f.group);
    if(f.group&&f.shared){
        sample(w,f.r,f.blind,f.alphabet,seed(2000+profile),true);
        sample(w,f.r+f.blind,f.mask-f.blind,f.alphabet,seed(2500+profile),true);
    }else sample(w,f.r,f.mask,f.alphabet,seed(2000+profile),f.group);
    if(!f.shared)sample(w,ib,f.blind,f.alphabet,seed(3000+profile),f.group);
    sample(w,ob,f.blind,f.alphabet,seed(4000+profile),f.group);
    if(f.alphabet){
        pp.norm_groups_lab.push_back({0,f.r,f.r*square(f.alphabet)});
        if(f.group&&f.shared){
            pp.norm_groups_lab.push_back({f.r,f.blind,f.blind*square(f.alphabet)});
            pp.norm_groups_lab.push_back({f.r+f.blind,f.mask-f.blind,(f.mask-f.blind)*square(f.alphabet)});
        }else pp.norm_groups_lab.push_back({f.r,f.mask,f.mask*square(f.alphabet)});
        if(!f.shared)pp.norm_groups_lab.push_back({ib,f.blind,f.blind*square(f.alphabet)});
        pp.norm_groups_lab.push_back({ob,f.blind,f.blind*square(f.alphabet)});
    }
    sample(w,bridge,40,0,seed(4500+profile),false);
    w[u]=bits(input-1);const auto M=bits(MAX-1),F=bits(fee),W=bits(output-1),S=bits(MAX-input);
    int64_t a=0,b=0;
    for(size_t j=0;j<D;++j){
        int64_t x=int64_t(w[u][j])+S[j]+a-M[j],y=int64_t(W[j])+F[j]+b-w[u][j];
        check(x>=0&&x<=2&&x%2==0&&y>=0&&y<=2&&y%2==0,"carry");
        a=x/2;b=y/2;if(j+1<D){w[rc][j+1]=uint32_t(a);w[bc][j+1]=uint32_t(b);}
    }check(a==0&&b==0,"carry overflow");
    Shake128 rng(seed(5000+profile));PolyVec H(f.blind);for(auto& h:H)h=randomp(rng);auto G=randomp(rng);
    auto inC=poly_add(poly_mul(G,w[u]),sum(H,w,ib));for(auto& x:inC)x%=P;
    auto outC=poly_add(poly_mul(G,W),sum(H,w,ob));for(auto& x:outC)x%=P;
    // Same H,G for input and output, including in shared-mask variants.
    for(size_t row=0;row<4;++row)for(size_t j=0;j<m;++j)
        if(row>=2||j>=kp)pp.A[row*m+j]={};

    pp.A[2*m+u]=G;for(size_t j=0;j<f.blind;++j)pp.A[2*m+ib+j]=H[j];
    pp.Ah=to_ntt(pp.A);pp.Bh=to_ntt(pp.B);
    Poly one{},minus{},carry{},negF=F;one[0]=1;minus[0]=Q-1;carry[0]=Q-1;carry[D-1]=Q-2;
    for(auto& x:negF)if(x)x=Q-1;
    pp.derived={{{{u,minus},{rc,carry}},M},{{{u,one},{bc,carry}},negF}};
    auto term=[](LinearConstraint& e,size_t p,size_t j,int64_t c){if(mod(c))e.terms.emplace_back(p*D+j,mod(c));};
    for(size_t row=0;row<D;++row){
        LinearConstraint e;int64_t rhs=outC[row];
        for(size_t j=0;j<D;++j){
            const size_t z=(row+D-j)%D;
            const int64_t g=j>row?-int64_t(G[z]):G[z];
            term(e,u,j,g);term(e,bc,j,-g);if(j+1<D)term(e,bc,j+1,2*g);
            rhs+=g*F[j];
            for(size_t h=0;h<f.blind;++h)term(e,ob+h,j,j>row?-int64_t(H[h][z]):H[h][z]);
        }e.rhs=mod(rhs);pp.extra.push_back(std::move(e));
    }
    for(auto x:{rc,bc}){LinearConstraint e;term(e,x,0,1);pp.extra.push_back(e);}
    for(size_t i=0;i<pp.derived.size();++i){
        auto v=pp.derived[i].constant;for(const auto& [j,q]:pp.derived[i].terms)v=poly_add(v,poly_mul(q,w[j]));
        check(v==(i?W:S),"derived polynomial");
    }
    for(const auto& e:pp.extra){uint64_t x=0;for(auto [j,c]:e.terms)x=(x+uint64_t(c)*mod(centered(w[j/D][j%D])))%P;check(x==e.rhs,"amount relation");}
    Fixture out;out.domain=domain_bits(f.alphabet);
    check(kp==56&&!f.alphabet&&!f.shared,"reference binary dimensions");
    for(size_t j=0;j<kp;++j)for(auto c:w[j])out.opening.push_back(uint8_t(c));
    for(size_t j=bridge;j<m;++j)for(auto c:w[j])out.opening.push_back(uint8_t(c));
    Shake128 mx(seed(9000));for(size_t j=0;j<hn::Rows*(hn::Inputs/64);++j)out.bridge.matrix.push_back(randomp(mx));
    out.bridge.commitment=hn::commitment(out.bridge.matrix,out.opening);out.bridge.nullifier=hn::nullifier(out.opening);
    for(size_t row=0;row<hn::Rows;++row)for(size_t i=0;i<D;++i){LinearConstraint e;e.rhs=out.bridge.commitment[row*D+i];
        for(size_t j=0;j<hn::Inputs/D;++j){const auto& a=out.bridge.matrix[row*(hn::Inputs/D)+j];size_t pos=j<kp?j:bridge+j-kp;
            for(size_t t=0;t<D;++t){auto v=a[(i+D-t)%D];term(e,pos,t,t>i?-int64_t(v):int64_t(v));}}
        pp.extra.push_back(std::move(e));}
    out.column.resize(4*D);
    for(size_t row=0;row<4;++row){
        auto v=eval(pp.A,m,row,w);
        if(row==2)check(v==inC,"input commitment");
        if(row<2){
            auto r=w,t=w;for(size_t j=0;j<m;++j){if(j>=f.r)r[j]={};if(j<f.r)t[j]={};}
            auto x=poly_add(eval(pp.A,m,row,r),eval(pp.A,m,row,t));for(auto& z:x)z%=P;check(x==v,"offline split key");
        }
        for(size_t j=0;j<D;++j)out.column[row*D+j]=uint16_t(v[j]);
    }

    for(auto& a:w)for(auto c:a){auto x=centered(c);check(x>=-127&&x<=127,"short coefficient");out.sk.s.push_back(uint8_t(x<0?x+256:x));}
    out.message={'S','P','Q','-','S','W','E','E','P',1};u64(out.message,profile);u64(out.message,fee);pp_encode(out.message,outC);
    for(auto x:out.bridge.commitment)u64(out.message,x);out.message.insert(out.message.end(),out.bridge.nullifier.begin(),out.bridge.nullifier.end());
    out.pp=std::move(pp);out.w=std::move(w);return out;
}
}
int main(){try{
    const Profile f{"binary-reference",0,16,40,24,false,false,false};
    auto x=fixture(f,0,0,1000,10);Ring ring{4*D,{}};ring.coeffs.resize(64*4*D);
    uint64_t state=0x92e1b4ULL;for(size_t i=0;i<64;++i){auto* c=ring.coeffs.data()+i*4*D;c[0]=(x.column[0]+1)%P;c[1]=i;
        for(size_t j=2;j<3*D;++j)c[j]=mix(state)%P;}
    constexpr size_t idx=19;std::copy(x.column.begin(),x.column.end(),ring.coeffs.begin()+idx*4*D);auto dig=ring_digest(ring);
    x.bridge.context=x.message;x.bridge.context.insert(x.bridge.context.end(),dig.begin(),dig.end());
    auto a=Clock::now();auto sig=sign(x.pp,ring,dig,idx,x.sk,x.message,seed(8800));auto b=Clock::now();
    check(sig.tag.empty()&&verify(x.pp,ring,dig,x.message,sig),"no-linear-tag membership proof");auto c=Clock::now();
    // Bind the precise membership proof, not only its message, to the outer proof.
    x.bridge.context.insert(x.bridge.context.end(),sig.proof.begin(),sig.proof.end());
    auto d=Clock::now();auto pi=hn::prove(x.bridge,x.opening);auto e=Clock::now();
    check(hn::verify(x.bridge,pi),"hidden hash proof");auto g=Clock::now();
    auto bad=x.bridge;bad.nullifier[0]^=1;check(!hn::verify(bad,pi),"changed nullifier");
    bad=x.bridge;bad.commitment[0]=(bad.commitment[0]+1)%P;check(!hn::verify(bad,pi),"changed shared commitment");
    bad=x.bridge;bad.context.back()^=1;check(!hn::verify(bad,pi),"changed membership proof");
    pi.pop_back();check(!hn::verify(x.bridge,pi),"truncated proof");
    auto other=x.opening;for(size_t i=hn::KeyBits;i<other.size();++i)other[i]^=1;
    check(hn::nullifier(other)==x.bridge.nullifier&&hn::commitment(x.bridge.matrix,other)!=x.bridge.commitment,"nullifier stable under fresh bridge blinding");
    other=x.opening;other[0]^=1;check(hn::nullifier(other)!=x.bridge.nullifier,"distinct key nullifier");
    std::cout<<"members,bloom_bytes,hash_argument_bytes,bridge_bytes,nullifier_bytes,total_bytes,bloom_prove_ms,bloom_verify_ms,hash_prove_ms,hash_verify_ms,verified\n"
      <<64<<","<<sig.proof.size()<<","<<pi.size()+1<<","<<2*x.bridge.commitment.size()<<",48,"<<sig.proof.size()+pi.size()+1+2*x.bridge.commitment.size()+48<<","<<ms(a,b)<<","<<ms(b,c)<<","<<ms(d,e)<<","<<ms(e,g)<<",1\n";
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
