#include "native.hpp"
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
struct Fixture {PublicParams pp;SecretKey sk;PolyVec w;Bytes message;std::vector<uint16_t> tag,column;double domain;};
Fixture fixture(const Profile& f,unsigned profile,unsigned k,Amount input,Amount fee){
    check(input>fee&&input<=MAX,"amount");
    const auto output=input-fee;
    const size_t kp=f.r+f.mask,ib=f.shared?f.r:kp,ob=kp+(f.shared?0:f.blind),u=ob+f.blind,rc=u+1,bc=u+2,m=u+3;
    check(!f.shared||f.mask>=f.blind,"shared subset");
    auto p=make_params(1,k,true);p.n=4;p.nB=2;p.m=m;p.m1=m+k+1;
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
    for(size_t row=0;row<2;++row)for(size_t j=kp;j<m;++j)pp.B[row*m+j]={};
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
    for(size_t row=0;row<2;++row){auto t=eval(pp.B,m,row,w);for(auto v:t)out.tag.push_back(uint16_t(v));}
    for(auto& a:w)for(auto c:a){auto x=centered(c);check(x>=-127&&x<=127,"short coefficient");out.sk.s.push_back(uint8_t(x<0?x+256:x));}
    out.message={'S','P','Q','-','S','W','E','E','P',1};u64(out.message,profile);u64(out.message,fee);pp_encode(out.message,outC);
    enable_hints_lab(pp);out.pp=std::move(pp);out.w=std::move(w);return out;
}
}
int main(int argc,char** argv){try{
    unsigned k=argc>1?unsigned(std::stoul(argv[1])):6,threads=argc>2?unsigned(std::stoul(argv[2])):4;
    uint64_t budget=argc>3?std::stoull(argv[3]):12;
    check(k<=6&&threads>=1&&threads<=64&&budget>=1&&budget<=1024,"args");
    const size_t n=size_t(64)<<(3*k),nd=4*D,idx=n/2+7;
    uint64_t bytes=uint64_t(n)*nd*2;check(bytes+bytes/8+(256ULL<<20)<=budget*(1ULL<<30),"RAM budget");
    set_fold_backend("auto");set_fold_threads(threads);Ring ring{nd,{}};ring.coeffs.resize(n*nd);
    uint64_t state=0x8a19c0e54471a21bULL;
    for(size_t i=0;i<n;++i){auto* c=ring.coeffs.data()+i*nd;c[0]=0;c[1]=uint16_t(i%P);c[2]=uint16_t(i/P);
        for(size_t j=3;j<3*D;++j)c[j]=uint16_t(mix(state)%P);}
    std::cout<<"profile,members,backend,threads,alphabet,recipient,mask,blind,shared,witness_polys,norm2_bound,group_sample,weighted,domain_bits_per_poly,proof_bytes,encoded_bytes,encoded_plus_tag_bytes,prove_ms,verify_ms,decode_ms,verified\n";
    for(unsigned id=0;id<std::size(profiles);++id){
        if(argc>4&&std::string(argv[4])!=profiles[id].id)continue;
        const auto& f=profiles[id];auto x=fixture(f,id,k,1000,10);
        // Require distinct owner key; all decoys have first coefficient 0.
        // If owner coefficient is 0 use a different decoy prefix for this profile.
        const uint16_t prefix=uint16_t((x.column[0]+1)%P);
        for(size_t i=0;i<n;++i)ring.coeffs[i*nd]=prefix;
        std::copy(x.column.begin(),x.column.end(),ring.coeffs.begin()+idx*nd);
        auto digest=ring_digest(ring);
        auto a=Clock::now();auto sig=sign(x.pp,ring,digest,idx,x.sk,x.message,seed(6000+id));auto b=Clock::now();
        check(sig.tag==x.tag,"tag");
        auto packed=pack_hinted_lab(x.pp.prm,sig.proof);auto c=Clock::now();auto unpacked=unpack_hinted_lab(x.pp.prm,packed);auto d=Clock::now();
        check(unpacked==sig.proof,"codec roundtrip");check(verify(x.pp,ring,digest,x.message,{sig.tag,unpacked}),"proof verification");auto e=Clock::now();
        auto changed=x.message;changed.back()^=1;check(!verify(x.pp,ring,digest,changed,sig),"message tamper");
        auto broken=sig;broken.proof.pop_back();check(!verify(x.pp,ring,digest,x.message,broken),"truncated proof");
        if(k==0){
            broken=sig;broken.tag[0]=(broken.tag[0]+1)%P;check(!verify(x.pp,ring,digest,x.message,broken),"tag tamper");
            if(f.alphabet){
                auto bad=x.sk;bad.s[0]=0;bool rejected=false;try{(void)sign(x.pp,ring,digest,idx,bad,x.message,seed(7000+id));}catch(const std::invalid_argument&){rejected=true;}check(rejected,"wrong norm accepted by honest prover");
            }
            // Endpoint arithmetic: a 1-unit output, max supply input, zero fee.
            (void)fixture(f,id,0,1,0);(void)fixture(f,id,0,MAX,MAX-1);(void)fixture(f,id,0,MAX,0);
        }
        std::cout<<f.id<<","<<n<<","<<get_fold_backend()<<","<<threads<<","<<f.alphabet<<","<<f.r<<","<<f.mask<<","<<f.blind<<","<<f.shared<<","<<x.pp.prm.m<<","<<(x.pp.prm.witness_norm2_lab?x.pp.prm.witness_norm2_lab:x.pp.prm.m*D+k+1)<<","<<f.group<<","<<f.weighted<<","<<x.domain<<","<<sig.proof.size()<<","<<packed.size()<<","<<packed.size()+2*sig.tag.size()<<","<<ms(a,b)<<","<<ms(d,e)<<","<<ms(c,d)<<",1"<<std::endl;
    }
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<std::endl;return 1;}}
