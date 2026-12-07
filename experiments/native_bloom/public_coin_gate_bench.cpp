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
// Domain-separated public-coin input; fixed canonical little-endian coefficients.
Poly public_input(std::span<const uint16_t> coin){
    check(coin.size()==3*D,"coin width");Bytes b={'S','P','Q','-','P','U','B','L','I','C','-','I','N','P','U','T',1};
    for(auto x:coin){check(x<P,"noncanonical coin");b.push_back(uint8_t(x));b.push_back(uint8_t(x>>8));}
    Shake128 h(b);return randomp(h);
}
struct Fixture {PublicParams pp;SecretKey sk;PolyVec w;Bytes message;std::vector<uint16_t> tag,column;Bytes rounded;PolyVec states;double domain;};
Fixture fixture(const Profile& f,unsigned profile,unsigned k,Amount input,Amount fee,unsigned round_bits,bool flip_unused=false){
    check(input>fee&&input<=MAX,"amount");
    const auto output=input-fee;
    const size_t kp=f.r+f.mask,ib=f.shared?f.r:kp,ob=kp+(f.shared?0:f.blind),u=ob+f.blind,rc=u+1,bc=u+2,base=u+3,m=base+2*round_bits;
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
    p.gate_states_lab=2;p.m2+=2;p.s2=1.2*140*std::sqrt(double(p.m2*D));
    auto pp=setup(p,seed(100+profile));pp.experimental=true;
    // The ownership matrix is independent of the proof's width.
    Shake128 ownership(seed(6100+profile));
    for(size_t row=0;row<2;++row)for(size_t j=0;j<kp;++j)pp.A[row*m+j]=randomp(ownership);
    PolyVec w(m);
    sample(w,0,f.r,f.alphabet,seed(1000+profile),f.group);
    if(f.group&&f.shared){
        sample(w,f.r,f.blind,f.alphabet,seed(2000+profile),true);
        sample(w,f.r+f.blind,f.mask-f.blind,f.alphabet,seed(2500+profile),true);
    }else sample(w,f.r,f.mask,f.alphabet,seed(2000+profile),f.group);
    if(flip_unused)w[f.r+1][63]^=1;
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
    Bytes rounded;PolyVec states(2);
    std::vector<uint16_t> coin;coin.reserve(3*D);
    for(size_t row=0;row<3;++row)for(auto v:eval(pp.A,m,row,w))coin.push_back(uint16_t(v));
    states[0]=public_input(coin);
    // The 4th membership row is exactly the committed input state.
    pp.member_state_rows_lab.push_back({3,0});
    auto scalar=[](uint32_t v){Poly p{};p[0]=v;return p;};
    // A diagnostic ring key formed from all recipient secret polynomials.
    // This is NOT a proven PRF key distribution, nor a security reduction.
    BranchGateLab bind;bind.selector=0;
    Shake128 keymat(seed(9901));
    for(size_t j=0;j<f.r;++j){
        auto a=randomp(keymat);bind.left.emplace_back(j,a);
        states[1]=poly_add(states[1],poly_mul(a,w[j]));
    }
    for(auto& v:states[1])v%=P;
    bind.out.emplace_back(m+1,scalar(1));pp.branch_gates_lab.push_back(std::move(bind));
    // One native quadratic gate: hidden input times hidden key, followed by
    // exact floor rounding. No secret input bits or sequential PRF states.
    BranchGateLab gate;gate.selector=m+1;gate.delta.emplace_back(m,scalar(1));
    const unsigned bucket=1u<<round_bits;
    const size_t rem=base,slack=base+round_bits;
    auto v=poly_mul(states[0],states[1]);for(auto& x:v)x%=P;
    for(unsigned bit=0;bit<round_bits;++bit)gate.out.emplace_back(rem+bit,scalar(1u<<bit));
    for(size_t c=0;c<D;++c){
        const unsigned y=v[c]/bucket,r=v[c]%bucket;
        const unsigned top=std::min<unsigned>(bucket-1,P-1-y*bucket);
        check(r<=top,"rounding remainder");gate.public_value[c]=y*bucket;
        rounded.push_back(uint8_t(y));if(round_bits<8)rounded.push_back(uint8_t(y>>8));
        LinearConstraint e;e.rhs=uint16_t(top);
        for(unsigned bit=0;bit<round_bits;++bit){
            w[rem+bit][c]=(r>>bit)&1;w[slack+bit][c]=((top-r)>>bit)&1;
            term(e,rem+bit,c,1u<<bit);term(e,slack+bit,c,1u<<bit);
        }
        pp.extra.push_back(std::move(e));
    }
    pp.branch_gates_lab.push_back(std::move(gate));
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
        for(size_t j=0;j<D;++j)out.column[row*D+j]=uint16_t(row==3?states[0][j]:v[j]);
    }
    out.rounded=std::move(rounded);out.states=std::move(states);
    for(auto& a:w)for(auto c:a){auto x=centered(c);check(x>=-127&&x<=127,"short coefficient");out.sk.s.push_back(uint8_t(x<0?x+256:x));}
    out.message={'S','P','Q','-','S','W','E','E','P',1};u64(out.message,profile);u64(out.message,fee);pp_encode(out.message,outC);
    out.message.insert(out.message.end(),out.rounded.begin(),out.rounded.end());
    enable_hints_lab(pp);out.pp=std::move(pp);out.w=std::move(w);return out;
}
}

// Reference ring builder authenticates the input row from the whole coin.
// Never treat unvalidated caller-supplied augmented ring rows as canonical.
void augment(uint16_t* c){
    const auto h=public_input(std::span<const uint16_t>(c,3*D));
    for(size_t j=0;j<D;++j)c[3*D+j]=uint16_t(h[j]);
}
bool canonical(const uint16_t* c){
    const auto h=public_input(std::span<const uint16_t>(c,3*D));
    for(size_t j=0;j<D;++j)if(c[3*D+j]!=h[j])return false;
    return true;
}
// Deterministic laboratory fixtures only. No user keys, chain access or
// externally supplied wallet material. Vary the amount to obtain distinct,
// canonical public coins while preserving the same recipient key.
int export_security_fixtures(){
    const Profile f{"binary-reference",0,16,40,24,false,false,false};
    auto emit=[](const auto& v){std::cout<<"[";bool first=true;for(auto x:v){if(!first)std::cout<<",";first=false;std::cout<<uint64_t(x);}std::cout<<"]";};
    std::cout<<"{\"degree\":"<<D<<",\"modulus\":"<<P<<",\"profiles\":[";
    bool first=true;
    for(unsigned rb:{4u,8u,12u}){
        if(!first)std::cout<<",";first=false;
        auto ref=fixture(f,0,0,1000,10,rb);
        std::cout<<"{\"round_bits\":"<<rb<<",\"expected_lab_key\":";emit(ref.states[1]);
        std::cout<<",\"samples\":[";
        for(unsigned j=0;j<16;++j){
            auto x=fixture(f,0,0,1000+137*j,10,rb,(j%2)==1);
            check(x.states[1]==ref.states[1],"recipient key changed");
            check(canonical(x.column.data()),"noncanonical fixture");
            if(j)std::cout<<",";
            std::cout<<"{\"input\":";emit(x.states[0]);
            std::vector<uint16_t> y;
            for(size_t i=0;i<x.rounded.size();i+=(rb<8?2:1))
                y.push_back(uint16_t(x.rounded[i])|(rb<8?uint16_t(x.rounded[i+1])<<8:0));
            check(y.size()==D,"rounded size");
            std::cout<<",\"rounded\":";emit(y);std::cout<<"}";
        }
        std::cout<<"]}";
    }
    std::cout<<"]}\n";return 0;
}
int main(int argc,char** argv){try{
    if(argc==2&&std::string(argv[1])=="--security-fixtures")return export_security_fixtures();
    unsigned k=argc>1?unsigned(std::stoul(argv[1])):0,threads=argc>2?unsigned(std::stoul(argv[2])):1;
    uint64_t budget=argc>3?std::stoull(argv[3]):1;
    check(k<=6&&threads>=1&&threads<=64&&budget>=1&&budget<=1024,"arguments");
    const size_t n=size_t(64)<<(3*k),nd=4*D,idx=n/2+7;
    uint64_t bytes=uint64_t(n)*nd*2;check(bytes+bytes/8+(256ULL<<20)<=budget*(1ULL<<30),"memory budget");
    set_fold_backend("auto");set_fold_threads(threads);Ring ring{nd,{}};ring.coeffs.resize(n*nd);
    uint64_t state=0x8a19c0e54471a21bULL;
    const Profile f{"binary-reference",0,16,40,24,false,false,false};
    auto first=fixture(f,0,k,1000,10,8);auto start=Clock::now();
    const uint16_t prefix=uint16_t((first.column[0]+1)%P);
    for(size_t i=0;i<n;++i){auto* c=ring.coeffs.data()+i*nd;c[0]=prefix;c[1]=uint16_t(i%P);c[2]=uint16_t(i/P);
        for(size_t j=3;j<3*D;++j)c[j]=uint16_t(mix(state)%P);augment(c);}
    std::copy(first.column.begin(),first.column.end(),ring.coeffs.begin()+idx*nd);
    check(canonical(ring.coeffs.data()+idx*nd),"owner input");
    auto built=Clock::now();auto digest=ring_digest(ring);auto digested=Clock::now();
    std::cout<<"members,backend,threads,round_bits,witness_polys,randomness_rank,proof_bytes,encoded_bytes,output_bytes,total_bytes,prove_ms,verify_ms,decode_ms,ring_build_ms,digest_ms,verified\n";
    for(unsigned rb:{4u,8u,12u}){
        auto x=fixture(f,0,k,1000,10,rb);
        check(x.column==first.column,"identical coin across rounding widths");
        check(x.states[0]==first.states[0]&&x.states[1]==first.states[1],"identical input and secret key");
        auto a=Clock::now();auto sig=sign(x.pp,ring,digest,idx,x.sk,x.message,seed(6300+rb),nullptr,&x.states);auto b=Clock::now();
        check(sig.tag.empty(),"unexpected public linear tag");
        auto packed=pack_hinted_lab(x.pp.prm,sig.proof);auto c=Clock::now();auto unpacked=unpack_hinted_lab(x.pp.prm,packed);auto d=Clock::now();
        check(unpacked==sig.proof&&verify(x.pp,ring,digest,x.message,{sig.tag,unpacked}),"valid coin-bound proof");auto e=Clock::now();
        auto other=fixture(f,0,0,1000,10,rb,true);
        check(other.column!=x.column&&other.states[0]!=x.states[0]&&other.rounded!=x.rounded,"different coin fixture");
        auto retry=fixture(f,0,0,1000,10,rb);
        check(retry.rounded==x.rounded,"deterministic rounded result");
        auto bad=x.pp;bad.branch_gates_lab.back().public_value[0]=(bad.branch_gates_lab.back().public_value[0]+(1u<<rb))%P;
        check(!verify(bad,ring,digest,x.message,sig),"altered rounded output");
        bad=x.pp;bad.member_state_rows_lab[0].second=1;
        check(!verify(bad,ring,digest,x.message,sig),"altered membership state binding");
        auto changed=x.message;changed.back()^=1;check(!verify(x.pp,ring,digest,changed,sig),"changed message");
        auto broken=sig;broken.proof.pop_back();check(!verify(x.pp,ring,digest,x.message,broken),"truncation");
        if(k==0){
            for(unsigned j=0;j<2;++j){
                auto wrong=x.states;wrong[j][0]=(wrong[j][0]+1)%P;
                auto invalid=sign(x.pp,ring,digest,idx,x.sk,x.message,seed(7100+rb+j),nullptr,&wrong);
                check(!verify(x.pp,ring,digest,x.message,invalid),"invalid hidden state accepted");
            }
            auto wrong=x.sk;wrong.s[107*D]^=1;
            auto invalid=sign(x.pp,ring,digest,idx,wrong,x.message,seed(7300+rb),nullptr,&x.states);
            check(!verify(x.pp,ring,digest,x.message,invalid),"invalid rounding accepted");
            auto forged=x.column;std::fill(forged.begin()+3*D,forged.end(),0);
            check(!canonical(forged.data()),"noncanonical chosen input accepted");
        }
        std::cout<<n<<","<<get_fold_backend()<<","<<threads<<","<<rb<<","<<x.pp.prm.m<<","<<x.pp.prm.m2<<","<<sig.proof.size()<<","<<packed.size()<<","<<x.rounded.size()<<","<<packed.size()+x.rounded.size()<<","<<ms(a,b)<<","<<ms(d,e)<<","<<ms(c,d)<<","<<ms(start,built)<<","<<ms(built,digested)<<",1"<<std::endl;
    }
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
