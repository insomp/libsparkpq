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
PolyVec public_input(std::span<const uint16_t> coin,unsigned rank){
    check(coin.size()==3*D&&(rank==1||rank==8||rank==12||rank==16),"coin/rank");
    Bytes b={'S','P','Q','-','M','O','D','U','L','E','-','I','N','P','U','T',1,uint8_t(rank)};
    for(auto x:coin){check(x<P,"noncanonical coin");b.push_back(uint8_t(x));b.push_back(uint8_t(x>>8));}
    Shake128 h(b);PolyVec out(rank);for(auto& a:out)a=randomp(h);return out;
}
struct Fixture {PublicParams pp;SecretKey sk;PolyVec w;Bytes message;std::vector<uint16_t> tag,column;Bytes rounded;PolyVec states,keys;double domain;};
Fixture fixture(const Profile& f,unsigned profile,unsigned k,Amount input,Amount fee,unsigned round_bits,unsigned rank,bool flip_unused=false){
    check(input>fee&&input<=MAX,"amount");
    const auto output=input-fee;
    const size_t kp=f.r+f.mask,ib=f.shared?f.r:kp,ob=kp+(f.shared?0:f.blind),u=ob+f.blind,rc=u+1,bc=u+2,base=u+3,m=base+2*round_bits;
    check(!f.shared||f.mask>=f.blind,"shared subset");
    auto p=make_params(1,k,true);p.n=3+rank;p.nB=0;p.m=m;p.m1=m+k+1;
    const uint64_t norm=f.alphabet?(u*square(f.alphabet)+3*D+k+1):(m*D+k+1);
    p.witness_norm2_lab=f.alphabet?norm:0;
    p.s1=1.2*140*std::sqrt(double(norm));p.s3=std::sqrt(337.0)*std::sqrt(double(norm+1));
    if(f.weighted){
        p.response_weights_lab.assign(p.m1,1);
        for(size_t j=0;j<u;++j)p.response_weights_lab[j]=square(f.alphabet);
        for(size_t j=u;j<m;++j)p.response_weights_lab[j]=D;
    }
    p.gate_states_lab=rank;p.m2+=rank;p.s2=1.2*140*std::sqrt(double(p.m2*D));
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
    for(size_t row=0;row<p.n;++row)for(size_t j=0;j<m;++j)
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
    Bytes rounded;PolyVec keys(rank);
    std::vector<uint16_t> coin;coin.reserve(3*D);
    for(size_t row=0;row<3;++row)for(auto v:eval(pp.A,m,row,w))coin.push_back(uint16_t(v));
    auto states=public_input(coin,rank);
    auto scalar=[](uint32_t v){Poly p{};p[0]=v;return p;};
    // All derived keys share the same binary source witness.
    BranchGateLab gate;gate.selector=m;
    Shake128 keymat(seed(9901));Poly v{};
    for(unsigned j=0;j<rank;++j){
        pp.member_state_rows_lab.push_back({3+j,j});
        std::vector<std::pair<size_t,Poly>> terms;
        for(size_t l=0;l<f.r;++l){
            auto a=randomp(keymat);terms.emplace_back(l,a);
            keys[j]=poly_add(keys[j],poly_mul(a,w[l]));
        }
        for(auto& z:keys[j])z%=P;
        v=poly_add(v,poly_mul(states[j],keys[j]));
        if(j==0)gate.delta=std::move(terms);
        else gate.products_lab.emplace_back(m+j,std::move(terms));
    }
    for(auto& z:v)z%=P;
    const unsigned bucket=1u<<round_bits;
    const size_t rem=base,slack=base+round_bits;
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
    out.column.resize(p.n*D);
    for(size_t row=0;row<p.n;++row){
        auto v=eval(pp.A,m,row,w);
        if(row==2)check(v==inC,"input commitment");
        if(row<2){
            auto r=w,t=w;for(size_t j=0;j<m;++j){if(j>=f.r)r[j]={};if(j<f.r)t[j]={};}
            auto x=poly_add(eval(pp.A,m,row,r),eval(pp.A,m,row,t));for(auto& z:x)z%=P;check(x==v,"offline split key");
        }
        for(size_t j=0;j<D;++j)out.column[row*D+j]=uint16_t(row>=3?states[row-3][j]:v[j]);
    }
    out.rounded=std::move(rounded);out.states=std::move(states);out.keys=std::move(keys);
    for(auto& a:w)for(auto c:a){auto x=centered(c);check(x>=-127&&x<=127,"short coefficient");out.sk.s.push_back(uint8_t(x<0?x+256:x));}
    out.message={'S','P','Q','-','S','W','E','E','P',1};u64(out.message,profile);u64(out.message,rank);u64(out.message,round_bits);u64(out.message,fee);pp_encode(out.message,outC);
    out.message.insert(out.message.end(),out.rounded.begin(),out.rounded.end());
    enable_hints_lab(pp);out.pp=std::move(pp);out.w=std::move(w);return out;
}
}


void augment(uint16_t* c,unsigned rank){
    const auto h=public_input(std::span<const uint16_t>(c,3*D),rank);
    for(size_t j=0;j<rank;++j)for(size_t z=0;z<D;++z)c[(3+j)*D+z]=uint16_t(h[j][z]);
}
bool canonical(const uint16_t* c,unsigned rank){
    const auto h=public_input(std::span<const uint16_t>(c,3*D),rank);
    for(size_t j=0;j<rank;++j)for(size_t z=0;z<D;++z)if(c[(3+j)*D+z]!=h[j][z])return false;
    return true;
}
void expand_coin(std::span<const uint16_t> base,std::span<uint16_t> out){
    check(base.size()==3*D&&out.size()%D==0&&out.size()>=4*D,"implicit shape");
    std::copy(base.begin(),base.end(),out.begin());
    augment(out.data(),unsigned(out.size()/D-3));
}
Ring materialize(const Ring& ring){
    Ring out{ring.nd,{}};out.coeffs.resize(ring.size()*ring.nd);
    for(size_t i=0;i<ring.size();++i)ring.column_lab(i,std::span<uint16_t>(out.coeffs.data()+i*ring.nd,ring.nd));
    return out;
}
int main(int argc,char** argv){try{
    unsigned k=argc>1?unsigned(std::stoul(argv[1])):0,threads=argc>2?unsigned(std::stoul(argv[2])):1;
    uint64_t budget=argc>3?std::stoull(argv[3]):1;
    unsigned filter=argc>4?unsigned(std::stoul(argv[4])):0;
    check(k<=6&&threads>=1&&threads<=64&&budget>=1&&budget<=1024,"arguments");
    check(filter==0||filter==1||filter==8||filter==12||filter==16,"rank filter");
    const size_t n=size_t(64)<<(3*k),idx=n/2+7;
    const Profile f{"binary-reference",0,16,40,24,false,false,false};
    set_fold_backend("auto");set_fold_threads(threads);
    std::cout<<"members,rank,backend,threads,round_bits,nominal_key_coefficients,source_secret_bits,stored_ring_bytes,logical_ring_bytes,witness_polys,randomness_rank,proof_bytes,encoded_bytes,output_bytes,total_bytes,prove_ms,verify_ms,decode_ms,ring_build_ms,digest_ms,verified\n";
    for(unsigned rank:{1u,8u,12u,16u}){
        if(filter&&filter!=rank)continue;
        if(k>0&&!filter&&rank==1)continue;
        const size_t nd=(3+rank)*D;
        const size_t stored=3*D;
        const uint64_t bytes=uint64_t(n)*stored*2,logical=uint64_t(n)*nd*2;
        check(bytes+uint64_t(n)*D*2/8+(768ULL<<20)<=budget*(1ULL<<30),"memory budget");
        Ring ring{nd,{}};ring.stored_nd_lab=stored;ring.expand_lab=expand_coin;ring.coeffs.resize(n*stored);
        uint64_t state=0x8a19c0e54471a21bULL;
        auto first=fixture(f,0,k,1000,10,8,rank);auto start=Clock::now();
        const uint16_t prefix=uint16_t((first.column[0]+1)%P);
        for(size_t i=0;i<n;++i){
            auto* c=ring.coeffs.data()+i*stored;c[0]=prefix;c[1]=uint16_t(i%P);c[2]=uint16_t(i/P);
            for(size_t j=3;j<stored;++j)c[j]=uint16_t(mix(state)%P);
        }
        std::copy_n(first.column.begin(),stored,ring.coeffs.begin()+idx*stored);
        std::vector<uint16_t> owner(nd);ring.column_lab(idx,owner);
        check(owner==first.column&&canonical(owner.data(),rank),"owner input");
        auto built=Clock::now();auto digest=ring_digest(ring);auto digested=Clock::now();
        Ring explicit_ring;
        if(k<=1){
            explicit_ring=materialize(ring);
            check(ring_digest(explicit_ring)==digest,"expanded digest equivalence");
            auto changed=ring;changed.coeffs[0]=(changed.coeffs[0]+1)%P;
            check(ring_digest(changed)!=digest,"changed base digest");
            Shake128 phi_rng(seed(8090+rank));std::vector<uint16_t> phi(8*nd);
            for(auto& v:phi)v=uint16_t(phi_rng.uniform_mod(P));
            check(fold_ring_lab(phi,8,ring)==fold(phi,8,explicit_ring.coeffs,nd),"ordinary fold equivalence");
            check(fold_step_ring_lab(phi,ring)==fold_step(phi,explicit_ring.coeffs,nd),"first recursive fold equivalence");
        }
        for(unsigned rb:{8u,12u}){
            if(k>0&&rb!=8)continue;
            auto x=fixture(f,0,k,1000,10,rb,rank);
            check(x.column==first.column&&x.states==first.states&&x.keys==first.keys,"identical coin and keys across rounding widths");
            auto a=Clock::now();auto sig=sign(x.pp,ring,digest,idx,x.sk,x.message,seed(6300+rb+rank),nullptr,&x.states);auto b=Clock::now();
            check(sig.tag.empty(),"unexpected linear tag");
            auto packed=pack_hinted_lab(x.pp.prm,sig.proof);auto c=Clock::now();auto unpacked=unpack_hinted_lab(x.pp.prm,packed);auto d=Clock::now();
            check(unpacked==sig.proof&&verify(x.pp,ring,digest,x.message,{sig.tag,unpacked}),"valid module proof");auto e=Clock::now();
            if(k<=1){
                auto reference=sign(x.pp,explicit_ring,digest,idx,x.sk,x.message,seed(6300+rb+rank),nullptr,&x.states);
                check(reference.proof==sig.proof&&reference.tag==sig.tag,"byte-identical proof");
                check(verify(x.pp,explicit_ring,digest,x.message,sig),"explicit verifier");
                check(verify(x.pp,ring,digest,x.message,reference),"implicit verifier");
            }
            if(k==0){
                auto retry=fixture(f,0,k,1000,10,rb,rank);
                auto other=fixture(f,0,k,1137,10,rb,rank,true);
                check(retry.rounded==x.rounded&&other.rounded!=x.rounded&&other.keys==x.keys,"determinism/distinct fixture");
                auto bad=x.pp;bad.branch_gates_lab.back().public_value[0]=(bad.branch_gates_lab.back().public_value[0]+(1u<<rb))%P;
                check(!verify(bad,ring,digest,x.message,sig),"altered output");
                if(rank>1){
                    bad=x.pp;bad.branch_gates_lab.back().products_lab.back().second[0].second[0]^=1;
                    check(!verify(bad,ring,digest,x.message,sig),"altered product matrix");
                    bad=x.pp;bad.member_state_rows_lab.back().second=0;
                    check(!verify(bad,ring,digest,x.message,sig),"altered membership binding");
                }
                for(unsigned j:{0u,rank-1}){
                    auto wrong=x.states;wrong[j][0]=(wrong[j][0]+1)%P;
                    auto invalid=sign(x.pp,ring,digest,idx,x.sk,x.message,seed(7400+rb+j),nullptr,&wrong);
                    check(!verify(x.pp,ring,digest,x.message,invalid),"invalid input accepted");
                }
                auto wrong=x.sk;wrong.s[107*D]^=1;
                auto invalid=sign(x.pp,ring,digest,idx,wrong,x.message,seed(7600+rb),nullptr,&x.states);
                check(!verify(x.pp,ring,digest,x.message,invalid),"invalid remainder accepted");
                auto forged=x.column;std::fill(forged.end()-D,forged.end(),0);
                check(!canonical(forged.data(),rank),"unauthenticated input");
            }
            auto broken=sig;broken.proof.pop_back();check(!verify(x.pp,ring,digest,x.message,broken),"truncated proof");
            std::cout<<n<<","<<rank<<","<<get_fold_backend()<<","<<threads<<","<<rb<<","<<rank*D<<","<<f.r*D<<","<<bytes<<","<<logical<<","<<x.pp.prm.m<<","<<x.pp.prm.m2<<","<<sig.proof.size()<<","<<packed.size()<<","<<x.rounded.size()<<","<<packed.size()+x.rounded.size()<<","<<ms(a,b)<<","<<ms(d,e)<<","<<ms(c,d)<<","<<ms(start,built)<<","<<ms(built,digested)<<",1"<<std::endl;
        }
    }
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
