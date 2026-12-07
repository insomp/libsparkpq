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
#include <cerrno>
#include <cstring>
#include <limits>
#include <filesystem>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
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

// Fresh ephemeral file, generated locally from the canonical public coins.
// No path provided by an untrusted proof, no persistent cache reuse.
class Cache {
    int fd_=-1;void* ptr_=MAP_FAILED;size_t bytes_=0;
    void cleanup() noexcept{
        if(ptr_!=MAP_FAILED){munmap(ptr_,bytes_);ptr_=MAP_FAILED;}
        if(fd_>=0){close(fd_);fd_=-1;}
    }
public:
    Cache(const std::string& dir,size_t words):bytes_(words*sizeof(uint16_t)){
        check(words&&words<=std::numeric_limits<size_t>::max()/2,"cache size");
        check(bytes_<=size_t(std::numeric_limits<off_t>::max()),"file size");
        struct statvfs fs{};check(statvfs(dir.c_str(),&fs)==0,"statvfs");
        const uint64_t free=uint64_t(fs.f_bavail)*fs.f_frsize;
        check(free>=bytes_+(1ULL<<30),"disk budget");
        try{
            std::string name=dir+"/sparkpq-expanded-XXXXXX";
            fd_=mkstemp(name.data());check(fd_>=0,"mkstemp");
            check(unlink(name.c_str())==0,"unlink ephemeral cache");
            const int e=posix_fallocate(fd_,0,off_t(bytes_));
            if(e)throw std::runtime_error(std::string("cache preallocation: ")+std::strerror(e));
            ptr_=mmap(nullptr,bytes_,PROT_READ|PROT_WRITE,MAP_SHARED,fd_,0);
            check(ptr_!=MAP_FAILED,"mmap");
        }catch(...){cleanup();throw;}
    }
    Cache(const Cache&)=delete;Cache& operator=(const Cache&)=delete;
    ~Cache(){cleanup();}
    std::span<uint16_t> writable(){return {static_cast<uint16_t*>(ptr_),bytes_/2};}
    std::span<const uint16_t> view()const{return {static_cast<const uint16_t*>(ptr_),bytes_/2};}
    void seal(){
        check(msync(ptr_,bytes_,MS_SYNC)==0,"cache msync");
        check(mprotect(ptr_,bytes_,PROT_READ)==0,"cache read-only");
    }
    bool request_cold()const{
        // Advisory only: kernel/device caching may retain data. The file
        // is clean after seal; no dirty content may be discarded.
        const int a=madvise(ptr_,bytes_,MADV_DONTNEED);
        const int b=posix_fadvise(fd_,0,off_t(bytes_),POSIX_FADV_DONTNEED);
        return a==0&&b==0;
    }
};
struct Usage {
    long major,minor,rss;
    static Usage get(){rusage u{};check(getrusage(RUSAGE_SELF,&u)==0,"rusage");return {u.ru_majflt,u.ru_minflt,u.ru_maxrss};}
};
int main(int argc,char** argv){try{
    unsigned k=argc>1?unsigned(std::stoul(argv[1])):0;
    unsigned threads=argc>2?unsigned(std::stoul(argv[2])):1;
    unsigned rank=argc>3?unsigned(std::stoul(argv[3])):8;
    std::string dir=argc>4?argv[4]:".";
    check(k<=6&&threads>=1&&threads<=64,"arguments");
    check(rank==1||rank==8||rank==12||rank==16,"rank");
    const size_t n=size_t(64)<<(3*k),idx=n/2+7,nd=(3+rank)*D,stored=3*D;
    const Profile f{"binary-reference",0,16,40,24,false,false,false};
    set_fold_backend("auto");set_fold_threads(threads);
    auto x=fixture(f,0,k,1000,10,8,rank);
    const auto start=Clock::now();
    Cache cache(dir,n*nd);
    const auto allocated=Clock::now();
    Ring base{nd,{}};
    if(k<=1){base.stored_nd_lab=stored;base.expand_lab=expand_coin;base.coeffs.resize(n*stored);}
    uint64_t state=0x8a19c0e54471a21bULL;
    const uint16_t prefix=uint16_t((x.column[0]+1)%P);
    auto words=cache.writable();
    for(size_t i=0;i<n;++i){
        auto c=words.subspan(i*nd,nd);
        c[0]=prefix;c[1]=uint16_t(i%P);c[2]=uint16_t(i/P);
        for(size_t j=3;j<stored;++j)c[j]=uint16_t(mix(state)%P);
        if(i==idx)std::copy_n(x.column.begin(),stored,c.begin());
        if(k<=1)std::copy_n(c.begin(),stored,base.coeffs.begin()+i*stored);
        augment(c.data(),rank);
    }
    check(std::equal(x.column.begin(),x.column.end(),words.begin()+idx*nd),"owner column");
    const auto expanded=Clock::now();cache.seal();const auto sealed=Clock::now();
    // After this point only const access to the expanded mapping.
    Ring mapped{nd,{}};mapped.mapped_lab=cache.view();check(mapped.size()==n,"mapped size");
    auto digest=ring_digest(mapped);const auto digested=Clock::now();
    if(k<=1){
        auto ref=materialize(base);
        check(ring_digest(ref)==digest&&ring_digest(base)==digest,"digest equivalence");
        Shake128 rng(seed(8100+rank));std::vector<uint16_t> phi(8*nd);
        for(auto& v:phi)v=uint16_t(rng.uniform_mod(P));
        check(fold_ring_lab(phi,8,mapped)==fold(phi,8,ref.coeffs,nd),"ordinary fold equivalence");
        check(fold_step_ring_lab(phi,mapped)==fold_step(phi,ref.coeffs,nd),"recursive fold equivalence");
        set_fold_backend("reference");
        check(fold_step_ring_lab(phi,mapped)==fold_step(phi,ref.coeffs,nd),"reference fold equivalence");
        set_fold_backend("auto");
        auto changed=base;changed.coeffs[0]=(changed.coeffs[0]+1)%P;
        check(ring_digest(changed)!=digest,"changed base digest");
    }
    const bool evicted_before_sign=cache.request_cold();
    SignStats stats{};reset_fold_profile();auto a=Clock::now();
    auto sig=sign(x.pp,mapped,digest,idx,x.sk,x.message,seed(6308+rank),&stats,&x.states);
    auto b=Clock::now();const auto prove_fold=fold_profile_ns();
    auto packed=pack_hinted_lab(x.pp.prm,sig.proof);
    auto unpacked=unpack_hinted_lab(x.pp.prm,packed);
    check(sig.tag.empty()&&unpacked==sig.proof,"proof encoding");
    if(k<=1){
        auto ref=materialize(base);
        auto expected=sign(x.pp,ref,digest,idx,x.sk,x.message,seed(6308+rank),nullptr,&x.states);
        check(expected.proof==sig.proof&&expected.tag==sig.tag,"byte-identical proof");
        check(verify(x.pp,base,digest,x.message,sig),"implicit cross verification");
        check(verify(x.pp,mapped,digest,x.message,expected),"mapped cross verification");
        auto wrong=x.states;wrong.back()[0]=(wrong.back()[0]+1)%P;
        auto invalid=sign(x.pp,mapped,digest,idx,x.sk,x.message,seed(7810+rank),nullptr,&wrong);
        check(!verify(x.pp,mapped,digest,x.message,invalid),"invalid hidden state accepted");
        auto bad=sig;bad.proof.pop_back();check(!verify(x.pp,mapped,digest,x.message,bad),"truncated proof accepted");
    }
    const bool evicted_before_verify=cache.request_cold();
    auto u0=Usage::get();reset_fold_profile();auto c=Clock::now();
    check(verify(x.pp,mapped,digest,x.message,sig),"cold-requested verification");
    auto e=Clock::now();const auto cold_fold=fold_profile_ns();auto u1=Usage::get();
    reset_fold_profile();auto g=Clock::now();
    check(verify(x.pp,mapped,digest,x.message,sig),"repeated verification");
    auto h=Clock::now();const auto repeat_fold=fold_profile_ns();auto u2=Usage::get();
    std::cout<<"members,rank,backend,threads,file_bytes,total_payload_bytes,allocate_ms,expand_ms,flush_ms,digest_ms,prove_ms,prove_attempts,prove_fold_ms,cold_verify_ms,cold_fold_ms,repeat_verify_ms,repeat_fold_ms,cold_major_faults,repeat_major_faults,peak_rss_kib,cold_sign_advice_ok,cold_verify_advice_ok,verified\n";
    std::cout<<n<<","<<rank<<","<<get_fold_backend()<<","<<threads<<","<<words.size()*2<<","<<packed.size()+x.rounded.size()<<","<<ms(start,allocated)<<","<<ms(allocated,expanded)<<","<<ms(expanded,sealed)<<","<<ms(sealed,digested)<<","<<ms(a,b)<<","<<stats.attempts<<","<<prove_fold/1e6<<","<<ms(c,e)<<","<<cold_fold/1e6<<","<<ms(g,h)<<","<<repeat_fold/1e6<<","<<u1.major-u0.major<<","<<u2.major-u1.major<<","<<u2.rss<<","<<evicted_before_sign<<","<<evicted_before_verify<<",1"<<std::endl;
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
