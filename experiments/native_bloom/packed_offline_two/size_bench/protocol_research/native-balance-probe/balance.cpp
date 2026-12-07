// Standalone four-commitment balance argument. No wallet or ledger state.
#include <bloom/lrs.h>
#include <bloom/shake.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/random.h>

namespace {
using namespace bloom;
namespace fs = std::filesystem;
using Bytes = std::vector<uint8_t>;
using Amounts = std::array<uint64_t,4>;
using Clock = std::chrono::steady_clock;
constexpr size_t blinds=24, stride=1+blinds, carry_poly=4*stride, width=carry_poly+1;
constexpr size_t statement_bytes=4+8+4*D*2;
constexpr size_t proof_cap=131072;
struct Public { uint64_t fee; std::array<Poly,4> commitments; };

void require(bool b,const char* why) { if(!b)throw std::runtime_error(why); }
double elapsed(Clock::time_point a,Clock::time_point b) {
    return std::chrono::duration<double,std::milli>(b-a).count();
}
Seed fresh() {
    Seed s{};
    size_t pos=0;
    while(pos<s.size()){
        const auto n=getrandom(s.data()+pos,s.size()-pos,0);
        if(n<0 && errno==EINTR)continue;
        require(n>0,"OS randomness");pos+=size_t(n);
    }
    return s;
}
Seed domain(const std::string& label){
    Seed s{};const Bytes data(label.begin(),label.end());Shake128(data).squeeze(s);return s;
}
Bytes encode(const Public& s){
    Bytes b{'R','B','2',1};
    for(unsigned i=0;i<8;++i)b.push_back(uint8_t(s.fee>>(8*i)));
    for(const auto& C:s.commitments)for(auto c:C){
        require(c<P,"field encoding");b.push_back(uint8_t(c));b.push_back(uint8_t(c>>8));
    }
    return b;
}
Public decode(const Bytes& b){
    require(b.size()==statement_bytes && std::equal(b.begin(),b.begin()+4,Bytes{'R','B','2',1}.begin()),"statement header");
    Public s{};for(unsigned i=0;i<8;++i)s.fee|=uint64_t(b[4+i])<<(8*i);
    size_t pos=12;
    for(auto& C:s.commitments)for(auto& c:C){ c=b[pos]+256u*b[pos+1];pos+=2;require(c<P,"noncanonical commitment"); }
    return s;
}
Bytes read(const fs::path& f,size_t cap){
    const auto size=fs::file_size(f);require(size && size<=cap,"file size");
    Bytes b(size);std::ifstream in(f,std::ios::binary);in.read(reinterpret_cast<char*>(b.data()),b.size());require(bool(in),"read");return b;
}
void write(const fs::path& f,const Bytes& b){
    std::ofstream out(f,std::ios::binary);out.write(reinterpret_cast<const char*>(b.data()),b.size());require(bool(out),"write");
}
uint16_t field(int64_t a){a%=int64_t(P);return uint16_t(a<0?a+P:a);}
int digit(uint64_t n,size_t k){return int((n>>(8*k))&255u);}
void add(LinearConstraint& e,size_t col,int coeff){e.terms.emplace_back(col,field(coeff));}

PublicParams params(uint64_t fee){
    auto p=make_params(1,0,true);p.n=4;p.nB=0;p.m=width;p.m1=width+1;
    p.s1=1.2*140*std::sqrt(double(width*D+1));p.s3=std::sqrt(337.*(width*D+2));
    auto pp=setup(p,domain("SparkPQ/research/radix256/2x2/parameter/v1"));pp.experimental=true;
    Shake128 matrix(domain("SparkPQ/research/radix256/2x2/value-matrix/v1"));
    PolyVec generators(stride);for(auto& g:generators)for(auto& x:g)x=matrix.uniform_mod(P);
    // Each row commits to one value's 64 bits and its own 24-polynomial opening.
    pp.A.assign(4*width,Poly{});
    for(size_t i=0;i<4;++i)for(size_t j=0;j<stride;++j)pp.A[i*width+i*stride+j]=generators[j];
    pp.Ah=to_ntt(pp.A);
    for(unsigned limb=0;limb<8;++limb){
        LinearConstraint row;
        for(size_t i=0;i<4;++i)for(unsigned bit=0;bit<8;++bit)
            add(row,i*stride*D+8*limb+bit,(i<2?1:-1)*(1<<bit));
        // Interior c = encoded - 4, with three bits per carry.
        for(unsigned bit=0;bit<3;++bit){
            if(limb>0)add(row,carry_poly*D+3*(limb-1)+bit,1<<bit);
            if(limb<7)add(row,carry_poly*D+3*limb+bit,-256*(1<<bit));
        }
        row.rhs=field(digit(fee,limb)+(limb>0?4:0)-(limb<7?1024:0));
        pp.extra.push_back(std::move(row));
    }
    // The remaining 43 binary padding coefficients are unused.
    enable_hints_lab(pp);return pp;
}
Ring repeated_column(const Public& s){
    Ring r{4*D,{}};r.coeffs.reserve(D*4*D);
    for(unsigned i=0;i<D;++i)for(const auto& C:s.commitments)for(auto x:C)r.coeffs.push_back(uint16_t(x));
    return r;
}
struct Trial { Public pub{}; SecretKey sk{}; int top_carry{}; };
Trial sample(const Amounts& v,uint64_t fee){
    Trial t;t.pub.fee=fee;t.sk.s.resize(width*D);
    const auto pp=params(fee);
    Shake128 rnd(fresh());
    for(size_t i=0;i<4;++i){
        Poly C{};
        for(size_t j=0;j<stride;++j){
            Poly w{};
            for(unsigned b=0;b<D;++b){
                w[b]=j?rnd.uniform_mod(2):uint32_t((v[i]>>b)&1u);
                t.sk.s[(i*stride+j)*D+b]=uint8_t(w[b]);
            }
            C=poly_add(C,poly_mul(pp.A[i*width+i*stride+j],w));
        }
        for(auto& x:C)x%=P;t.pub.commitments[i]=C;
    }
    int c=0;
    for(unsigned limb=0;limb<8;++limb){
        const int total=digit(v[0],limb)+digit(v[1],limb)-digit(v[2],limb)-digit(v[3],limb)-digit(fee,limb)+c;
        require(total%256==0,"fixture has nonintegral limb carry");c=total/256;
        require(c>=-4&&c<=3,"fixture carry range");
        if(limb<7)for(unsigned bit=0;bit<3;++bit)t.sk.s[carry_poly*D+3*limb+bit]=uint8_t(((c+4)>>bit)&1u);
    }
    t.top_carry=c;return t;
}
void prove(const fs::path& dir,const std::string& name,const Trial& t){
    const auto pub=encode(t.pub);
    const auto setup_start=Clock::now();
    auto pp=params(t.pub.fee);auto ring=repeated_column(t.pub);auto digest=ring_digest(ring);
    const auto signing_start=Clock::now();SignStats stats;
    auto sig=sign(pp,ring,digest,0,t.sk,pub,fresh(),&stats);
    require(sig.tag.empty(),"unexpected tag");auto wire=pack_hinted_lab(pp.prm,sig.proof);
    const auto end=Clock::now();
    write(dir/(name+".public"),pub);write(dir/(name+".proof"),wire);
    std::cout<<name<<","<<pub.size()<<","<<wire.size()<<","<<stats.attempts<<","
             <<elapsed(setup_start,signing_start)<<","<<elapsed(signing_start,end)<<"\n";
}
void generate(const fs::path& dir){
    require(fs::create_directory(dir),"choose fresh evidence directory");
    std::cout<<"case,public_B,proof_B,attempts,setup_ms,prove_pack_ms\n";
    Trial base=sample({0x100000000ULL,0x100ULL,0x100000010ULL,0xefULL},1);
    require(base.top_carry==0,"base exact balance");prove(dir,"valid",base);
    auto near=sample({UINT64_MAX,UINT64_MAX,UINT64_MAX,UINT64_MAX-1},1);
    require(near.top_carry==0,"65-bit sum");prove(dir,"valid_max",near);
    auto zero=sample({0,0,0,0},0);require(zero.top_carry==0,"zero");prove(dir,"valid_zero",zero);

    // Produce fresh native transcripts for invalid public/witness pairs. The
    // public checks must fail even after signing with independent coins.
    auto bad=base;bad.pub.fee+=P;prove(dir,"invalid_mod_p",bad);
    bad=base;bad.sk.s[carry_poly*D]^=1;prove(dir,"invalid_carry",bad);
    bad=base;bad.sk.s[0]^=1;bad.sk.s[2*stride*D]^=1;prove(dir,"invalid_commitment",bad);
    auto overflow=sample({UINT64_MAX,2,0,1},0);
    require(overflow.top_carry==1,"wrap fixture");prove(dir,"invalid_wrap64",overflow);
}
bool check(const fs::path& public_path,const fs::path& proof_path){
    const auto pub=read(public_path,statement_bytes),wire=read(proof_path,proof_cap);
    const auto start=Clock::now();const auto s=decode(pub);auto pp=params(s.fee);auto ring=repeated_column(s);
    auto digest=ring_digest(ring);const auto verify_start=Clock::now();
    const auto decoded=unpack_hinted_lab(pp.prm,wire);
    const bool accepted=pack_hinted_lab(pp.prm,decoded)==wire && verify(pp,ring,digest,pub,Signature{{},decoded});
    const auto end=Clock::now();
    std::cout<<proof_path.stem().string()<<","<<int(accepted)<<","<<elapsed(start,verify_start)<<","<<elapsed(verify_start,end)<<"\n";
    return accepted;
}
}
int main(int argc,char** argv)try{
    if(argc==3&&std::string(argv[1])=="prove"){generate(argv[2]);return 0;}
    if(argc==4&&std::string(argv[1])=="verify")return check(argv[2],argv[3])?0:1;
    throw std::runtime_error("usage: balance prove NEW_DIR | balance verify PUBLIC PROOF");
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 2;}
