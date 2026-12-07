#include "hidden_nullifier.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <memory>
#include <stdexcept>
#include <span>
namespace hn {
namespace {
using namespace bloom;
constexpr uint32_t p=P;
using Word=uint16_t;
void need(bool b){if(!b)throw std::invalid_argument("hidden-nullifier reference");}
void put(Bytes& b,uint64_t x,unsigned n=8){for(unsigned i=0;i<n;++i)b.push_back(uint8_t(x>>(8*i)));}
void raw(Bytes& b,std::span<const uint8_t> v){b.insert(b.end(),v.begin(),v.end());}
void words(Bytes& b,const std::vector<Word>& a){for(auto x:a)put(b,x,2);}
Bytes shake(std::span<const uint8_t> v,size_t n){
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> c(EVP_MD_CTX_new(),EVP_MD_CTX_free);need(bool(c));
    need(EVP_DigestInit_ex(c.get(),EVP_shake256(),nullptr)==1);
    need(EVP_DigestUpdate(c.get(),v.data(),v.size())==1);Bytes b(n);
    need(EVP_DigestFinalXOF(c.get(),b.data(),n)==1);return b;
}
Seed digest(const Bytes& b){auto v=shake(b,32);Seed s{};std::copy(v.begin(),v.end(),s.begin());return s;}
struct Tape{
    Seed seed{};uint64_t counter=0;Bytes block;size_t pos=0;
    explicit Tape(Seed s):seed(s){}
    Word next(){for(;;){
        if(pos==block.size()){Bytes b{'H','N','-','T','A','P','E',1};raw(b,seed);put(b,counter++);block=shake(b,16384);pos=0;}
        Word x=Word(block[pos]|uint32_t(block[pos+1])<<8);pos+=2;if(x<p)return x;
    }}
};
Word add(Word a,Word b){return Word((uint32_t(a)+b)%p);}
Word sub(Word a,Word b){return Word((uint32_t(a)+p-b)%p);}
Word mul(Word a,Word b){return Word(uint64_t(a)*b%p);}
struct V{std::array<Word,3> x{};};
V plus(V a,V b){for(unsigned j=0;j<3;++j)a.x[j]=add(a.x[j],b.x[j]);return a;}
V minus(V a,V b){for(unsigned j=0;j<3;++j)a.x[j]=sub(a.x[j],b.x[j]);return a;}
V scale(V a,Word k){for(auto& x:a.x)x=mul(x,k);return a;}
using View=std::vector<Word>;
struct Engine{
    bool checking;unsigned e;
    std::array<Tape,3> tape;
    std::array<View,3> gates;
    const View* supplied=nullptr;size_t at=0;
    Engine(const std::array<Seed,3>& seeds,bool check=false,unsigned start=0,const View* v=nullptr)
        :checking(check),e(start),tape{Tape(seeds[0]),Tape(seeds[1]),Tape(seeds[2])},supplied(v){}
    V constant(bool b){V a{};a.x[0]=b;return a;}
    V product(V a,V b){
        V z;std::array<Word,3> r{};
        if(checking){
            unsigned j=(e+1)%3;r[e]=tape[e].next();r[j]=tape[j].next();
            need(supplied&&at<supplied->size());z.x[j]=(*supplied)[at++];
            z.x[e]=add(add(add(mul(a.x[e],b.x[e]),mul(a.x[e],b.x[j])),mul(a.x[j],b.x[e])),sub(r[e],r[j]));
            gates[e].push_back(z.x[e]);gates[j].push_back(z.x[j]);
        }else{
            for(unsigned j=0;j<3;++j)r[j]=tape[j].next();
            for(unsigned i=0;i<3;++i){unsigned j=(i+1)%3;
                z.x[i]=add(add(add(mul(a.x[i],b.x[i]),mul(a.x[i],b.x[j])),mul(a.x[j],b.x[i])),sub(r[i],r[j]));
                gates[i].push_back(z.x[i]);
            }
        }return z;
    }
    V bxor(V a,V b){return minus(plus(a,b),scale(product(a,b),2));}
    V bnot(V a){return minus(constant(true),a);}
};
constexpr unsigned Rate=1088;
constexpr std::array<uint64_t,24> RC={0x1ULL,0x8082ULL,0x800000000000808aULL,0x8000000080008000ULL,0x808bULL,0x80000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,0x8aULL,0x88ULL,0x80008009ULL,0x8000000aULL,0x8000808bULL,0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,0x8000000000008002ULL,0x8000000000000080ULL,0x800aULL,0x800000008000000aULL,0x8000000080008081ULL,0x8000000000008080ULL,0x80000001ULL,0x8000000080008008ULL};
constexpr unsigned Rho[25]={0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
const Bytes Domain={'F','i','r','o','P','Q','/','h','i','d','d','e','n','-','n','u','l','l','i','f','i','e','r','/','v','1',0};
using State=std::array<V,1600>;
void permute(Engine& e,State& a){
    std::array<V,320> c{},d{};State b{};
    auto I=[](unsigned x,unsigned y,unsigned z){return (x+5*y)*64+z;};
    for(auto rc:RC){
        for(unsigned x=0;x<5;++x)for(unsigned z=0;z<64;++z){
            auto v=a[I(x,0,z)];for(unsigned y=1;y<5;++y)v=e.bxor(v,a[I(x,y,z)]);c[x*64+z]=v;
        }
        for(unsigned x=0;x<5;++x)for(unsigned z=0;z<64;++z)d[x*64+z]=e.bxor(c[((x+4)%5)*64+z],c[((x+1)%5)*64+(z+63)%64]);
        for(unsigned x=0;x<5;++x)for(unsigned y=0;y<5;++y)for(unsigned z=0;z<64;++z){
            auto v=e.bxor(a[I(x,y,z)],d[x*64+z]);b[I(y,(2*x+3*y)%5,(z+Rho[x+5*y])%64)]=v;
        }
        for(unsigned x=0;x<5;++x)for(unsigned y=0;y<5;++y)for(unsigned z=0;z<64;++z)
            a[I(x,y,z)]=e.bxor(b[I(x,y,z)],e.product(e.bnot(b[I((x+1)%5,y,z)]),b[I((x+2)%5,y,z)]));
        for(unsigned z=0;z<64;++z)if((rc>>z)&1)a[z]=e.bnot(a[z]);
    }
}
std::vector<V> circuit_hash(Engine& e,const std::vector<V>& in){
    State a{};std::vector<V> data;data.reserve(5*Rate);
    for(auto byte:Domain)for(unsigned j=0;j<8;++j)data.push_back(e.constant((byte>>j)&1));
    data.insert(data.end(),in.begin(),in.begin()+KeyBits);
    for(unsigned j=0;j<5;++j)data.push_back(e.constant(true)); // SHAKE delimited suffix 0x1f
    while(data.size()%Rate!=Rate-1)data.push_back(e.constant(false));
    data.push_back(e.constant(true));
    for(size_t i=0;i<data.size();i+=Rate){for(unsigned j=0;j<Rate;++j)a[j]=e.bxor(a[j],data[i+j]);permute(e,a);}
    return std::vector<V>(a.begin(),a.begin()+HashBits);
}
std::vector<Word> linear(const Matrix& M,const View& x){
    need(M.size()==Rows*(Inputs/64)&&x.size()==Inputs);
    std::vector<Word> out;out.reserve(ComSize);
    for(size_t r=0;r<Rows;++r){Poly a{};for(size_t j=0;j<Inputs/64;++j){
        Poly v{};for(size_t t=0;t<64;++t)v[t]=x[j*64+t];a=poly_add(a,poly_mul(M[r*(Inputs/64)+j],v));}
        for(auto v:a)out.push_back(Word(v%p));
    }return out;
}
std::array<View,3> evaluate(Engine& e,const Matrix& M,const std::array<View,3>& shares){
    std::vector<V> in(Inputs);for(size_t i=0;i<Inputs;++i)for(unsigned j=0;j<3;++j)in[i].x[j]=shares[j][i];
    std::array<View,3> out;
    auto emit=[&](V a){for(unsigned j=0;j<3;++j)out[j].push_back(a.x[j]);};
    for(auto a:in)emit(e.product(a,minus(a,e.constant(true)))); // each input bit, public zero
    for(unsigned j=0;j<3;++j){auto a=linear(M,shares[j]);out[j].insert(out[j].end(),a.begin(),a.end());}
    for(auto a:circuit_hash(e,in))emit(a);
    return out;
}
View target(const Public& s){
    need(s.commitment.size()==ComSize&&s.matrix.size()==Rows*(Inputs/64)&&s.context.size()<=65536);
    View t(Inputs,0);for(auto c:s.commitment){need(c<p);t.push_back(c);}
    for(auto a:s.nullifier)for(unsigned j=0;j<8;++j)t.push_back((a>>j)&1);return t;
}
Bytes statement(const Public& s){
    Bytes b{'H','N','-','S','T','A','T','E','M','E','N','T',1};
    put(b,Reps);put(b,Inputs);put(b,Outputs);for(const auto& a:s.matrix)for(auto c:a){need(c<p);put(b,c,2);}
    words(b,s.commitment);raw(b,s.nullifier);put(b,s.context.size());raw(b,s.context);return b;
}
Seed view_hash(unsigned rep,unsigned party,const Seed& seed,const View& input,const View& gates,const View& output,const Seed& st){
    Bytes b{'H','N','-','V','I','E','W',1};raw(b,st);put(b,rep,4);put(b,party,1);raw(b,seed);
    put(b,input.size());words(b,input);put(b,gates.size());words(b,gates);put(b,output.size());words(b,output);return digest(b);
}
struct PublicRound{std::array<Seed,3> c;std::array<View,3> out;};
void encode_round(Bytes& b,const PublicRound& r){for(unsigned j=0;j<3;++j){raw(b,r.c[j]);words(b,r.out[j]);}}
void check_sum(const PublicRound& r,const View& t){for(size_t i=0;i<t.size();++i)need(add(add(r.out[0][i],r.out[1][i]),r.out[2][i])==t[i]);}
std::vector<unsigned> challenges(const Seed& st,const std::vector<PublicRound>& rounds){
    Bytes b{'H','N','-','F','S',1};raw(b,st);for(const auto& r:rounds)encode_round(b,r);
    Tape t(digest(b));std::vector<unsigned> out;while(out.size()<Reps){auto x=t.next();if(x<p-p%3)out.push_back(x%3);}return out;
}
struct RoundData{std::array<Seed,3> seeds{};std::array<View,3> shares;std::array<View,3> gates;PublicRound pub;};
RoundData generate(const Public& s,const std::vector<uint8_t>& w,const Seed& master,const Seed& st,unsigned rep){
    RoundData r;Bytes b{'H','N','-','R','O','U','N','D',1};raw(b,master);raw(b,st);put(b,rep);auto entropy=shake(b,128);
    for(unsigned j=0;j<3;++j)std::copy_n(entropy.begin()+32*j,32,r.seeds[j].begin());
    Seed shareseed{};std::copy_n(entropy.begin()+96,32,shareseed.begin());Tape rng(shareseed);
    for(auto& v:r.shares)v.resize(Inputs);
    for(size_t i=0;i<Inputs;++i){r.shares[0][i]=rng.next();r.shares[1][i]=rng.next();r.shares[2][i]=sub(sub(w[i],r.shares[0][i]),r.shares[1][i]);}
    Engine e(r.seeds);r.pub.out=evaluate(e,s.matrix,r.shares);r.gates=std::move(e.gates);
    for(unsigned j=0;j<3;++j)r.pub.c[j]=view_hash(rep,j,r.seeds[j],r.shares[j],r.gates[j],r.pub.out[j],st);return r;
}
struct Reader{
    const Bytes& b;size_t pos=0;
    uint64_t get(unsigned n){need(n<=8&&pos<=b.size()&&n<=b.size()-pos);uint64_t x=0;for(unsigned i=0;i<n;++i)x|=uint64_t(b[pos++])<<(8*i);return x;}
    Seed seed(){Seed s{};for(auto& x:s)x=uint8_t(get(1));return s;}
    View vec(size_t n){need(pos<=b.size()&&n<=(b.size()-pos)/2);View v(n);for(auto& x:v){x=Word(get(2));need(x<p);}return v;}
};
// 4 SHAKE256 permutations for 26-byte domain + 448-byte packed key.
}
std::array<uint8_t,48> nullifier(const std::vector<uint8_t>& w){
    need(w.size()>=KeyBits);Bytes b=Domain;b.resize(Domain.size()+KeyBits/8,0);
    for(size_t i=0;i<KeyBits;++i){need(w[i]<=1);b[Domain.size()+i/8]|=w[i]<<(i%8);}
    auto a=shake(b,48);std::array<uint8_t,48> n{};std::copy(a.begin(),a.end(),n.begin());return n;
}
std::vector<uint16_t> commitment(const Matrix& M,const std::vector<uint8_t>& w){
    need(w.size()==Inputs);View a;for(auto x:w){need(x<=1);a.push_back(x);}return linear(M,a);
}
Bytes prove(const Public& s,const std::vector<uint8_t>& w){
    need(w.size()==Inputs&&commitment(s.matrix,w)==s.commitment&&nullifier(w)==s.nullifier);
    auto t=target(s);auto st=digest(statement(s));Seed master{};need(RAND_bytes(master.data(),master.size())==1);
    std::vector<PublicRound> rounds;rounds.reserve(Reps);size_t gate_count=0;
    for(unsigned i=0;i<Reps;++i){auto r=generate(s,w,master,st,i);check_sum(r.pub,t);
        if(i==0)gate_count=r.gates[0].size();else need(r.gates[0].size()==gate_count);rounds.push_back(std::move(r.pub));}
    auto ch=challenges(st,rounds);Bytes proof;put(proof,0x314e4846,4);put(proof,Reps,4);put(proof,gate_count,4);
    const size_t predicted=12+Reps*(3*32+3*Outputs*2+64+4*Inputs+2*gate_count);
    need(predicted<512ULL*1024*1024);proof.reserve(predicted);
    for(const auto& r:rounds)encode_round(proof,r);
    for(unsigned i=0;i<Reps;++i){auto r=generate(s,w,master,st,i);unsigned a=ch[i],b=(a+1)%3;
        need(r.pub.c==rounds[i].c);raw(proof,r.seeds[a]);raw(proof,r.seeds[b]);words(proof,r.shares[a]);words(proof,r.shares[b]);words(proof,r.gates[b]);}
    need(proof.size()==predicted);return proof;
}
bool verify(const Public& s,const Bytes& proof){try{
    auto t=target(s);auto st=digest(statement(s));need(proof.size()<512ULL*1024*1024);Reader r{proof};
    need(r.get(4)==0x314e4846&&r.get(4)==Reps);size_t gc=r.get(4);
    // Circuit has fixed gate count; derive it by evaluation of zero shares.
    std::array<Seed,3> zero{};Engine z(zero);std::array<View,3> in;for(auto& a:in)a.resize(Inputs);
    (void)evaluate(z,s.matrix,in);need(gc==z.gates[0].size());
    need(proof.size()==12+Reps*(3*32+3*Outputs*2+64+4*Inputs+2*gc));
    std::vector<PublicRound> rounds(Reps);for(auto& a:rounds){for(unsigned j=0;j<3;++j){a.c[j]=r.seed();a.out[j]=r.vec(Outputs);}check_sum(a,t);}
    auto ch=challenges(st,rounds);
    for(unsigned i=0;i<Reps;++i){unsigned a=ch[i],b=(a+1)%3;std::array<Seed,3> seeds{};seeds[a]=r.seed();seeds[b]=r.seed();
        std::array<View,3> shares;for(auto& v:shares)v.resize(Inputs);shares[a]=r.vec(Inputs);shares[b]=r.vec(Inputs);
        auto gates=r.vec(gc);Engine e(seeds,true,a,&gates);auto out=evaluate(e,s.matrix,shares);
        need(e.at==gc&&out[a]==rounds[i].out[a]&&out[b]==rounds[i].out[b]);
        for(auto j:{a,b})need(view_hash(i,j,seeds[j],shares[j],e.gates[j],out[j],st)==rounds[i].c[j]);
    }
    return r.pos==proof.size();
}catch(...){return false;}}
}
