#include "engine.hpp"
#include "circuit.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace zk {
using B=std::vector<uint8_t>;
using S=std::span<const uint8_t>;
using Seed=std::array<uint8_t,32>;
using Digest=std::array<uint8_t,48>;
constexpr unsigned rounds=219;
constexpr size_t max_proof=512ULL*1024*1024;
constexpr std::array<uint8_t,8> magic={'S','P','Q','Z','K','0','0','1'};
constexpr std::string_view protocol="SparkPQ/offline/four-note/ZKBoo/v1";
void require(bool ok,const char* s){if(!ok)throw std::runtime_error(s);}
void append(B& dst,S src){dst.insert(dst.end(),src.begin(),src.end());}
void put64(B& dst,uint64_t v){for(unsigned j=0;j<8;j++)dst.push_back(uint8_t(v>>(8*j)));}
uint64_t le64(S x){uint64_t r=0;for(unsigned j=0;j<8;j++)r|=uint64_t(x[j])<<(8*j);return r;}
struct Reader{
    S s;size_t p=0;
    S take(size_t n){require(n<=s.size()-p,"truncated encoding");S r=s.subspan(p,n);p+=n;return r;}
    uint64_t word(){return le64(take(8));}
    template<size_t N> void read(std::array<uint8_t,N>& a){const auto x=take(N);std::copy(x.begin(),x.end(),a.begin());}
};
class Xof{
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(),EVP_MD_CTX_free};
public:
    explicit Xof(std::string_view purpose){
        require(bool(ctx)&&EVP_DigestInit_ex(ctx.get(),EVP_shake256(),nullptr)==1,"SHAKE init");
        field({reinterpret_cast<const uint8_t*>(protocol.data()),protocol.size()});
        field({reinterpret_cast<const uint8_t*>(purpose.data()),purpose.size()});
    }
    void add(S s){require(EVP_DigestUpdate(ctx.get(),s.data(),s.size())==1,"SHAKE update");}
    void number(uint64_t n){std::array<uint8_t,8>x{};for(unsigned i=0;i<8;i++)x[i]=uint8_t(n>>(8*i));add(x);}
    void field(S s){number(s.size());add(s);}
    void squeeze(std::span<uint8_t> dst){require(EVP_DigestSqueeze(ctx.get(),dst.data(),dst.size())==1,"SHAKE squeeze");}
};
void sample(std::span<uint8_t> out){require(out.size()<=size_t(std::numeric_limits<int>::max())&&RAND_priv_bytes(out.data(),int(out.size()))==1,"random bytes");}
struct View{ Seed seed{}, salt{}; B input; std::vector<uint64_t> gates; };
struct First{Digest commit{}; std::vector<uint64_t> out;};
using Round=std::array<First,3>;
using Views=std::array<View,3>;
B encode(const View& v){
    B b;b.reserve(64+v.input.size()+8*v.gates.size());append(b,v.seed);append(b,v.salt);append(b,v.input);
    for(auto z:v.gates)put64(b,z);
    return b;
}
B first_bytes(const std::vector<Round>& all){
    B b;
    for(const auto& round:all) for(const auto& player:round){append(b,player.commit);for(auto x:player.out)put64(b,x);}
    return b;
}
Digest commitment(S public_wire,unsigned r,unsigned i,const View& v,const std::vector<uint64_t>& out){
    Xof h("view-commit");h.field(public_wire);h.number(r);h.number(i);
    const auto bytes=encode(v);h.field(bytes);h.number(out.size());for(auto z:out)h.number(z);
    Digest result{};h.squeeze(result);return result;
}
std::vector<uint64_t> tape(unsigned round,unsigned party,const Seed& seed,size_t n){
    Xof h("private-gate-tape");h.number(round);h.number(party);h.field(seed);
    B raw(8*n);h.squeeze(raw);std::vector<uint64_t> x(n);
    for(size_t i=0;i<n;i++)x[i]=le64(S(raw).subspan(8*i,8));
    return x;
}
std::array<uint8_t,rounds> challenges(S pub,size_t gates,S first){
    Xof h("fiat-shamir-whole-proof");h.field(magic);h.number(rounds);h.number(witness_bytes);h.number(gates);h.field(pub);h.field(first);
    std::array<uint8_t,rounds> e{};size_t n=0;
    while(n<rounds){
        std::array<uint8_t,64> buffer{};h.squeeze(buffer);
        for(uint8_t b:buffer)for(unsigned k=0;k<4 && n<rounds;++k){
            const uint8_t trit=(b>>(2*k))&3;
            if(trit<3)e[n++]=trit;
        }
    }
    return e;
}
size_t gate_count(S pub){
    std::vector<Word> dummy(witness_bytes);
    Ops op;
    auto outputs=circuit(op,dummy,pub);
    require(outputs.size()==expected_outputs(pub).size(),"unexpected circuit output count");
    require(op.gates>0 && op.gates<=100000,"unsupported circuit size");
    return op.gates;
}
size_t encoded_size(size_t gates,size_t nout){
    const size_t z=magic.size()+rounds*(3*(48+8*nout)+2*(64+witness_bytes+8*gates));
    require(z<=max_proof,"configured proof exceeds parser limit");return z;
}
B prove(S pub,S witness){
    validate_public(pub);require(witness.size()==witness_bytes,"wrong witness length");
    const size_t gates=gate_count(pub);const auto expected=expected_outputs(pub);
    const size_t size=encoded_size(gates,expected.size());
    std::vector<Round> first(rounds);
    std::vector<Views> all(rounds);
    for(unsigned r=0;r<rounds;++r){
        auto& v=all[r]; Ops op;op.mode=Ops::Mode::simulate;
        for(unsigned i=0;i<3;++i){
            sample(v[i].seed);sample(v[i].salt);v[i].input.resize(witness_bytes);
            op.tape[i]=tape(r,i,v[i].seed,gates);op.nonlinear[i].reserve(gates);
        }
        sample(v[0].input);sample(v[1].input);
        std::vector<Word> in(witness_bytes);
        for(size_t j=0;j<witness_bytes;++j){
            v[2].input[j]=witness[j]^v[0].input[j]^v[1].input[j];
            for(unsigned i=0;i<3;++i)in[j].s[i]=v[i].input[j];
        }
        const auto out=circuit(op,in,pub);require(op.gates==gates && out.size()==expected.size(),"circuit shape changed");
        for(size_t k=0;k<out.size();++k)require((out[k].s[0]^out[k].s[1]^out[k].s[2])==expected[k],"witness does not satisfy statement");
        for(unsigned i=0;i<3;++i){
            v[i].gates=std::move(op.nonlinear[i]);
            auto& player=first[r][i];for(const auto& w:out)player.out.push_back(w.s[i]);
            player.commit=commitment(pub,r,i,v[i],player.out);
        }
    }
    B prefix=first_bytes(first);
    auto e=challenges(pub,gates,prefix);
    B result;result.reserve(size);append(result,magic);append(result,prefix);
    for(unsigned r=0;r<rounds;++r)for(unsigned k=0;k<2;++k)append(result,encode(all[r][(e[r]+k)%3]));
    require(result.size()==size,"wrong generated proof length");return result;
}
void verify(S pub,S proof){
    validate_public(pub);const auto expected=expected_outputs(pub);const size_t gates=gate_count(pub);
    require(proof.size()==encoded_size(gates,expected.size()),"wrong proof size");
    Reader wire{proof};require(std::ranges::equal(wire.take(magic.size()),magic),"wrong proof protocol");
    const size_t first_begin=wire.p;std::vector<Round> first(rounds);
    for(auto& round:first){
        for(auto& player:round){wire.read(player.commit);for(size_t k=0;k<expected.size();++k)player.out.push_back(wire.word());}
        for(size_t j=0;j<expected.size();++j)require((round[0].out[j]^round[1].out[j]^round[2].out[j])==expected[j],"public output mismatch");
    }
    const auto e=challenges(pub,gates,proof.subspan(first_begin,wire.p-first_begin));
    for(unsigned r=0;r<rounds;++r){
        std::vector<Word> input(witness_bytes);Ops op;op.mode=Ops::Mode::verify;op.first=e[r];
        for(unsigned k=0;k<2;++k){
            const unsigned i=(e[r]+k)%3;View v;wire.read(v.seed);wire.read(v.salt);
            const auto in=wire.take(witness_bytes);v.input.assign(in.begin(),in.end());
            for(size_t j=0;j<witness_bytes;++j)input[j].s[i]=in[j];
            v.gates.resize(gates);for(auto& z:v.gates)z=wire.word();
            require(commitment(pub,r,i,v,first[r][i].out)==first[r][i].commit,"view commitment mismatch");
            op.nonlinear[i]=std::move(v.gates);op.tape[i]=tape(r,i,v.seed,gates);
        }
        auto out=circuit(op,input,pub);require(op.gates==gates && out.size()==expected.size(),"opened circuit shape");
        for(size_t j=0;j<out.size();++j)for(unsigned k=0;k<2;++k){
            const unsigned i=(e[r]+k)%3;require(out[j].s[i]==first[r][i].out[j],"opened party output mismatch");
        }
    }
    require(wire.p==proof.size(),"trailing proof bytes");
}
B read_file(const std::filesystem::path& p,size_t limit){
    auto size=std::filesystem::file_size(p);require(size<=limit,"file too big");
    std::ifstream in(p,std::ios::binary);require(in.good(),"cannot open file");B result(size);
    in.read(reinterpret_cast<char*>(result.data()),std::streamsize(size));
    require(size_t(in.gcount())==size && in.peek()==std::char_traits<char>::eof(),"file size changed");return result;
}
void write_file(const std::filesystem::path& p,S data){
    std::ofstream out(p,std::ios::binary);require(out.good(),"cannot create proof");out.write(reinterpret_cast<const char*>(data.data()),std::streamsize(data.size()));out.close();require(out.good(),"write failure");
}
}
int main(int argc,char**argv){
    try{
        using namespace zk;
        require(argc==4||argc==5,"usage: zkprove prove PUB WIT PROOF | verify PUB PROOF");
        const auto pub=read_file(argv[2],public_bytes);validate_public(pub);
        const auto start=std::chrono::steady_clock::now();size_t size=0;
        if(std::string_view(argv[1])=="prove" && argc==5){
            auto witness=read_file(argv[3],witness_bytes);auto proof=prove(pub,witness);size=proof.size();
            OPENSSL_cleanse(witness.data(),witness.size());write_file(argv[4],proof);
        }else if(std::string_view(argv[1])=="verify" && argc==4){
            auto proof=read_file(argv[3],max_proof);verify(pub,proof);size=proof.size();
        }else throw std::runtime_error("unsupported command");
        const auto end=std::chrono::steady_clock::now();
        std::cout<<argv[1]<<" ok proof_bytes="<<size<<" rounds="<<rounds<<" word_and="<<gate_count(pub)
                 <<" ms_including_proof_io="<<std::chrono::duration<double,std::milli>(end-start).count()<<"\n";
    }catch(const std::exception& e){std::cerr<<"failed: "<<e.what()<<"\n";return 1;}
}
