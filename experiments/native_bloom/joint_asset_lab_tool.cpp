#include "joint_asset_lab.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
namespace lab=sparkpq::joint_lab;
namespace fs=std::filesystem;
using Clock=std::chrono::steady_clock;
void save(const fs::path& path,const lab::Bytes& bytes) {
    std::ofstream file(path,std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()),std::streamsize(bytes.size()));
    if(!file)throw std::runtime_error("write fixture");
}
int main(int argc,char** argv) try {
    if(argc<2 || argc>4) throw std::runtime_error("usage: tool NEW_DIRECTORY [v1|v2] [rounds]");
    const std::string_view profile=argc>=3 ? argv[2] : "v2";
    if(profile!="v1" && profile!="v2") throw std::runtime_error("unknown profile");
    const unsigned version=profile=="v2" ? 2 : 1;
    unsigned rounds=1;
    if(argc==4) {
        const std::string_view n=argv[3];
        if(n.size()!=1 || n[0]<'1' || n[0]>'9') throw std::runtime_error("rounds must be 1 to 9");
        rounds=unsigned(n[0]-'0');
    }
    if(!fs::create_directory(argv[1])) throw std::runtime_error("use a fresh output directory");
    fs::path dir=argv[1];
    std::cout<<"subset,statement_bytes,proof_bytes,attempts,prove_ms,verify_ms\n";
    for(unsigned sample=0;sample<3*rounds;++sample) {
        const unsigned i=sample%3;
        auto a=Clock::now();
        auto fixture=lab::make_fixture(i,version);
        auto b=Clock::now();
        if(!lab::verify(fixture.statement,fixture.proof))throw std::runtime_error("valid proof rejected");
        auto c=Clock::now();
        save(dir/("statement-"+std::to_string(sample)+".bin"),fixture.statement);
        save(dir/("proof-"+std::to_string(sample)+".bin"),fixture.proof);
        auto altered=fixture.statement;altered[4]^=1;
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed context");
        altered=fixture.statement;altered[36]^=1;
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed fee");
        altered=fixture.statement;altered[3]=uint8_t(3-version);
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed version");
        altered=fixture.statement;altered[44]^=1;
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed commitment");
        auto truncated=fixture.proof;truncated.pop_back();
        if(lab::verify(fixture.statement,truncated))throw std::runtime_error("truncated proof");
        std::cout<<i<<","<<fixture.statement.size()<<","<<fixture.proof.size()<<","<<fixture.attempts<<","
                 <<std::chrono::duration<double,std::milli>(b-a).count()<<","
                 <<std::chrono::duration<double,std::milli>(c-b).count()<<"\n";
    }
    lab::check_negative_controls();
    std::cerr<<"PASS both versions rejected repeated keys, cross-asset substitution, inactive-asset value, invalid selector count and a different subset\n";
} catch(const std::exception& e) {std::cerr<<e.what()<<"\n";return 1;}
