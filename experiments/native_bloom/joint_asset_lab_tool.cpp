#include "joint_asset_lab.hpp"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
namespace lab=sparkpq::joint_lab;
namespace fs=std::filesystem;
using Clock=std::chrono::steady_clock;
void save(const fs::path& path,const lab::Bytes& bytes) {
    std::ofstream file(path,std::ios::binary);
    file.write(reinterpret_cast<const char*>(bytes.data()),std::streamsize(bytes.size()));
    if(!file)throw std::runtime_error("write fixture");
}
int main(int argc,char** argv) try {
    if(argc!=2||!fs::create_directory(argv[1]))throw std::runtime_error("usage: tool NEW_DIRECTORY");
    fs::path dir=argv[1];
    std::cout<<"subset,statement_bytes,proof_bytes,attempts,prove_ms,verify_ms\n";
    for(unsigned i=0;i<3;++i) {
        auto a=Clock::now();
        auto fixture=lab::make_fixture(i);
        auto b=Clock::now();
        if(!lab::verify(fixture.statement,fixture.proof))throw std::runtime_error("valid proof rejected");
        auto c=Clock::now();
        save(dir/("statement-"+std::to_string(i)+".bin"),fixture.statement);
        save(dir/("proof-"+std::to_string(i)+".bin"),fixture.proof);
        auto altered=fixture.statement;altered[4]^=1;
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed context");
        altered=fixture.statement;altered[36]^=1;
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed fee");
        auto truncated=fixture.proof;truncated.pop_back();
        if(lab::verify(fixture.statement,truncated))throw std::runtime_error("truncated proof");
        std::cout<<i<<","<<fixture.statement.size()<<","<<fixture.proof.size()<<","<<fixture.attempts<<","
                 <<std::chrono::duration<double,std::milli>(b-a).count()<<","
                 <<std::chrono::duration<double,std::milli>(c-b).count()<<"\n";
    }
    lab::check_negative_controls();
    std::cerr<<"PASS insufficient signers and cross-asset value substitution rejected\n";
} catch(const std::exception& e) {std::cerr<<e.what()<<"\n";return 1;}
