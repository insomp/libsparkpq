#include "joint_asset_lab.hpp"
#include <chrono>
#include <charconv>
#include <cerrno>
#include <optional>
#include <span>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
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
namespace {
// This command publishes a JDO3 disclosure only on explicitly requested
// regtest fixtures. Ordinary JAL generation never outputs note randomness.
lab::FundedContext parse_digest(std::string_view text) {
    if(text.size()!=64) throw std::invalid_argument("expected 32-byte hex digest");
    auto nibble=[](char c)->uint8_t {
        if(c>='0'&&c<='9') return c-'0';
        if(c>='a'&&c<='f') return c-'a'+10;
        if(c>='A'&&c<='F') return c-'A'+10;
        throw std::invalid_argument("invalid digest digit");
    };
    lab::FundedContext out{};
    for(size_t i=0;i<out.size();++i) out[i]=uint8_t((nibble(text[2*i])<<4)|nibble(text[2*i+1]));
    return out;
}

void print_digest(const lab::FundedContext& digest) {
    const char digits[]="0123456789abcdef";
    for(auto b:digest) std::cout<<digits[b>>4]<<digits[b&15];
    std::cout<<'\n';
}

lab::Bytes load_public(const fs::path& path,size_t max) {
    const auto size=fs::file_size(path);
    if(!size || size>max) throw std::invalid_argument("invalid funded fixture field length");
    std::ifstream f(path,std::ios::binary);
    lab::Bytes result(size);
    if(!f.read(reinterpret_cast<char*>(result.data()),std::streamsize(size)) || f.peek()!=std::ifstream::traits_type::eof())
        throw std::runtime_error("reading funded fixture");
    return result;
}

lab::FundedContext read_private_policy(const fs::path& path) {
    int fd=::open(path.c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0) throw std::runtime_error("opening local private policy seed");
    struct stat st{};
    lab::FundedContext result{};
    bool good=::fstat(fd,&st)==0 && S_ISREG(st.st_mode) && !(st.st_mode&077) &&
              st.st_size==static_cast<off_t>(result.size());
    size_t done=0;
    while(good && done<result.size()) {
        auto n=::read(fd,result.data()+done,result.size()-done);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) {good=false;break;}
        done+=static_cast<size_t>(n);
    }
    ::close(fd);
    if(!good) throw std::runtime_error("expected owner-only regular 32-byte policy file");
    return result;
}

void write_exclusive(const fs::path& path,std::span<const uint8_t> value) {
    int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0) throw std::runtime_error("funded fixture requires new output paths");
    bool good=true;
    while(!value.empty()) {
        auto n=::write(fd,value.data(),value.size());
        if(n<0 && errno==EINTR) continue;
        if(n<=0) {good=false;break;}
        value=value.subspan(static_cast<size_t>(n));
    }
    if(::close(fd)!=0) good=false;
    if(!good) {::unlink(path.c_str());throw std::runtime_error("writing funded fixture");}
}

lab::LedgerAmount parse_amount(std::string_view text) {
    const auto split=text.find(':');
    if(split==text.npos || split+1>=text.size()) throw std::invalid_argument("expected ASSET:amount");
    const auto name=text.substr(0,split), number=text.substr(split+1);
    lab::RegtestAsset asset;
    if(name=="FIRO") asset=lab::RegtestAsset::firo;
    else if(name=="USDC") asset=lab::RegtestAsset::usdc;
    else if(name=="USDT") asset=lab::RegtestAsset::usdt;
    else throw std::invalid_argument("unknown regtest asset");
    uint64_t amount{};
    const auto [end,error]=std::from_chars(number.data(),number.data()+number.size(),amount);
    if(error!=std::errc{} || end!=number.data()+number.size() || (number.size()>1 && number[0]=='0'))
        throw std::invalid_argument("invalid unsigned base-unit amount");
    return {asset,amount};
}

int funded_command(int argc,char** argv,std::string_view command) {
    if(command=="init-funded3-policy") {
        if(argc!=3) throw std::invalid_argument("init-funded3-policy NEW_PRIVATE_SEED");
        const auto seed=lab::fresh_test_policy_seed();
        const auto fingerprint=lab::funded3_policy_fingerprint(seed);
        write_exclusive(argv[2],seed);
        print_digest(fingerprint);
        return 0;
    }
    if(command=="funded3-roster") {
        if(argc!=3) throw std::invalid_argument("funded3-roster STATEMENT");
        print_digest(lab::funded3_roster_fingerprint(load_public(argv[2],lab::three_asset_statement_bytes)));
        return 0;
    }
    if(command=="prove-funded3") {
        if(argc!=6 && argc!=7) throw std::invalid_argument("prove-funded3 INTENT_HEX NEW_STATEMENT NEW_PROOF NEW_OPENINGS [PRIVATE_SEED]");
        const auto context=parse_digest(argv[2]);
        std::optional<lab::FundedContext> seed;
        if(argc==7) seed=read_private_policy(argv[6]);
        const auto out=lab::make_disclosed_funded3(context,seed?&*seed:nullptr);
        // Roll back only successfully created files if a later output fails.
        size_t count=0;
        try {
            write_exclusive(argv[3],out.fixture.statement);++count;
            write_exclusive(argv[4],out.fixture.proof);++count;
            write_exclusive(argv[5],out.public_blinds);
        } catch(...) {
            while(count) ::unlink(argv[2+count--]);
            throw;
        }
        return 0;
    }
    if(argc!=13 && argc!=14)
        throw std::invalid_argument("verify-funded3 INTENT_HEX STATEMENT PROOF OPENINGS 7xASSET:AMOUNT [EXPECTED_ROSTER_HEX]");
    const auto context=parse_digest(argv[2]);
    const auto statement=load_public(argv[3],lab::three_asset_statement_bytes);
    const auto proof=load_public(argv[4],lab::proof_limit);
    const auto openings=load_public(argv[5],lab::disclosed_blind_bytes);
    lab::FundedAmounts ledger{};
    for(size_t i=0;i<ledger.size();++i) ledger[i]=parse_amount(argv[6+i]);
    std::optional<lab::FundedContext> expected;
    if(argc==14) expected=parse_digest(argv[13]);
    if(!lab::verify_disclosed_funded3(context,statement,proof,openings,ledger,expected?&*expected:nullptr))
        throw std::runtime_error("funded ledger opening, policy, context or proof mismatch");
    std::cout<<"verified\n";
    return 0;
}
}

int main(int argc,char** argv) try {
    if(argc>=2) {
        const std::string_view command=argv[1];
        if(command=="prove-funded3" || command=="verify-funded3" ||
           command=="init-funded3-policy" || command=="funded3-roster") return funded_command(argc,argv,command);
    }
    if(argc<2 || argc>4) throw std::runtime_error("usage: tool NEW_DIRECTORY [v1|v2|v3] [rounds]");
    const std::string_view profile=argc>=3 ? argv[2] : "v2";
    if(profile!="v1" && profile!="v2" && profile!="v3") throw std::runtime_error("unknown profile");
    const unsigned version=unsigned(profile[1]-'0');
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
        altered=fixture.statement;altered[3]=uint8_t(version==1 ? 2 : 1);
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed version");
        altered=fixture.statement;altered[44]^=1;
        if(lab::verify(altered,fixture.proof))throw std::runtime_error("changed commitment");
        auto truncated=fixture.proof;truncated.pop_back();
        if(lab::verify(fixture.statement,truncated))throw std::runtime_error("truncated proof");
        std::cout<<i<<","<<fixture.statement.size()<<","<<fixture.proof.size()<<","<<fixture.attempts<<","
                 <<std::chrono::duration<double,std::milli>(b-a).count()<<","
                 <<std::chrono::duration<double,std::milli>(c-b).count()<<"\n";
    }
    if (version==3) {
        lab::check_three_asset_negative_controls();
        std::cerr<<"PASS v3 rejected stablecoin swaps, both stablecoin fee attempts, inflation, "
                   "64-bit wraparound, inactive balances, duplicate asset selectors and invalid signer witnesses\n";
        return 0;
    }
    lab::check_negative_controls();
    std::cerr<<"PASS both versions rejected repeated keys, cross-asset substitution, inactive-asset value, invalid selector count and a different subset\n";
} catch(const std::exception& e) {std::cerr<<e.what()<<"\n";return 1;}
