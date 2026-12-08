#include "shielded_wallet.hpp"
#include "threshold_recovery.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
namespace n=sparkpq::native_bloom;
namespace w=n::wallet;
namespace fs=std::filesystem;
using n::Bytes;
using n::Seed;
void check(bool ok,const char* msg){if(!ok)throw std::runtime_error(msg);}
void mkdir_private(const fs::path& dir){check(::mkdir(dir.c_str(),0700)==0,"new wallet directory required");}
Bytes load(const fs::path& file,size_t max=8192){
    const auto size=fs::file_size(file);
    check(size<=max,"unexpected file size");
    std::ifstream f(file,std::ios::binary);Bytes b(size);
    f.read(reinterpret_cast<char*>(b.data()),std::streamsize(size));check(bool(f),"read failed");
    return b;
}
void save(const fs::path& path,const Bytes& b,mode_t mode=0600){
    const int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,mode);
    check(fd>=0,"new output file required");
    size_t offset=0;
    while(offset<b.size()){
        const auto k=::write(fd,b.data()+offset,b.size()-offset);
        if(k<0 && errno==EINTR)continue;
        if(k<=0){::close(fd);fs::remove(path);throw std::runtime_error("write failed");}
        offset+=size_t(k);
    }
    if(::close(fd)!=0){fs::remove(path);throw std::runtime_error("close failed");}
}
Seed seed(const Bytes& b){check(b.size()==32,"expected 32-byte seed");Seed s{};std::copy(b.begin(),b.end(),s.begin());return s;}
Seed chain_seed(std::string_view text){
    check(text.size()==64,"expected 32-byte chain hex");
    auto digit=[](char c)->unsigned{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;throw std::runtime_error("chain hex");};
    Seed chain{};for(size_t i=0;i<32;++i)chain[i]=(digit(text[2*i])<<4)|digit(text[2*i+1]);return chain;
}
uint64_t number(std::string_view s){
    uint64_t value{};auto [p,e]=std::from_chars(s.begin(),s.end(),value);
    check(p==s.end() && e==std::errc{},"unsigned integer required");return value;
}
void clean(Bytes& bytes){if(!bytes.empty())OPENSSL_cleanse(bytes.data(),bytes.size());}
struct PrivateRoot {
    w::Root root;
    ~PrivateRoot(){OPENSSL_cleanse(root.data(),root.size());}
};
Bytes encode_role(const n::Coeffs& key){
    Bytes b;for(auto x:key){b.push_back(uint8_t(x));b.push_back(uint8_t(x>>8));}return b;
}
n::Coeffs decode_role(const Bytes& data){
    check(data.size()==4*bloom::D,"device key size");n::Coeffs key;
    for(size_t j=0;j<data.size();j+=2)key.push_back(uint16_t(data[j])|(uint16_t(data[j+1])<<8));
    return key;
}
void role_init(const n::OfflineSuite& suite,const fs::path& dir){
    mkdir_private(dir);PrivateRoot master{w::new_root()};auto key=suite.master(master.root);
    Bytes bytes(master.root.begin(),master.root.end());
    save(dir/"master.seed",bytes);clean(bytes);clean(key.sk.s);
    save(dir/"master.pub",encode_role(key.pk),0644);
}
void init(const n::OfflineSuite& suite,const Seed& chain,const std::string& chain_hex,
          const fs::path& dir,const fs::path& public_file){
    mkdir_private(dir);
    n::threshold::Policy roster;
    for(size_t i=0;i<roster.size();++i){
        const auto device=dir/("device-"+std::to_string(i));
        auto pid=::fork();check(pid>=0,"fork device initialization");
        if(pid==0){::execl("/proc/self/exe","sparkpq_shielded_wallet_tool","init-device",chain_hex.c_str(),device.c_str(),
                           static_cast<char*>(nullptr));_exit(125);}
        int status=0;pid_t result;
        do{result=::waitpid(pid,&status,0);}while(result<0 && errno==EINTR);
        check(result==pid && WIFEXITED(status) && WEXITSTATUS(status)==0,"device initialization failed");
        // Only the device subprocess creates and reads its signing secret.
        roster[i]=decode_role(load(device/"master.pub",4*bloom::D));
    }
    PrivateRoot tracking{w::new_root()};
    w::OfflineWallet wallet(tracking.root,chain,suite);
    w::ThresholdAddress address{wallet.address(),roster};
    const auto descriptor=w::encode_threshold_address(address);
    const auto shares=w::backup_tracking(suite,address,tracking.root);
    for(size_t i=0;i<roster.size();++i){
        auto device=dir/("device-"+std::to_string(i));
        save(device/"descriptor.bin",descriptor,0644);
        Bytes share{shares[i].slot};
        share.insert(share.end(),shares[i].binding.begin(),shares[i].binding.end());
        share.insert(share.end(),shares[i].value.begin(),shares[i].value.end());
        save(device/"tracking-share.bin",share);clean(share);
    }
    Bytes raw(tracking.root.begin(),tracking.root.end());
    save(dir/"tracking.seed",raw);clean(raw);
    save(dir/"address.bin",descriptor,0644);save(public_file,descriptor,0644);
}
void write_payment(const n::OfflineSuite& suite,const Seed& chain,const fs::path& address_file,
                   uint64_t asset,uint64_t amount,bool issue,const fs::path& note_file,const fs::path& opening_file){
    check(asset<3 && amount>0,"asset must be 0..2 and amount positive");
    if(issue)check(amount==(asset==2 ? 80'000'000 : 100'000'000),"fixed bootstrap denomination");
    auto address=w::decode_threshold_address(load(address_file));
    sparkpq::shielded::values::Opening opening{};
    if(issue){opening.asset=uint8_t(asset);opening.amount=amount;}
    else opening=w::fresh_shielded_opening(uint8_t(asset),amount);
    auto note=w::encode_shielded_note(w::shielded_pay(suite,chain,address,opening));
    auto secret=w::encode_shielded_opening(opening);
    save(opening_file,secret);
    clean(secret);OPENSSL_cleanse(opening.blind.data(),opening.blind.size());
    try{save(note_file,note,0644);}catch(...){fs::remove(opening_file);throw;}
}
void open(const n::OfflineSuite& suite,const Seed& chain,const fs::path& wallet_dir,
          const fs::path& note_file,const fs::path& opening_file){
    auto raw=load(wallet_dir/"tracking.seed",32);PrivateRoot root{seed(raw)};clean(raw);
    w::OfflineWallet wallet(root.root,chain,suite);
    auto address=w::decode_threshold_address(load(wallet_dir/"address.bin"));
    check(w::encode_offline_address(address.tracking)==w::encode_offline_address(wallet.address()),
          "tracking root/descriptor mismatch");
    auto note=w::decode_shielded_note(load(note_file,w::shielded_note_bytes));
    auto owned=w::shielded_recover(suite,wallet,address.roster,note);
    check(owned.has_value(),"note unavailable to this wallet");
    auto result=w::encode_shielded_opening(owned->opening);
    save(opening_file,result);clean(result);
}
}
int main(int argc,char** argv)try{
    check(argc>=4,"usage: init|init-device|pay|issue|open CHAIN_HEX ...");
    const std::string_view mode=argv[1];
    const auto chain=chain_seed(argv[2]);const n::OfflineSuite suite(w::shielded_wallet_domain(chain));
    if(mode=="init-device" && argc==4)role_init(suite,argv[3]);
    else if(mode=="init" && argc==5)init(suite,chain,argv[2],argv[3],argv[4]);
    else if((mode=="pay" || mode=="issue") && argc==8)
        write_payment(suite,chain,argv[3],number(argv[4]),number(argv[5]),mode=="issue",argv[6],argv[7]);
    else if(mode=="open" && argc==6)open(suite,chain,argv[3],argv[4],argv[5]);
    else throw std::invalid_argument("expected init CHAIN WALLET_DIR ADDRESS, pay|issue CHAIN ADDRESS ASSET AMOUNT NOTE OPENING, or open CHAIN WALLET_DIR NOTE OPENING");
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
