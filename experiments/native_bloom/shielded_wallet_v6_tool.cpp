#include "shielded_wallet_v6.hpp"
#include "shielded_index_v6.hpp"
#include "shielded_member_v6.hpp"
#include "wallet.hpp"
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
namespace v=sparkpq::shielded::v6;
namespace vw=v::wallet;
namespace fs=std::filesystem;
using n::Bytes;
using n::Seed;
void check(bool ok,const char* msg){if(!ok)throw std::runtime_error(msg);}
void sync_parent(const fs::path& path){
    auto parent=path.parent_path();if(parent.empty())parent=".";
    int fd=::open(parent.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    check(fd>=0,"open output directory");const bool ok=::fsync(fd)==0;::close(fd);
    check(ok,"flush output directory");
}
void mkdir_private(const fs::path& dir){
    check(::mkdir(dir.c_str(),0700)==0,"new wallet directory required");sync_parent(dir);
}
Bytes load(const fs::path& file,size_t max=8192){
    const auto size=fs::file_size(file);
    check(size<=max,"unexpected file size");
    std::ifstream f(file,std::ios::binary);Bytes b(size);
    f.read(reinterpret_cast<char*>(b.data()),std::streamsize(size));check(bool(f),"read failed");
    return b;
}
void fill_file(int fd,const Bytes& bytes){
    for(size_t offset=0;offset<bytes.size();){
        const auto n=::write(fd,bytes.data()+offset,bytes.size()-offset);
        if(n<0 && errno==EINTR)continue;
        check(n>0,"write failed");offset+=size_t(n);
    }
    check(::fsync(fd)==0,"flush output file");
}
template<class Writer> void save_new(const fs::path& path,mode_t mode,Writer write){
    int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,mode);
    check(fd>=0,"new output file required");
    try{write(fd);}
    catch(...){::close(fd);fs::remove(path);throw;}
    check(::close(fd)==0,"close failed");sync_parent(path);
}
void save(const fs::path& path,const Bytes& b,mode_t mode=0600){
    save_new(path,mode,[&](int fd){fill_file(fd,b);});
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
void role_init(const n::OfflineSuite& suite,const fs::path& dir){
    mkdir_private(dir);PrivateRoot master{w::new_root()};auto key=suite.master(master.root);
    Bytes bytes(master.root.begin(),master.root.end());
    save(dir/"master.seed",bytes);clean(bytes);clean(key.sk.s);
    save(dir/"master.pub",encode_role(key.pk),0644);
}
void init(const n::OfflineSuite& suite,const Seed& chain,const std::string& chain_hex,
          const fs::path& dir,const fs::path& public_file){
    mkdir_private(dir);
    Bytes roster;
    // Each device generates its own secret. The coordinator reads only master.pub.
    for(unsigned i=0;i<3;++i){
        auto device=dir/("device-"+std::to_string(i));
        const auto pid=::fork();check(pid>=0,"device initialization");
        if(pid==0){::execl("/proc/self/exe","sparkpq_shielded_wallet_v6_tool","init-device",chain_hex.c_str(),
                           device.c_str(),static_cast<char*>(nullptr));_exit(125);}
        int status;pid_t result;
        do {result=::waitpid(pid,&status,0);}while(result<0 && errno==EINTR);
        check(result==pid && WIFEXITED(status) && WEXITSTATUS(status)==0,"device initialization failed");
        const auto pub=load(device/"master.pub",256);
        roster.insert(roster.end(),pub.begin(),pub.end());
    }
    save(dir/"base-roster.bin",roster);
    PrivateRoot tracker{w::new_root()};Bytes b(tracker.root.begin(),tracker.root.end());
    save(dir/"tracking.seed",b);clean(b);
    auto descriptor=vw::encode_address(vw::issue_address(suite,chain,dir,0));
    save(dir/"address.bin",descriptor,0644);save(public_file,descriptor,0644);
}
void print_receipt(const vw::Receipt& r,const std::string& tag={}){
    std::cout<<"{\"address_index\":"<<r.index<<",\"asset\":"<<unsigned(r.opening.asset)<<",\"amount\":"<<r.opening.amount;
    if(!tag.empty())std::cout<<",\"nullifier\":\""<<tag<<'"';
    std::cout<<"}\n";
}
int run(int argc,char** argv){
    check(argc>=4,"expected command and chain");
    std::string_view mode=argv[1];
    const auto chain=chain_seed(argv[2]);const n::OfflineSuite suite(vw::shielded_wallet_domain(chain));
    if(mode=="init-device" && argc==4)role_init(suite,argv[3]);
    else if(mode=="init" && argc==5)init(suite,chain,argv[2],argv[3],argv[4]);
    else if(mode=="address" && argc==6){
        const auto i=number(argv[4]);check(i<vw::address_limit,"published address cap");
        save_new(argv[5],0644,[&](int fd){
            // Claim the output path first. Publish descriptor bytes only after
            // the wallet has durably registered this exact index.
            fill_file(fd,vw::encode_address(vw::issue_address(suite,chain,argv[3],uint32_t(i))));
        });
    }else if((mode=="pay"||mode=="issue") && (argc==8||argc==9)){
        auto a=vw::decode_address(load(argv[3]));check(a.chain==chain,"address on different chain");
        auto asset=number(argv[4]);check(asset<3,"asset must be 0..2");
        std::string_view memo=argc==9?argv[8]:"";
        auto p=vw::pay(suite,a,uint8_t(asset),number(argv[5]),mode=="issue",Bytes(memo.begin(),memo.end()));
        auto priv=vw::encode_shielded_opening(p.opening);save(argv[7],priv);clean(priv);
        try{save(argv[6],vw::encode_shielded_note(p.note),0644);}catch(...){fs::remove(argv[7]);throw;}
    }else if(mode=="verify-issuance" && argc==6){
        const auto note=vw::decode_shielded_note(load(argv[3],vw::shielded_note_bytes));
        const auto asset=number(argv[4]);check(asset<3,"asset must be 0..2");
        check(vw::verify_bootstrap_note(chain,note,uint8_t(asset),number(argv[5])),"bootstrap commitment mismatch");
    }else if(mode=="open" && argc==6){
        auto wallet=vw::load_wallet(suite,chain,argv[3]);
        auto note=vw::decode_shielded_note(load(argv[4],vw::shielded_note_bytes));
        auto r=vw::scan(suite,wallet.view.incoming,note);check(bool(r),"receipt unavailable");
        auto priv=vw::encode_shielded_opening(r->opening);save(argv[5],priv);clean(priv);print_receipt(*r);
    }else if((mode=="export-ivk"||mode=="export-fvk") && argc==5){
        auto wallet=vw::load_wallet(suite,chain,argv[3]);auto& fv=wallet.view;
        auto b=vw::encode_view(fv.incoming,mode=="export-fvk"?&fv.nk:nullptr);save(argv[4],b);clean(b);
    }else if(mode=="scan" && argc==5){
        auto b=load(argv[3],1221+vw::registry::maximum_bytes);auto view=vw::decode_view(b);clean(b);check(view.incoming.chain==chain,"view key domain");
        auto note=vw::decode_shielded_note(load(argv[4],vw::shielded_note_bytes));
        auto r=vw::scan(suite,view.incoming,note);check(bool(r),"receipt unavailable");
        std::string tag;
        if(view.nk){
            const auto packed=v::member::pack_tag(v::member::tag(suite,note,*view.nk));
            constexpr char hex[]="0123456789abcdef";
            for(auto x:packed){tag+=hex[x>>4];tag+=hex[x&15];}
        }
        print_receipt(*r,tag);
    }else throw std::invalid_argument("expected init, address, pay, issue, verify-issuance, open, export-ivk, export-fvk or scan");
    return 0;
}
}
int main(int argc,char** argv)try{return run(argc,argv);}
catch(const std::exception& e){
    const bool receiving=argc>1 && (std::string_view(argv[1])=="open" || std::string_view(argv[1])=="scan");
    std::cerr<<(receiving?"receipt unavailable":e.what())<<'\n';return 1;
}
