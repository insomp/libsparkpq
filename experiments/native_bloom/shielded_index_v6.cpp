#include "shielded_index_v6.hpp"
#include <bloom/shake.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <fstream>
#include <stdexcept>
#ifdef __linux__
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace sparkpq::shielded::v6::wallet {
namespace fs=std::filesystem;
namespace {
using Span=std::span<const uint8_t>;
constexpr size_t bitmap_bytes=address_limit/8;
constexpr char registry_file[]="issued-indices.v1";
#ifdef __linux__
struct FD {
    int fd;
    explicit FD(int value):fd(value){}
    FD(const FD&)=delete;
    ~FD(){if(fd>=0)::close(fd);}
};
#endif
void check(bool valid,const char* error){if(!valid)throw std::invalid_argument(error);}
void write_number(Bytes& dst,uint32_t x,unsigned n){for(unsigned i=0;i<n;++i)dst.push_back(uint8_t(x>>(8*i)));}
uint32_t read_number(Span bytes){uint32_t n=0;for(size_t i=0;i<bytes.size();++i)n|=uint32_t(bytes[i])<<(8*i);return n;}
Seed checksum(const Incoming& v,Span payload){
    constexpr std::string_view domain="SparkPQ/v6/issued-index-snapshot";
    Bytes b; b.reserve(domain.size()+64+1024+payload.size());
    b.insert(b.end(),domain.begin(),domain.end());b.insert(b.end(),v.chain.begin(),v.chain.end());
    b.insert(b.end(),v.kdiv.begin(),v.kdiv.end());
    for(const auto& key:v.roles)for(auto c:key)write_number(b,c,2);
    for(auto c:v.Q)write_number(b,c,2);
    b.insert(b.end(),payload.begin(),payload.end());
    Seed out{};bloom::Shake256(b).squeeze(out);OPENSSL_cleanse(b.data(),b.size());return out;
}
std::optional<Bytes> read_file(const fs::path& path,size_t limit) {
#ifdef __linux__
    FD file(::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
    if(file.fd<0 && errno==ENOENT)return {};
    check(file.fd>=0,"cannot open issued-address metadata");
    struct stat st{};check(::fstat(file.fd,&st)==0 && S_ISREG(st.st_mode) && st.st_size>=0 &&
        uint64_t(st.st_size)<=limit,"invalid issued-address file");
    Bytes b(static_cast<size_t>(st.st_size));
    for(size_t i=0;i<b.size();){
        auto n=::read(file.fd,b.data()+i,b.size()-i);
        if(n<0 && errno==EINTR)continue;
        check(n>0,"incomplete issued-address metadata");i+=size_t(n);
    }
    return b;
#else
    const auto state=fs::symlink_status(path);
    if(!fs::exists(state))return {};
    check(fs::is_regular_file(state),"invalid issued-address file");
    // Open a single stream so bytes and length come from the same snapshot.
    std::ifstream file(path,std::ios::binary|std::ios::ate);
    check(bool(file),"cannot open issued-address metadata");
    auto size=file.tellg();check(size>=0 && uint64_t(size)<=limit,"invalid issued-address file");
    Bytes b(static_cast<size_t>(size));file.seekg(0);
    if(size)check(bool(file.read(reinterpret_cast<char*>(b.data()),size)),"incomplete issued-address metadata");
    return b;
#endif
}
#ifdef __linux__
void replace_registry(const fs::path& dir,const Bytes& bytes) {
    FD parent(::open(dir.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC));check(parent.fd>=0,"wallet directory unavailable");
    std::string temp=(dir/"issued-indices.tmp.XXXXXX").string();
    FD file(::mkostemp(temp.data(),O_CLOEXEC));check(file.fd>=0,"create issued-address metadata");
    try{
        for(size_t i=0;i<bytes.size();){
            auto n=::write(file.fd,bytes.data()+i,bytes.size()-i);
            if(n<0 && errno==EINTR)continue;
            check(n>0,"write issued-address metadata");i+=size_t(n);
        }
        check(::fsync(file.fd)==0,"flush issued-address metadata");
        check(::rename(temp.c_str(),(dir/registry_file).c_str())==0,"commit issued-address metadata");
        check(::fsync(parent.fd)==0,"flush issued-address directory");
    }catch(...){::unlink(temp.c_str());throw;}
}
#endif
} // namespace

namespace registry {
Bytes encode(const Incoming& view) {
    const auto& issued=view.issued;
    check(issued.size()<=address_limit && std::is_sorted(issued.begin(),issued.end()) &&
          std::adjacent_find(issued.begin(),issued.end())==issued.end() &&
          (issued.empty() || issued.back()<address_limit),"invalid issued indices");
    const bool dense=3*issued.size()>bitmap_bytes;
    Bytes b{'I','D','X','1',uint8_t(dense)};
    write_number(b,static_cast<uint32_t>(issued.size()),4);
    if(dense){
        b.resize(9+bitmap_bytes);
        for(auto i:issued)b[9+i/8]|=uint8_t(1u<<(i%8));
    }else for(auto i:issued)write_number(b,i,3);
    auto sum=checksum(view,b);b.insert(b.end(),sum.begin(),sum.end());return b;
}
std::vector<uint32_t> decode(const Incoming& view,Span b) {
    check(b.size()>=41 && b.size()<=maximum_bytes && std::string_view(reinterpret_cast<const char*>(b.data()),4)=="IDX1",
          "invalid issued-index snapshot");
    const auto count=read_number(b.subspan(5,4));
    const bool dense=3ull*count>bitmap_bytes;
    check(count<=address_limit && b[4]==uint8_t(dense) && b.size()==41+(dense?bitmap_bytes:3ull*count),"invalid issued-index encoding");
    auto sum=checksum(view,b.first(b.size()-32));
    check(CRYPTO_memcmp(sum.data(),b.data()+b.size()-32,32)==0,"issued-index snapshot checksum mismatch");
    std::vector<uint32_t> issued;issued.reserve(count);
    if(dense){
        for(uint32_t i=0;i<address_limit;++i)if(b[9+i/8]&(1u<<(i%8)))issued.push_back(i);
        check(issued.size()==count,"invalid issued-index population");
    }else for(size_t j=0;j<count;++j){
        auto i=read_number(b.subspan(9+3*j,3));check(i<address_limit && (issued.empty() || i>issued.back()),"invalid sparse issued index");
        issued.push_back(i);
    }
    return issued;
}
void read(const OfflineSuite& suite,Incoming& view,const fs::path& dir){
    const auto stored=read_file(dir/registry_file,maximum_bytes);
    if(stored){view.issued=decode(view,*stored);return;}
    // Pre-registry directories can authenticate only their saved default descriptor.
    view.issued.clear();
    if(const auto saved=read_file(dir/"address.bin",8192)){
        check(*saved==encode_address(address(suite,view,0)),"default descriptor disagrees with wallet");
        view.issued.push_back(0);
    }
}
} // namespace registry

#ifdef __linux__
Address issue_address(const OfflineSuite& suite,const Seed& chain,const fs::path& dir,uint32_t index){
    check(index<address_limit,"published address cap");
    FD lock(::open((dir/"issued-indices.lock").c_str(),O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600));
    check(lock.fd>=0,"open issued-address lock");
    while(::flock(lock.fd,LOCK_EX)!=0){check(errno==EINTR,"lock issued-address registry");}
    auto wallet=load_wallet(suite,chain,dir);auto& view=wallet.view.incoming;
    auto descriptor=address(suite,view,index);
    auto pos=std::lower_bound(view.issued.begin(),view.issued.end(),index);
    if(pos==view.issued.end() || *pos!=index)view.issued.insert(pos,index);
    replace_registry(dir,registry::encode(view));
    return descriptor;
}
#endif
}
