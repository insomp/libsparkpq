#include "threshold_approval.hpp"
#include "threshold_member.hpp"
#include "threshold_recovery.hpp"
#include "threshold_wallet.hpp"
#ifdef SPARKPQ_PACKED_THRESHOLD
#include "joint_challenge.hpp"
#include "packed_device_channel.hpp"
#include "packed_wire.hpp"
#include "threshold_packed.hpp"
#include <cstdlib>
#else
#include "threshold_wire.hpp"
#endif

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace {
using namespace sparkpq::native_bloom;
namespace th = sparkpq::native_bloom::threshold;
#ifdef SPARKPQ_PACKED_THRESHOLD
namespace wire = th::packed_wire;
#else
namespace wire = th::wire;
#endif
namespace wallet = sparkpq::native_bloom::wallet;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
constexpr size_t file_limit = 4u << 20;

void check(bool ok,const char* msg) {
    if (!ok) throw std::runtime_error(msg);
}
struct Descriptor {
    int value;
    explicit Descriptor(int fd) : value(fd) {}
    Descriptor(const Descriptor&) = delete;
    ~Descriptor() { close_now(); }
    void close_now() { if (value >= 0) { ::close(value); value = -1; } }
};
Seed random_seed() {
    Seed value{};
    check(RAND_bytes(value.data(),value.size())==1,"secure randomness");
    return value;
}
Bytes bytes(const Seed& seed) {return {seed.begin(),seed.end()};}
Seed seed_from(const Bytes& data) {
    check(data.size()==32,"expected 32 bytes"); Seed seed{};
    std::copy(data.begin(),data.end(),seed.begin());return seed;
}
uint64_t integer(const std::string& text) {
    uint64_t value{};const auto result=std::from_chars(text.data(),text.data()+text.size(),value);
    check(result.ec==std::errc{} && result.ptr==text.data()+text.size(),"invalid integer");
    return value;
}
std::string hex(const Bytes& data) {
    const char alphabet[]="0123456789abcdef";
    std::string encoded;encoded.reserve(data.size()*2);
    for(auto b:data){encoded+=alphabet[b>>4];encoded+=alphabet[b&15];}
    return encoded;
}
Bytes unhex(const std::string& text) {
    check(text.size()%2==0 && text.size()/2<=file_limit,"invalid hex length");Bytes data;
    auto digit=[](char c)->unsigned {
        if(c>='0'&&c<='9')return unsigned(c-'0');
        if(c>='a'&&c<='f')return unsigned(c-'a')+10;
        if(c>='A'&&c<='F')return unsigned(c-'A')+10;
        throw std::runtime_error("invalid hexadecimal");
    };
    for(size_t i=0;i<text.size();i+=2)data.push_back(uint8_t(digit(text[i])*16+digit(text[i+1])));
    return data;
}
Bytes read_fd(int fd) {
    Bytes data;std::array<uint8_t,8192> buf{};
    for(;;){
        const auto n=::read(fd,buf.data(),buf.size());
        if(n<0 && errno==EINTR)continue;
        check(n>=0,"read failed");
        if(!n)break;
        check(data.size()+size_t(n)<=file_limit,"input too large");
        data.insert(data.end(),buf.begin(),buf.begin()+n);
    }
    return data;
}
void write_fd(int fd,const Bytes& data) {
    for(size_t i=0;i<data.size();) {
        auto n=::write(fd,data.data()+i,data.size()-i);
        if(n<0 && errno==EINTR)continue;
        check(n>0,"write failed");i+=size_t(n);
    }
}
Bytes load(const fs::path& path,const char* error="open input") {
    Descriptor fd(::open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));check(fd.value>=0,error);
    return read_fd(fd.value);
}
void save(const fs::path& path,const Bytes& data,mode_t mode=0644) {
    Descriptor fd(::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,mode));
    check(fd.value>=0,"new output path required");
    try {write_fd(fd.value,data);}
    catch(...){::unlink(path.c_str());throw;}
}
void private_dir(const fs::path& path) {check(::mkdir(path.c_str(),0700)==0,"new private directory required");}
Bytes pack(const Coeffs& key) {
    Bytes out;
    for(auto c:key){out.push_back(uint8_t(c));out.push_back(uint8_t(c>>8));}return out;
}
#ifdef SPARKPQ_PACKED_THRESHOLD
using th::packed_wire::tag_bytes;
unsigned benchmark_recursion() {
    const char* text = std::getenv("SPARKPQ_BENCH_RECURSION");
    const auto k = text ? integer(text) : 0;
    check(k <= 7, "benchmark recursion must be in 0..7");
    return unsigned(k);
}
unsigned proof_version() {
    const char* setting=std::getenv("SPARKPQ_PROOF_VERSION");
    const auto version=setting ? integer(setting) : 2;
    check(version==1 || version==2,"packed proof version must be 1 or 2");
    return unsigned(version);
}
Bytes reviewed_context(Bytes context,unsigned version) {
    // The first format stored the context directly. These approvals authorize
    // JFS1 only. JFS2 records the chosen version in the local device approval.
    if(version==2) context.insert(context.end(),{'J','F','S','2'});
    return context;
}
bool synthetic_cover() {
    const char* mode = std::getenv("SPARKPQ_BENCH_COVER");
    if (!mode || std::string_view(mode) == "periodic") return false;
    check(std::string_view(mode) == "distinct" && benchmark_recursion() > 0, "invalid benchmark cover mode");
    return true;
}
#else
Bytes tag_bytes(const Coeffs& tag) {
    check(tag.size()==128,"tag coefficients");Bytes result(32);
    for(size_t i=0;i<tag.size();++i){
        check(tag[i]<=3,"tag coefficient");
        result[i/4]|=uint8_t(tag[i]<<(2*(i%4)));
    }
    return result;
}
#endif
Coeffs unpack(const Bytes& data) {
    check(data.size()==4*bloom::D,"device public key length");Coeffs out;
    for(size_t i=0;i<data.size();i+=2)out.push_back(data[i]+256u*data[i+1]);
    return out;
}
double elapsed(Clock::time_point start) {return std::chrono::duration<double,std::milli>(Clock::now()-start).count();}

// The controller never reads the device seed files. Each exec receives one
// device directory and its public statement through a private socketpair.
Bytes device_call(const char* mode,const fs::path& keydir,const Seed& chain,const Bytes& input) {
    int pair[2];check(::socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair)==0,"device channel");
    Descriptor parent(pair[0]),child(pair[1]);const auto chain_hex=hex(bytes(chain));
    const auto pid=::fork();check(pid>=0,"fork signer");
    if(pid==0){
        if(::dup2(child.value,STDIN_FILENO)<0 || ::dup2(child.value,STDOUT_FILENO)<0)_exit(120);
        parent.close_now();child.close_now();
        ::execl("/proc/self/exe","sparkpq_threshold_bench",mode,chain_hex.c_str(),keydir.c_str(),
                static_cast<char*>(nullptr));_exit(121);
    }
    child.close_now();
    Bytes response;
    try{
        write_fd(parent.value,input);check(::shutdown(parent.value,SHUT_WR)==0,"device request");
        response=read_fd(parent.value);
    }catch(...){
        parent.close_now();int status;
        while(::waitpid(pid,&status,0)<0 && errno==EINTR){}
        throw;
    }
    int status;pid_t rc;do{rc=::waitpid(pid,&status,0);}while(rc<0&&errno==EINTR);
    check(rc==pid && WIFEXITED(status) && WEXITSTATUS(status)==0,"independent device rejected request");
    return response;
}
void add_field(Bytes& out,const Bytes& field) {
    check(field.size()<=file_limit && out.size()+4+field.size()<=file_limit,"device field size");
    for(unsigned i=0;i<4;++i)out.push_back(uint8_t(field.size()>>(8*i)));
    out.insert(out.end(),field.begin(),field.end());
}
Bytes get_field(const Bytes& in,size_t& off) {
    check(in.size()-off>=4,"short device field");
    uint32_t size=0;for(unsigned i=0;i<4;++i)size|=uint32_t(in[off++])<<(8*i);
    check(size<=in.size()-off,"truncated device field");
    const size_t start=off;off+=size;return {in.begin()+start,in.begin()+off};
}
Bytes signer_request(const wire::Context& ctx,const std::vector<th::FundedCoin>& ring,
                     const wire::Spend& tx,unsigned pos,const Seed& mask) {
#ifdef SPARKPQ_PACKED_THRESHOLD
    Bytes out{'T','4','D','R',uint8_t(tx.version),uint8_t(pos),uint8_t(ring.size())};
#else
    Bytes out{'T','3','D','R',1,uint8_t(pos),uint8_t(ring.size())};
#endif
    add_field(out,wire::encode_context(ctx));
    for(const auto& f:ring)add_field(out,wire::encode_coin(f));
    add_field(out,tag_bytes(tx.input.tag));
    for(const auto& key:tx.auth_keys)add_field(out,pack(key));
    add_field(out,bytes(mask));return out;
}
void device(const std::string& mode,const Seed& chain,const fs::path& dir) {
    const OfflineSuite suite(wire::setup_seed(chain));
    if(mode=="device-release-tracker") {
        const auto descriptor=load(dir/"descriptor.bin");
        const auto approval=dir/"approved-recovery.bin";
        check(load(approval)==descriptor,"device has not approved tracking backup release");
        check(::unlink(approval.c_str())==0,"tracking release approval already consumed");
        auto backup=load(dir/"tracking-share.bin");
        write_fd(STDOUT_FILENO,backup);OPENSSL_cleanse(backup.data(),backup.size());return;
    }
    if(mode=="device-init") {
        private_dir(dir);auto seed=random_seed();auto key=suite.master(seed);
        save(dir/"master.seed",bytes(seed),0600);OPENSSL_cleanse(seed.data(),seed.size());
        OPENSSL_cleanse(key.sk.s.data(),key.sk.s.size());write_fd(STDOUT_FILENO,pack(key.pk));return;
    }
#ifdef SPARKPQ_PACKED_THRESHOLD
    const auto request=packed_device::receive(STDIN_FILENO);
    check(request.size()>=7 && std::equal(request.begin(),request.begin()+4,Bytes{'T','4','D','R'}.begin()),"device request magic");
#else
    const auto request=read_fd(STDIN_FILENO);
    check(request.size()>=7 && std::equal(request.begin(),request.begin()+5,Bytes{'T','3','D','R',1}.begin()),"device request magic");
#endif
    const unsigned pos=request[5],count=request[6];size_t off=7;
    check(pos<2 && count>=1 && count<=th::max_funded_records,"device request dimensions");
    const auto ctx_bytes=get_field(request,off);
    const auto ctx=wire::decode_context(ctx_bytes);check(ctx.chain==chain,"incorrect device chain");
    const auto approved=load(dir/"approved-context.bin","device has no approved spend context");
#ifdef SPARKPQ_PACKED_THRESHOLD
    const unsigned version=request[4];
    check(version==proof_version(),"device does not allow requested proof version");
    check(approved==reviewed_context(ctx_bytes,version),"device has not approved this proof version and spend context");
#else
    check(approved==ctx_bytes,"device has not approved this destination, fee and context");
#endif
    std::vector<th::FundedCoin> ring;
    for(unsigned i=0;i<count;++i)ring.push_back(wire::decode_coin(get_field(request,off)));
    wire::Spend tx;
    const auto packed_tag=get_field(request,off);
#ifdef SPARKPQ_PACKED_THRESHOLD
    tx.version=version;
    tx.input.tag=wire::unpack_tag(packed_tag);
#else
    check(packed_tag.size()==32,"invalid tag");
    for(auto byte:packed_tag)for(unsigned i=0;i<4;++i)tx.input.tag.push_back((byte>>(2*i))&3);
#endif
    tx.input.refreshed=suite.values().commit(wire::refresh(suite,ctx.principal));
    for(auto& key:tx.auth_keys)key=unpack(get_field(request,off));
    const auto& expected=tx.auth_keys[pos];const Seed mask=seed_from(get_field(request,off));
    check(off==request.size(),"trailing device data");
#ifdef SPARKPQ_PACKED_THRESHOLD
    const auto digest=wire::intent_seed(suite,ctx,ring,tx,benchmark_recursion(),synthetic_cover());
#else
    const auto digest=wire::intent_seed(suite,ctx,ring,tx);
#endif
    auto raw=load(dir/"master.seed");auto seed=seed_from(raw);auto key=suite.master(seed);
    OPENSSL_cleanse(raw.data(),raw.size());OPENSSL_cleanse(seed.data(),seed.size());
#ifdef SPARKPQ_PACKED_THRESHOLD
    // A worker releases its public commitment first, then derives its own
    // challenge from the complete ordered set. The process answers only once.
    auto exchange=[](const Seed& local) {
        packed_device::send(STDOUT_FILENO,bytes(local));
        const auto frame=packed_device::receive(STDIN_FILENO);
        bloom::joint::Precommits commitments{};
        check(frame.size()==commitments.size()*local.size(),"invalid commitment round");
        for(size_t i=0;i<commitments.size();++i)
            std::copy_n(frame.begin()+i*local.size(),local.size(),commitments[i].begin());
        return commitments;
    };
    Bytes response;
    try {
        response=bloom::joint::prove_part(pos+1,digest,exchange,[&] {
            return th::approve(suite,key.sk,mask,expected,digest,random_seed());
        },version==2);
        check(!response.empty(),"empty device response");
    } catch(const bloom::joint::Retry&) {
        // An empty response is a retry. The coordinating process discards
        // all parties' precommitments and starts new signer processes.
    }
    OPENSSL_cleanse(key.sk.s.data(),key.sk.s.size());
    packed_device::send(STDOUT_FILENO,response);
#else
    const auto approval=th::approve(suite,key.sk,mask,expected,digest,random_seed());
    OPENSSL_cleanse(key.sk.s.data(),key.sk.s.size());write_fd(STDOUT_FILENO,approval);
#endif
}
fs::path role_dir(const fs::path& root,unsigned role) {return root/("device-"+std::to_string(role));}
void init(const Seed& chain,const fs::path& dir,const fs::path& addressfile) {
    private_dir(dir);const OfflineSuite suite(wire::setup_seed(chain));
    th::Policy roster;
    for(unsigned i=0;i<roster.size();++i)roster[i]=unpack(device_call("device-init",role_dir(dir,i),chain,{}));
    auto root=random_seed();const wallet::OfflineWallet tracker(root,chain,suite);
    const wallet::ThresholdAddress descriptor{tracker.address(),roster};
    const auto address=wallet::encode_threshold_address(descriptor);
    const auto shares=wallet::backup_tracking(suite,descriptor,root);
    for(unsigned i=0;i<shares.size();++i){
        Bytes raw{shares[i].slot};raw.insert(raw.end(),shares[i].binding.begin(),shares[i].binding.end());
        raw.insert(raw.end(),shares[i].value.begin(),shares[i].value.end());
        save(role_dir(dir,i)/"descriptor.bin",address);
        save(role_dir(dir,i)/"tracking-share.bin",raw,0600);OPENSSL_cleanse(raw.data(),raw.size());
    }
    save(dir/"tracking.seed",bytes(root),0600);OPENSSL_cleanse(root.data(),root.size());
    save(dir/"address.bin",address);save(addressfile,address);
}
void recover_tracker(const Seed& chain,const fs::path& dir,unsigned a,unsigned b) {
    check(a<3 && b<3 && a!=b,"two different backup roles required");
    check(!fs::exists(dir/"tracking.seed"),"refuse to overwrite existing tracking key");
    const OfflineSuite suite(wire::setup_seed(chain));
    const auto descriptor=wallet::decode_threshold_address(load(dir/"address.bin"));
    auto request_share=[&](unsigned role) {
        auto raw=device_call("device-release-tracker",role_dir(dir,role),chain,{});
        check(raw.size()==65 && raw[0]==role+1,"unexpected backup share");
        wallet::TrackingShare share;share.slot=raw[0];
        std::copy_n(raw.begin()+1,32,share.binding.begin());
        std::copy_n(raw.begin()+33,32,share.value.begin());
        OPENSSL_cleanse(raw.data(),raw.size());return share;
    };
    const auto share_a=request_share(a),share_b=request_share(b);
    wallet::Root restored{};
    check(wallet::recover_tracking_root(suite,descriptor,share_a,share_b,restored),"tracking backup validation failed");
    auto encoded=bytes(restored);OPENSSL_cleanse(restored.data(),restored.size());
    save(dir/"tracking.seed",encoded,0600);OPENSSL_cleanse(encoded.data(),encoded.size());
    std::cout<<"Restored descriptor-matched tracking key from two explicit device backups\n";
}
void pay(const Seed& chain,const fs::path& addressfile,const fs::path& outfile) {
    const OfflineSuite suite(wire::setup_seed(chain));const auto addr=wallet::decode_threshold_address(load(addressfile));
    const auto start=Clock::now();const auto payment=wallet::pay_threshold(suite,chain,addr,wire::fixed_principal);
    const auto encoded=wire::encode_coin(payment.funded);const double ms=elapsed(start);save(outfile,encoded);
    std::cout<<"funded_coin_bytes,pay_ms\n"<<encoded.size()<<","<<ms<<"\n";
}
struct Proposal {
    wire::Context ctx;
    fs::path private_root,output;
    std::array<unsigned,2> slots;
    size_t index;
    std::vector<th::FundedCoin> ring;
};
void spend(const Proposal& p) {
    const OfflineSuite suite(wire::setup_seed(p.ctx.chain));
    check(p.slots[0]<3 && p.slots[1]<3 && p.slots[0]!=p.slots[1],"two distinct devices required");
    check(p.index<p.ring.size(),"ring index");
    const auto begin=Clock::now();
    const auto address=wallet::decode_threshold_address(load(p.private_root/"address.bin"));
    const auto tracker=wallet::OfflineWallet(seed_from(load(p.private_root/"tracking.seed")),p.ctx.chain,suite);
    const auto owned=wallet::recover_threshold(suite,tracker,address.roster,p.ring.at(p.index));
    check(owned.has_value(),"recipient recovery rejected");
    th::MaskWitness masks{};masks.slots=p.slots;
    wire::Spend tx{};
#ifdef SPARKPQ_PACKED_THRESHOLD
    tx.version=proof_version();
    tx.input.tag=th::packed::tag(suite,owned->owner.coin,owned->owner.secret);
#else
    tx.input.tag=suite.tag(owned->owner.secret);
#endif
    const auto opening=wire::refresh(suite,p.ctx.principal);
    tx.input.refreshed=suite.values().commit(opening);
    for(unsigned j=0;j<2;++j) {
        masks.note_masks[j]=owned->masks.at(p.slots[j]);
        masks.auth_masks[j]=random_seed();
        tx.auth_keys[j]=suite.diversify(address.roster.at(p.slots[j]),masks.auth_masks[j]);
    }
#ifdef SPARKPQ_PACKED_THRESHOLD
    const auto k=benchmark_recursion();
    const auto synthetic=synthetic_cover();
    const auto digest=wire::intent_seed(suite,p.ctx,p.ring,tx,k,synthetic);
    const auto domain=hex(bytes(p.ctx.chain));
    const auto request0=signer_request(p.ctx,p.ring,tx,0,masks.auth_masks[0]);
    const auto request1=signer_request(p.ctx,p.ring,tx,1,masks.auth_masks[1]);
    unsigned attempts=0;
    for(;;) {
        check(++attempts<=4096,"joint signing retry limit exceeded");
        packed_device::Worker first(domain,role_dir(p.private_root,p.slots[0]));
        packed_device::Worker second(domain,role_dir(p.private_root,p.slots[1]));
        first.write(request0);
        second.write(request1);
        try {
            // Fetch both device commitments before starting the membership
            // prover so that a missing operator approval fails promptly.
            const auto device0=seed_from(first.read()), device1=seed_from(second.read());
            Seed common{};
            auto exchange=[&](const Seed& local) {
                bloom::joint::Precommits commitments{local,device0,device1};
                Bytes all;
                for(const auto& seed:commitments) all.insert(all.end(),seed.begin(),seed.end());
                first.write(all);
                second.write(all);
                common=bloom::joint::challenge(digest,commitments);
                return commitments;
            };
            std::array<Bytes,3> bodies;
            bodies[0]=bloom::joint::prove_part(0,digest,exchange,[&] {
                return th::packed::sign_member(suite,p.ring,{p.index,owned->owner,opening},
                        tx.input,tx.auth_keys,masks,bytes(digest),random_seed(),k,synthetic,tx.version==2);
            },tx.version==2);
            bodies[1]=first.read();
            bodies[2]=second.read();
            first.finish();
            second.finish();
            if(bodies[1].empty() || bodies[2].empty()) throw bloom::joint::Retry();
            tx.input.proof=wire::encode_proof(common,bodies,tx.version);
            break;
        } catch(const bloom::joint::Retry&) {
            // Worker destructors cancel and reap both peers before the next
            // attempt, even if one peer is still waiting for a round message.
        }
    }
#else
    const auto digest=wire::intent_seed(suite,p.ctx,p.ring,tx);
    const auto auth_start=Clock::now();
    for(unsigned j=0;j<2;++j) {
        const auto request=signer_request(p.ctx,p.ring,tx,j,masks.auth_masks[j]);
        tx.approvals[j]=device_call("device-reviewed",role_dir(p.private_root,p.slots[j]),p.ctx.chain,request);
    }
    const auto auth_ms=elapsed(auth_start);const auto open_start=Clock::now();
    tx.input.proof=th::sign_member(suite,p.ring,{p.index,owned->owner,opening},tx.input,tx.auth_keys,
                                   masks,bytes(digest),random_seed());
    const double member_ms=elapsed(open_start);
#endif
    const auto encoded=wire::encode_spend(tx);const double prove_ms=elapsed(begin);
    const auto vstart=Clock::now();const auto decoded=wire::decode_spend(encoded);
#ifdef SPARKPQ_PACKED_THRESHOLD
    check(wire::verify_benchmark(suite,p.ctx,p.ring,decoded,k,synthetic),"complete public verifier rejected joint spend");
#else
    check(wire::verify(suite,p.ctx,p.ring,decoded),"complete public verifier rejected spend");
#endif
    const double verify_ms=elapsed(vstart);save(p.output,encoded);
#ifdef SPARKPQ_PACKED_THRESHOLD
    const size_t positions=size_t(bloom::D)<<(3*k);
    const auto proof=wire::decode_proof(decoded.input.proof);
    std::cout<<"proof_version,ring_notes,column_positions,cover,member_body_bytes,device0_body_bytes,device1_body_bytes,proof_bytes,wire_bytes,attempts,prove_ms,verify_ms,tag\n";
    std::cout<<unsigned(proof.version)<<","<<p.ring.size()<<","<<positions<<","<<(synthetic?"distinct":"periodic")<<","
             <<proof.bodies[0].size()<<","<<proof.bodies[1].size()<<","<<proof.bodies[2].size()<<","<<tx.input.proof.size()<<","<<encoded.size()
             <<","<<attempts<<","<<prove_ms<<","<<verify_ms<<","<<hex(tag_bytes(tx.input.tag))<<"\n";
#else
    std::cout<<"ring_notes,proof_member_bytes,approval0_bytes,approval1_bytes,wire_bytes,device_ms,member_ms,prove_ms,verify_ms,tag\n";
    std::cout<<p.ring.size()<<","<<tx.input.proof.size()<<","<<tx.approvals[0].size()<<","<<tx.approvals[1].size()
             <<","<<encoded.size()<<","<<auth_ms<<","<<member_ms<<","<<prove_ms<<","<<verify_ms<<","<<hex(tag_bytes(tx.input.tag))<<"\n";
#endif
}
void controls(const wire::Context& ctx,const std::vector<th::FundedCoin>& ring,const fs::path& frame) {
    const OfflineSuite suite(wire::setup_seed(ctx.chain));const auto good=wire::decode_spend(load(frame));
#ifdef SPARKPQ_PACKED_THRESHOLD
    const auto k=benchmark_recursion();
    const auto synthetic=synthetic_cover();
    auto verify=[&](const wire::Context& context,const wire::Spend& tx) {
        return wire::verify_benchmark(suite,context,ring,tx,k,synthetic);
    };
    check(verify(ctx,good),"positive joint control rejected");
    const auto proof=wire::decode_proof(good.input.proof);
    auto altered=proof;
    altered.shared[0]^=1;
    auto bad=good;
    bad.input.proof=wire::encode_proof(altered.shared,altered.bodies,proof.version);
    check(!verify(ctx,bad),"modified joint challenge accepted");
    for(size_t i=0;i<proof.bodies.size();++i) {
        altered=proof;
        altered.bodies[i].back()^=1;
        bad.input.proof=wire::encode_proof(altered.shared,altered.bodies,proof.version);
        check(!verify(ctx,bad),"modified response accepted");
    }
    altered=proof;
    altered.bodies[2]=altered.bodies[1];
    bad.input.proof=wire::encode_proof(altered.shared,altered.bodies,proof.version);
    check(!verify(ctx,bad),"duplicated device response accepted");
    bad=good;
    bad.version=3-proof.version;
    bad.input.proof=wire::encode_proof(proof.shared,proof.bodies,bad.version);
    check(!verify(ctx,bad),"proof accepted after version relabeling");
    bad=good;
    bad.auth_keys[1]=bad.auth_keys[0];
    check(!verify(ctx,bad),"duplicate authorization key accepted");
    bad=good;
    bad.input.tag[0]^=1;
    check(!verify(ctx,bad),"different nullifier accepted");
    auto changed=ctx;
    changed.previous_root[0]^=1;
    check(!verify(changed,good),"different root accepted");
    changed=ctx;
    changed.destination.back()^=1;
    check(!verify(changed,good),"different exit accepted");
    if(k) check(!wire::verify(suite,ctx,ring,good),"ledger verifier accepted benchmark cover");
    std::cout<<"PASS shared challenge, three response bodies, duplicate signer, tag and context controls\n";
#else
    check(wire::verify(suite,ctx,ring,good),"control positive");
    auto bad=good;bad.approvals[1].clear();check(!wire::verify(suite,ctx,ring,bad),"single device accepted");
    bad=good;bad.approvals[1]=bad.approvals[0];check(!wire::verify(suite,ctx,ring,bad),"duplicate approval accepted");
    bad=good;bad.auth_keys[1]=bad.auth_keys[0];check(!wire::verify(suite,ctx,ring,bad),"duplicate role key accepted");
    auto changed=ctx;changed.previous_root[0]^=1;check(!wire::verify(suite,changed,ring,good),"different root accepted");
    changed=ctx;changed.destination.back()^=1;check(!wire::verify(suite,changed,ring,good),"different exit accepted");
    std::cout<<"PASS complete public spend and five negative approval/transaction controls\n";
#endif
}
std::vector<th::FundedCoin> read_ring(int argc,char** argv,int start) {
    std::vector<th::FundedCoin> ring;
    for(int i=start;i<argc;++i)ring.push_back(wire::decode_coin(load(argv[i])));
    check(!ring.empty(),"empty ring");return ring;
}
void run(int argc,char** argv) {
    check(argc>=2,"usage: sparkpq_threshold_bench init|pay|spend|spendctx|controls|inspect ...");
    const std::string mode=argv[1];
#ifdef SPARKPQ_PACKED_THRESHOLD
    const bool signing_device=(mode=="device-joint");
#else
    const bool signing_device=(mode=="device-reviewed");
#endif
    if((mode=="device-init"||signing_device||mode=="device-release-tracker") && argc==4)device(mode,seed_from(unhex(argv[2])),argv[3]);
    else if(mode=="init" && argc==5)init(seed_from(unhex(argv[2])),argv[3],argv[4]);
    else if(mode=="approve-recovery" && argc==4) {
        const fs::path device_dir=argv[2];const auto addr=load(argv[3]);
        check(load(device_dir/"descriptor.bin")==addr,"unexpected tracking backup descriptor");
        save(device_dir/"approved-recovery.bin",addr,0600);
        std::cout<<"Approved one release of this device's tracking backup\n";
    }
    else if(mode=="recover-tracker" && argc==6) {
        const auto a=integer(argv[4]),b=integer(argv[5]);check(a<3&&b<3,"role index");
        recover_tracker(seed_from(unhex(argv[2])),argv[3],unsigned(a),unsigned(b));
    }
    else if(mode=="pay" && argc==5)pay(seed_from(unhex(argv[2])),argv[3],argv[4]);
    else if(mode=="approve-context" && argc==6) {
        const auto encoded=load(argv[3]);const auto ctx=wire::decode_context(encoded);
        check(ctx.destination==unhex(argv[4]) && ctx.fee==integer(argv[5]),"device operator destination or fee mismatch");
#ifdef SPARKPQ_PACKED_THRESHOLD
        const auto version=proof_version();
        save(fs::path(argv[2])/"approved-context.bin",reviewed_context(encoded,version),0600);
        std::cout<<"Approved JFS"<<version<<" public principal ";
#else
        save(fs::path(argv[2])/"approved-context.bin",encoded,0600);
        std::cout<<"Approved public principal ";
#endif
        std::cout<<ctx.principal<<", fee "<<ctx.fee<<", script "<<hex(ctx.destination)<<"\n";
    }
    else if((mode=="spend" && argc>=13)||((mode=="spendctx"||mode=="spendctx-reviewed") && argc>=9)){
        Proposal p;
        if(mode!="spend")p.ctx=wire::decode_context(load(argv[2]));
        p.private_root=argv[3];const auto a=integer(argv[4]),b=integer(argv[5]);check(a<3&&b<3,"role index");
        p.slots={unsigned(a),unsigned(b)};p.index=integer(argv[6]);
        if(mode=="spend") {
            p.ctx.chain=seed_from(unhex(argv[2]));p.ctx.previous_root=seed_from(unhex(argv[7]));
            p.ctx.principal=wire::fixed_principal;p.ctx.fee=integer(argv[8]);p.ctx.destination=unhex(argv[9]);
            p.output=argv[10];std::istringstream ins(argv[11]);std::string part;
            while(std::getline(ins,part,','))p.ctx.prevouts.push_back(seed_from(unhex(part)));
            p.ring=read_ring(argc,argv,12);
        }else{p.output=argv[7];p.ring=read_ring(argc,argv,8);}
        spend(p);
    }else if(mode=="controls"&&argc>=5)controls(wire::decode_context(load(argv[2])),read_ring(argc,argv,4),argv[3]);
    else if(mode=="inspect"&&argc==3)std::cout<<hex(tag_bytes(wire::decode_spend(load(argv[2])).input.tag))<<"\n";
    else throw std::runtime_error("invalid benchmark arguments");
}
}
int main(int argc,char** argv) {
    try {run(argc,argv);return 0;}
    catch(const std::exception& error){std::cerr<<error.what()<<"\n";return 1;}
}
