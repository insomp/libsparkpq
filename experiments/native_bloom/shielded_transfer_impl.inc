// Compiled for distinct consensus wire versions. Keep legacy framing,
// transcript domains and the version-specific coin/role relations explicit.
#ifdef SPARKPQ_TRANSFER_V8
#include "shielded_transfer_v8.hpp"
#include "shielded_note_v6.hpp"
#include "shielded_member_v8.hpp"
#include "shielded_joint_v8.hpp"
#include "shielded_values_v8.hpp"
#elif defined(SPARKPQ_TRANSFER_V7)
#include "shielded_transfer_v7.hpp"
#include "shielded_note_v6.hpp"
#include "shared_tx_v7.hpp"
#include "shielded_joint_v7.hpp"
#elif defined(SPARKPQ_TRANSFER_V6)
#include "shielded_transfer_v6.hpp"
#include "shielded_note_v6.hpp"
#else
#include "shielded_transfer.hpp"
#include "shielded_note.hpp"
#endif
#include "joint_challenge.hpp"
#include "packed_device_channel.hpp"
#include "threshold_approval.hpp"
#include "threshold_framing.hpp"
#include <algorithm>
#include <chrono>
#include <fcntl.h>
#include <set>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef SPARKPQ_TRANSFER_V8
namespace sparkpq::shielded::v8::transfer {
namespace member = v6::member;
#elif defined(SPARKPQ_TRANSFER_V7)
namespace sparkpq::shielded::v7::transfer {
namespace member = v6::member;
namespace values = v6::values;
#elif defined(SPARKPQ_TRANSFER_V6)
namespace sparkpq::shielded::v6::transfer {
#else
namespace sparkpq::shielded::transfer {
#endif
namespace {
namespace th=native_bloom::threshold;
#ifdef SPARKPQ_TRANSFER_V6
namespace wallet=sparkpq::shielded::v6::wallet;
#ifdef SPARKPQ_TRANSFER_V8
constexpr auto frame_magic="S1T8", request_magic="S8DR", worker_command="s8-device-worker";
constexpr auto transfer_domain="SparkPQ/one-input/typed-fee-transfer/v8";
#elif defined(SPARKPQ_TRANSFER_V7)
constexpr auto frame_magic="S3T3", request_magic="S7DR", worker_command="s7-device-worker";
constexpr auto transfer_domain="SparkPQ/three-asset/shared-fold-transfer/v7";
#else
constexpr auto frame_magic="S3T2", request_magic="S6DR", worker_command="s6-device-worker";
constexpr auto member_domain="SparkPQ/three-asset/member-part/v2";
constexpr auto balance_domain="SparkPQ/three-asset/authorized-balance/v2";
constexpr auto transfer_domain="SparkPQ/three-asset/shielded-transfer/v2";
#endif
#else
namespace wallet=native_bloom::wallet;
constexpr auto frame_magic="S3T1", request_magic="S3DR", worker_command="s3-device-worker";
constexpr auto member_domain="SparkPQ/three-asset/member-part/v1";
constexpr auto balance_domain="SparkPQ/three-asset/authorized-balance/v1";
constexpr auto transfer_domain="SparkPQ/three-asset/shielded-transfer/v1";
#endif
using th::framing::Writer;
using th::framing::Reader;
using th::framing::require;
using th::framing::nonzero;
using th::framing::digest;
using Clock=std::chrono::steady_clock;
using Hashes=std::array<Seed,3>;
#if defined(SPARKPQ_TRANSFER_V7) && !defined(SPARKPQ_TRANSFER_V8)
constexpr size_t membership_max=3*256*1024;
#else
constexpr size_t membership_max=256*1024;
#endif
constexpr std::array<size_t,3> response_caps{256*1024,128*1024,128*1024};

Seed fresh_seed() {
    Seed out{};
    size_t offset=0;
    while(offset<out.size()) {
        const auto n=::getrandom(out.data()+offset,out.size()-offset,0);
        if(n<0 && errno==EINTR) continue;
        require(n>0,"shielded proof randomness unavailable");
        offset+=size_t(n);
    }
    return out;
}

std::string hex(const Seed& seed) {
    constexpr char table[]="0123456789abcdef";
    std::string out;
    for(auto b:seed){out+=table[b>>4];out+=table[b&15];}
    return out;
}

template<typename T> struct Wipe {
    T& value;
    ~Wipe(){volatile uint8_t* p=value.data(); for(size_t i=0;i<value.size();++i)p[i]=0;}
};

void check_commitment(const Commitment& c) {
    for(size_t i=0;i<c.size();i+=2)
        require(uint32_t(c[i])+(uint32_t(c[i+1])<<8)<bloom::P,"noncanonical typed commitment");
}

void public_fields(Writer& out,const Transfer& tx) {
#ifdef SPARKPQ_TRANSFER_V8
    require(tx.fee_asset < 3 && tx.fee > 0, "invalid fee asset or zero fee");
    out.number(tx.fee_asset, 1);
#else
    require(tx.fee<=native_bloom::MAX_AMOUNT,"shielded fee range");
#endif
    out.number(tx.fee,8);
    std::set<Coeffs> tags;
    for(size_t i=0;i<tx.nullifiers.size();++i) {
        const auto& n=tx.nullifiers[i];
        require(n.size()==bloom::D && tags.insert(n).second,"missing or duplicate transfer nullifier");
#ifdef SPARKPQ_TRANSFER_V6
        out.raw(member::pack_tag(n));
#else
        for(auto c:n){require(c<=255,"nullifier octet");out.number(c,1);}
#endif
        check_commitment(tx.refreshed[i]);
        out.raw(tx.refreshed[i]);
    }
    require(tx.auth_keys[0]!=tx.auth_keys[1],"duplicate shielded device key");
    for(const auto& key:tx.auth_keys)out.key(key);
    std::set<Coeffs> output_keys;
    for(const auto& output:tx.outputs) {
        require(output_keys.insert(output.coin.key).second,"duplicate shielded output key");
        out.raw(wallet::encode_shielded_note(output));
    }
}

values::Commitments commitments(const Transfer& tx) {
    values::Commitments result{};
    std::copy(tx.refreshed.begin(),tx.refreshed.end(),result.begin());
    for(size_t i=0;i<tx.outputs.size();++i){
        const auto& c=tx.outputs[i].coin.commitment;
        for(size_t j=0;j<c.size();++j){
            require(c[j]<bloom::P,"noncanonical output commitment");
            result[tx.refreshed.size()+i][2*j]=uint8_t(c[j]); result[tx.refreshed.size()+i][2*j+1]=uint8_t(c[j]>>8);
        }
    }
    return result;
}

#ifndef SPARKPQ_TRANSFER_V7
Seed member_intent(const Seed& base,size_t i) {
    Writer w;w.header(member_domain);w.raw(base);w.number(i,1);
    return digest(w.data);
}

Hashes member_hashes(const std::array<Bytes,3>& members) {
    Hashes h{};
    for(size_t i=0;i<members.size();++i){
        require(!members[i].empty()&&members[i].size()<=membership_max,"shielded membership length");
        h[i]=digest(members[i]);
    }
    return h;
}

Seed joint_intent(const Seed& base,const Hashes& membership) {
    Writer w;w.header(balance_domain);w.raw(base);
    for(const auto& h:membership)w.raw(h);
    return digest(w.data);
}

bool verify_joint(const OfflineSuite& suite,const Transfer& tx,const Seed& authorized) {
    const auto notes=commitments(tx);
    return bloom::joint::verify(authorized,tx.common,[&](size_t i) {
        if(tx.responses[i].empty()||tx.responses[i].size()>response_caps[i])return false;
        if(i==0) return values::verify_balance(authorized,tx.fee,notes,tx.responses[0]);
        return th::verify_approval(suite,tx.auth_keys[i-1],authorized,tx.responses[i]);
    },true);
}

#endif

Seed read_seed(const std::filesystem::path& name) {
    const int fd=::open(name.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    require(fd>=0,"shielded device key or approved intent missing");
    Seed result{};
    struct stat st{};
    bool valid=::fstat(fd,&st)==0 && S_ISREG(st.st_mode) && !(st.st_mode&077) &&
               st.st_size==static_cast<off_t>(result.size());
    size_t off=0;
    while(valid && off<result.size()){
        const auto n=::read(fd,result.data()+off,result.size()-off);
        if(n<0 && errno==EINTR)continue;
        if(n<=0){valid=false;break;}
        off+=size_t(n);
    }
    ::close(fd);
    require(valid,"invalid shielded device input file");
    return result;
}

#ifndef SPARKPQ_TRANSFER_V7
Bytes request(size_t slot,const Seed& base,const Hashes& hashes,const AuthKeys& keys,const Seed& mask) {
    Writer w;w.header(request_magic);w.number(slot,1);w.raw(base);
    for(const auto& h:hashes)w.raw(h);
    for(const auto& key:keys)w.key(key);
    w.raw(mask);return std::move(w.data);
}

#endif

Seed receive_seed(packed_device::Worker& peer) {
    const auto frame=peer.read();
    require(frame.size()==32,"device rejected or sent an invalid commitment");
    Seed result{};std::copy(frame.begin(),frame.end(),result.begin());return result;
}

void check_suite(const OfflineSuite& suite,const Context& ctx) {
    require(suite.seed()==OfflineSuite::suite_id(wallet::shielded_wallet_domain(ctx.chain)),
            "shielded suite does not match transaction chain");
}

void different_note_keys(const std::vector<FundedCoin>& ledger,const Transfer& tx) {
    for(const auto& old:ledger) for(const auto& output:tx.outputs)
        require(old.coin.key!=output.coin.key,"output ownership key already funded");
}
} // namespace

Bytes encode(const Transfer& tx) {
    Writer w;w.header(frame_magic);
    public_fields(w,tx);
#ifdef SPARKPQ_TRANSFER_V7
    w.field(tx.membership, membership_max);
#else
    for(const auto& b:tx.members)w.field(b,membership_max);
#endif
    w.raw(tx.common);
    for(size_t i=0;i<tx.responses.size();++i)w.field(tx.responses[i],response_caps[i]);
    require(w.data.size()<=wire_limit,"shielded transaction wire limit");
    return std::move(w.data);
}

Transfer decode(const Bytes& data) {
    require(data.size()<=wire_limit,"shielded transaction wire limit");
    Reader r{data};r.header(frame_magic);
    Transfer tx;
#ifdef SPARKPQ_TRANSFER_V8
    tx.fee_asset = static_cast<uint8_t>(r.number(1));
#endif
    tx.fee=r.number(8);
    for(size_t i=0;i<tx.nullifiers.size();++i){
#ifdef SPARKPQ_TRANSFER_V6
        member::PackedTag packed{};
        const auto bytes=r.take(packed.size());
        std::copy(bytes.begin(),bytes.end(),packed.begin());
        tx.nullifiers[i]=member::unpack_tag(packed);
#else
        const auto n=r.take(bloom::D);tx.nullifiers[i].assign(n.begin(),n.end());
#endif
        const auto c=r.take(tx.refreshed[i].size());std::copy(c.begin(),c.end(),tx.refreshed[i].begin());
    }
    for(auto& key:tx.auth_keys)key=r.key();
    for(auto& out:tx.outputs){
        const auto b=r.take(wallet::shielded_note_bytes);
        out=wallet::decode_shielded_note(Bytes(b.begin(),b.end()));
    }
#ifdef SPARKPQ_TRANSFER_V7
    tx.membership = r.field(membership_max);
#else
    for(auto& b:tx.members)b=r.field(membership_max);
#endif
    tx.common=r.seed();
    for(size_t i=0;i<tx.responses.size();++i)tx.responses[i]=r.field(response_caps[i]);
    r.end();
    Writer checked;
    public_fields(checked,tx);
    return tx;
}

Seed intent(const Context& ctx,size_t count,const Seed& headers,const Transfer& tx) {
    require(nonzero(ctx.chain)&&nonzero(ctx.previous_root)&&nonzero(ctx.prevout_id)&&count>=tx.nullifiers.size(),
            "shielded transfer context");
    Writer w;w.header(transfer_domain);
    w.raw(ctx.chain);w.raw(ctx.previous_root);w.raw(ctx.prevout_id);w.number(count,8);w.raw(headers);
    public_fields(w,tx);return digest(w.data);
}

void approve_device(const std::filesystem::path& directory,const Seed& base) {
    require(nonzero(base),"empty approval digest");
    const auto file=directory/("shielded-approved-"+hex(base));
    const int fd=::open(file.c_str(),O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0 && errno==EEXIST) { require(read_seed(file)==base,"wrong stored approval");return; }
    require(fd>=0,"cannot record approved shielded intent");
    size_t off=0;
    while(off<base.size()) {
        const auto n=::write(fd,base.data()+off,base.size()-off);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)break;
        off+=size_t(n);
    }
    if(::close(fd)!=0 || off!=base.size()) {
        ::unlink(file.c_str());throw std::runtime_error("incomplete shielded intent approval");
    }
}

#ifdef SPARKPQ_TRANSFER_V7
#include "shielded_transfer_v7_core.inc"
#else
void run_device(const Seed& chain,const std::filesystem::path& directory) {
    auto raw=packed_device::receive(STDIN_FILENO);
    Wipe wipe_request{raw};
    Reader r{raw};r.header(request_magic);
    const size_t slot=r.number(1);require(slot<2,"shielded device slot");
    const auto base=r.seed();
    require(read_seed(directory/("shielded-approved-"+hex(base)))==base,"unapproved shielded intent");
    Hashes h;for(auto& seed:h)seed=r.seed();
    const AuthKeys keys{r.key(),r.key()};require(keys[0]!=keys[1],"duplicate role key");
    auto mask=r.seed();Wipe wipe_mask{mask};r.end();
    const auto authorized=joint_intent(base,h);
    OfflineSuite suite(wallet::shielded_wallet_domain(chain));
    auto secret=read_seed(directory/"master.seed");Wipe wipe_seed{secret};
    auto key=suite.master(secret);Wipe wipe_key{key.sk.s};
    const auto exchange=[](const Seed& local){
        packed_device::send(STDOUT_FILENO,Bytes(local.begin(),local.end()));
        const auto b=packed_device::receive(STDIN_FILENO);
        Reader r{b};bloom::joint::Precommits all{};for(auto& x:all)x=r.seed();r.end();
        return all;
    };
    Bytes body;
    try {
        body=bloom::joint::prove_part(slot+1,authorized,exchange,[&]{
            return th::approve(suite,key.sk,mask,keys[slot],authorized,fresh_seed());
        },true);
    }catch(const bloom::joint::Retry&) {}
    packed_device::send(STDOUT_FILENO,body);
}

Stats prove_benchmark(const OfflineSuite& suite,const Context& ctx,const std::vector<FundedCoin>& real,
                      size_t count,const Seed& headers,const RingFor& ring_for,Transfer& tx,
                      const Witnesses& witnesses,const OutputOpenings& outputs,const Devices& devices) {
    check_suite(suite,ctx);different_note_keys(real,tx);
    const auto base=intent(ctx,count,headers,tx);
    require(!std::filesystem::equivalent(devices.directories[0],devices.directories[1]),
            "two independent device directories required");
    auto next=tx;
    const auto amounts=commitments(next);
    values::Openings openings{};
    std::copy(outputs.begin(),outputs.end(),openings.begin()+3);
    for(size_t i=0;i<outputs.size();++i)
        require(values::commit(outputs[i])==amounts[3+i],"shielded output opening mismatch");
    Stats stats;
    const auto start=Clock::now();
    for(size_t i=0;i<3;++i) {
        const auto& w=witnesses[i];require(w.index<real.size()&&w.index<count,"funded input index");
        openings[i]=w.refreshed;
        require(values::commit(w.refreshed)==next.refreshed[i],"wrong refreshed opening");
        const auto& note=real[w.index];
        for(size_t j=0;j<2;++j) {
            require(w.masks.auth_masks[j]==devices.auth_masks[j] && w.masks.slots[j]<note.roles.size(),
                    "mismatched device and membership masks");
            const auto left=suite.diversify(note.roles[w.masks.slots[j]],devices.auth_masks[j]);
            auto right=suite.diversify(next.auth_keys[j],w.masks.note_masks[j]);
#ifdef SPARKPQ_TRANSFER_V6
            right=suite.diversify(right,w.address_masks[j]);
#endif
            require(left==right,"requested device does not control this funded note role");
        }
        const auto ring=ring_for(next.refreshed[i],next.auth_keys);
        next.members[i]=member::sign_ring(suite,ring,headers,count,real[w.index],next.nullifiers[i],
                next.refreshed[i],next.auth_keys,w,member_intent(base,i),fresh_seed());
    }
    const auto h=member_hashes(next.members);
    const auto authorized=joint_intent(base,h);
    const auto network=hex(ctx.chain);
    auto a=request(0,base,h,next.auth_keys,devices.auth_masks[0]);
    auto b=request(1,base,h,next.auth_keys,devices.auth_masks[1]);
    Wipe wipe_a{a};Wipe wipe_b{b};
    const auto joint_start=Clock::now();
    stats.membership_ms=std::chrono::duration<double,std::milli>(joint_start-start).count();
    for(;;) {
        require(++stats.joint_attempts<=4096,"shielded signer retry limit");
        packed_device::Worker first(network,devices.directories[0],devices.executable,worker_command);
        packed_device::Worker second(network,devices.directories[1],devices.executable,worker_command);
        first.write(a);second.write(b);
        const auto one=receive_seed(first),two=receive_seed(second);
        try {
            auto exchange=[&](const Seed& local) {
                bloom::joint::Precommits all{local,one,two};
                Writer frame;for(const auto& t:all)frame.raw(t);
                first.write(frame.data);second.write(frame.data);
                next.common=bloom::joint::challenge(authorized,all);
                return all;
            };
            next.responses[0]=bloom::joint::prove_part(0,authorized,exchange,[&]{
                return values::prove_balance(authorized,next.fee,amounts,openings,fresh_seed());
            },true);
            next.responses[1]=first.read();next.responses[2]=second.read();
            first.finish();second.finish();
            if(next.responses[1].empty()||next.responses[2].empty())throw bloom::joint::Retry();
            break;
        }catch(const bloom::joint::Retry&) {
            // Any rejected masked response discards all three joint transcripts.
        }
    }
    require(verify_joint(suite,next,authorized),"joint authorization failed");
    require(encode(next).size()<=wire_limit,"shielded payment frame too large");
    stats.joint_ms=std::chrono::duration<double,std::milli>(Clock::now()-joint_start).count();
    tx=std::move(next);return stats;
}

Stats prove(const OfflineSuite& suite,const Context& ctx,const std::vector<FundedCoin>& ledger,Transfer& tx,
            const Witnesses& w,const OutputOpenings& outputs,const Devices& devices) {
    return prove_benchmark(suite,ctx,ledger,ledger.size(),member::header_digest(ledger),
                          [&](const auto& c,const auto& a){return member::ring(ledger,c,a);},
                          tx,w,outputs,devices);
}

bool verify_benchmark(const OfflineSuite& suite,const Context& ctx,size_t count,const Seed& headers,
                      const RingFor& ring_for,const Transfer& tx) {
    try {
        check_suite(suite,ctx);
        const auto base=intent(ctx,count,headers,tx);
        const auto authorized=joint_intent(base,member_hashes(tx.members));
        // Reject a wrong device, balance or spend context before large ring folds.
        if(!verify_joint(suite,tx,authorized))return false;
        for(size_t i=0;i<3;++i){
            const auto ring=ring_for(tx.refreshed[i],tx.auth_keys);
            if(!member::verify_ring(suite,ring,headers,count,tx.nullifiers[i],tx.refreshed[i],
                                    tx.auth_keys,member_intent(base,i),tx.members[i]))return false;
        }
        return true;
    }catch(const std::exception&){return false;}
}

bool verify(const OfflineSuite& suite,const Context& ctx,const std::vector<FundedCoin>& ledger,const Transfer& tx) {
    try {
        different_note_keys(ledger,tx);
        return verify_benchmark(suite,ctx,ledger.size(),member::header_digest(ledger),
                    [&](const auto& c,const auto& a){return member::ring(ledger,c,a);},tx);
    }catch(const std::exception&){return false;}
}
#endif
} // namespace sparkpq::shielded::transfer
