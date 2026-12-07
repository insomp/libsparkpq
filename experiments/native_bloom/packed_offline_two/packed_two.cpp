// Research driver for the pinned 512-byte packed input format.
#define main packed_upstream_main
#include "packed_bench_with_wallet.inc"
#undef main
#include "packed_scale_cover.hpp"
#include <filesystem>
#include <fstream>
#include <set>
#include <sys/random.h>
#include <cerrno>

namespace fs=std::filesystem;
namespace {
constexpr size_t members=64, rank=8, round_bits=8, words=4*D;

constexpr Amount input_value=12345678, fee=1000;
constexpr size_t envelope_size=1701, tag_size=D, base_bytes=3*D*2;
constexpr Profile profile{"binary-reference",0,16,40,24,false,false,false};
Bytes read_exact(const fs::path& path,size_t width) {
    check(fs::file_size(path)==width,"unexpected file size");
    std::ifstream f(path,std::ios::binary);
    Bytes b(width);
    f.read(reinterpret_cast<char*>(b.data()),b.size());
    check(bool(f),"read");
    return b;
}
void save(const fs::path& path,const Bytes& b) {
    std::ofstream f(path,std::ios::binary);
    f.write(reinterpret_cast<const char*>(b.data()),b.size());
    check(bool(f),"write");
}
uint16_t field(const Bytes& b,size_t idx) {
    uint16_t x=uint16_t(b.at(2*idx))|(uint16_t(b.at(2*idx+1))<<8);
    check(x<P,"noncanonical public coefficient");
    return x;
}
PolyVec fields(const Bytes& b,size_t start,size_t n) {
    PolyVec polys(n);
    for(size_t i=0;i<n;++i)for(size_t j=0;j<D;++j)polys[i][j]=field(b,(start+i)*D+j);
    return polys;
}
PolyVec binary(const Bytes& b,size_t start,size_t n) {
    PolyVec polys(n);
    for(size_t i=0;i<n;++i)for(size_t j=0;j<D;++j){
        auto bit=b.at((start+i)*D+j);check(bit<=1,"binary wallet input");polys[i][j]=bit;
    }
    return polys;
}
struct PublicSetup {
    WalletOpeningLab matrix;
    Ring ring{words,{}};
    std::array<size_t,members> funded_slots{};
    unsigned level;
    Seed digest{};
    Bytes chain,suite,checkpoint;
    std::array<Bytes,2> envelopes;
    PublicSetup(const fs::path& dir,unsigned k,unsigned threads):level(k) {
        chain=read_exact(dir/"chain.pub",32);suite=read_exact(dir/"suite.pub",32);
        checkpoint=read_exact(dir/"native-funding-root.pub",32);
        auto m=read_exact(dir/"matrix.bin",(2*56+1+24)*D*2);
        matrix.ownership_matrix=fields(m,0,112);matrix.G=fields(m,112,1)[0];matrix.H=fields(m,113,24);
        auto raw=read_exact(dir/"ring.bin",members*base_bytes);
        std::set<std::vector<uint16_t>> distinct;
        for(size_t i=0;i<members;++i) {
            std::vector<uint16_t> c(words);
            for(size_t j=0;j<3*D;++j)c[j]=field(raw,i*3*D+j);
            augment(c.data(),rank); // Each newly admitted coin is expanded once.
            check(distinct.insert(c).second,"duplicate admitted coin");
            ring.coeffs.insert(ring.coeffs.end(),c.begin(),c.end());
        }
        funded_slots=packed_scale_cover::prepare(ring,k,threads);
        digest=ring_digest(ring);
        for(size_t i=0;i<2;++i) {
            envelopes[i]=read_exact(dir/("out"+std::to_string(i)+".pub"),envelope_size);
            for(size_t j=0;j<3*D;++j)(void)field(envelopes[i],j);
            check(envelopes[i][base_bytes]==2,"offline output version");
        }
    }
};
void append(Bytes& out,const auto& src){out.insert(out.end(),src.begin(),src.end());}
// The new spend domain binds the exact recipient envelope, chain, setup, ring,
// fixed public fee and the complete rounded tag. All lengths here are fixed.
Bytes message(const PublicSetup& s,const Bytes& env,const Bytes& tag) {
    const std::string domain="SparkPQ/experiment/packed-rank8-offline-spend/v1";
    Bytes m(domain.begin(),domain.end());
    append(m,s.chain);append(m,s.suite);append(m,s.checkpoint);append(m,s.digest);u64(m,fee);append(m,env);append(m,tag);
    return m;
}
Seed fresh_seed() {
    Seed x{};size_t i=0;
    while(i<x.size()) {
        auto r=getrandom(x.data()+i,x.size()-i,0);
        if(r<0&&errno==EINTR)continue;
        check(r>0,"OS RNG");i+=size_t(r);
    }
    return x;
}
Fixture make_fixture(const WalletOpeningLab& opening,Amount amount,unsigned level) {
    return fixture(profile,0,level,amount,fee,round_bits,rank,false,&opening);
}
fs::path proof_name(const fs::path& d,size_t world,size_t slot) {
    return d/("world"+std::to_string(world)+"-slot"+std::to_string(slot)+".proof");
}
void produce(const fs::path& dir,const fs::path& proofs,const PublicSetup& s) {
    auto pos=read_exact(dir/"positions.private",2);
    check(pos[0]!=pos[1]&&pos[0]<members&&pos[1]<members,"candidate positions");
    std::array<Bytes,2> tag_of_coin{};
    for(size_t world=0;world<2;++world)for(size_t slot=0;slot<2;++slot) {
        size_t coin=slot^world;
        auto owner=read_exact(dir/("coin"+std::to_string(coin)+".private"),80*D);
        auto ob=read_exact(dir/("out"+std::to_string(slot)+".private"),24*D);
        auto w=s.matrix;
        w.input_secret=binary(owner,0,56);w.input_blind=binary(owner,56,24);w.output_blind=binary(ob,0,24);
        auto f=make_fixture(w,input_value,s.level);
        check(std::equal(f.column.begin(),f.column.end(),s.ring.coeffs.begin()+s.funded_slots[pos[coin]]*words),"offline mint against packed column");
        const auto target=fields(s.envelopes[slot],2,1)[0];
        auto v=bits(input_value-fee-1);
        auto c=poly_add(poly_mul(w.G,v),sum(w.H,w.output_blind));
        for(auto& z:c)z%=P;
        check(target==c,"offline output value");
        if(world==0)tag_of_coin[coin]=f.rounded;
        else check(tag_of_coin[coin]==f.rounded,"tag stable under new destination");
        auto m=message(s,s.envelopes[slot],f.rounded);
        auto a=Clock::now();auto sig=sign(f.pp,s.ring,s.digest,s.funded_slots[pos[coin]],f.sk,m,fresh_seed(),nullptr);
        check(sig.tag.empty(),"unexpected native tag");
        auto payload=f.rounded;append(payload,pack_hinted_lab(f.pp.prm,sig.proof));
        save(proof_name(proofs,world,slot),payload);
        std::cout<<"proved world="<<world<<" slot="<<slot<<" proof_plus_tag_bytes="<<payload.size()
                 <<" prove_pack_ms="<<ms(a,Clock::now())<<"\n";
    }
    check(tag_of_coin[0]!=tag_of_coin[1],"distinct incoming coin tags");
}
// The public fixture has entirely public dummy openings. Only its fixed
// equations and setup are reused. Reconstruct every varying right-hand side
// from the published output commitment, fee and the published 64-byte tag.
struct VerifyTemplate {
    PublicParams pp;
    Poly dummy_commitment;
    explicit VerifyTemplate(const PublicSetup& s) {
        auto w=s.matrix;
        w.input_secret.resize(56);w.input_blind.resize(24);w.output_blind.resize(24);
        constexpr Amount dummy_input=fee+2;
        auto dummy=make_fixture(w,dummy_input,s.level);
        pp=std::move(dummy.pp);
        dummy_commitment=poly_mul(w.G,bits(dummy_input-fee-1));
        for(auto& c:dummy_commitment)c%=P;
        check(pp.extra.size()==2*D+2 && pp.branch_gates_lab.size()==1,"public template shape");
    }
    bool verify_payload(const PublicSetup& s,const Bytes& env,const Bytes& payload) const {
        if(payload.size()<=tag_size||env.size()!=envelope_size)return false;
        Bytes tag(payload.begin(),payload.begin()+tag_size);
        auto pub=pp;
        const auto commitment=fields(env,2,1)[0];
        for(size_t i=0;i<D;++i) {
            auto& e=pub.extra[i];
            e.rhs=mod(int64_t(e.rhs)-dummy_commitment[i]+commitment[i]);
            unsigned bucket_start=unsigned(tag[i])<<round_bits;
            pub.branch_gates_lab[0].public_value[i]=bucket_start;
            pub.extra[D+2+i].rhs=uint16_t(std::min<unsigned>(255,P-1-bucket_start));
        }
        Bytes wire(payload.begin()+tag_size,payload.end());
        auto proof=unpack_hinted_lab(pub.prm,wire);
        if(pack_hinted_lab(pub.prm,proof)!=wire)return false;
        return verify(pub,s.ring,s.digest,message(s,env,tag),Signature{{},proof});
    }
};
void public_replay(const fs::path& proofs,const PublicSetup& s) {
    VerifyTemplate verifier(s);
    std::array<std::array<Bytes,2>,2> tags,frames;
    for(size_t world=0;world<2;++world)for(size_t slot=0;slot<2;++slot){
        auto path=proof_name(proofs,world,slot);
        check(fs::file_size(path)>64&&fs::file_size(path)<(1u<<20),"proof length");
        auto wire=read_exact(path,fs::file_size(path));
        auto a=Clock::now();
        check(verifier.verify_payload(s,s.envelopes[slot],wire),"public proof verification failed");
        std::cout<<"verified world="<<world<<" slot="<<slot<<" decode_verify_ms="<<ms(a,Clock::now())<<"\n";
        tags[world][slot]=Bytes(wire.begin(),wire.begin()+tag_size);
        frames[world][slot]=std::move(wire);
    }
    // Public controls alter the amount field commitment or the envelope alone.
    auto altered=s.envelopes[0];altered.back()^=1;
    check(!verifier.verify_payload(s,altered,frames[0][0]),"changed ciphertext accepted");
    altered=s.envelopes[0];unsigned modified=(field(altered,2*D)+1)%P;
    altered[4*D]=uint8_t(modified);altered[4*D+1]=uint8_t(modified>>8);
    check(!verifier.verify_payload(s,altered,frames[0][0]),"changed commitment accepted");
    auto bad_tag=frames[0][0];bad_tag[0]^=1;
    check(!verifier.verify_payload(s,s.envelopes[0],bad_tag),"changed tag accepted");
    for(size_t world=0;world<2;++world) {
        std::set<Bytes> spent;
        for(const auto& tag:tags[world])check(spent.insert(tag).second,"sequential spend rejected");
        const auto before=spent;
        for(size_t slot=0;slot<2;++slot) {
            check(tags[1-world][slot]==tags[world][1-slot]&&frames[1-world][slot]!=frames[world][1-slot],"distinct reauthorization");
            check(!spent.insert(tags[1-world][slot]).second && spent==before,"reused authorization admitted");
        }
    }
    std::cout<<"PASS members="<<s.ring.size()<<" funded=64 ring_bytes="<<s.ring.coeffs.size()*2
             <<" proofs=4 public_verifications=4 fresh_reuse_rejections=4 altered_spend_controls=3\n";
}
}
int main(int argc,char** argv)try{
    check(argc>=4 && argc<=6,"usage: packed_two prove|verify PUBLIC_OR_PRIVATE_FIXTURE PROOF_DIRECTORY [K] [THREADS]");
    auto read_arg=[](const char* v){ std::string x(v);size_t used=0;
        auto n=std::stoul(x,&used);check(used==x.size()&&n<=64,"invalid size or threads");return unsigned(n); };
    const unsigned k=argc>=5?read_arg(argv[4]):0, threads=argc==6?read_arg(argv[5]):1;
    check(k<=6&&threads>=1,"level must be 0..6 and threads must be 1..64");
    set_fold_backend("auto");set_fold_threads(threads);
    PublicSetup setup(argv[2],k,threads);
    if(std::string(argv[1])=="prove")produce(argv[2],argv[3],setup);
    else if(std::string(argv[1])=="verify")public_replay(argv[3],setup);
    else throw std::runtime_error("mode");
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
