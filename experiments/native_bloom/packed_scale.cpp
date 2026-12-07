#include "native.hpp"
#include <bloom/shake.h>
#include <algorithm>
#include <chrono>
#include <iostream>
#include <fstream>
#include <stdexcept>
#include <string>
#include <thread>
using namespace sparkpq::native_bloom;
namespace {
using Clock=std::chrono::steady_clock;
double ms(Clock::time_point a,Clock::time_point b){return std::chrono::duration<double,std::milli>(b-a).count();}
Seed seed(unsigned n){Seed a{};a[0]=uint8_t(n);a[1]=uint8_t(n>>8);a[2]=1;return a;}
void check(bool b,const char* msg){if(!b)throw std::runtime_error(msg);}
// SplitMix64 is ONLY for synthetic public decoys, never for keys, notes or prover randomness.
uint64_t next(uint64_t& state){uint64_t z=(state+=0x9e3779b97f4a7c15ULL);
    z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL;z=(z^(z>>27))*0x94d049bb133111ebULL;return z^(z>>31);}
}
int main(int argc,char** argv){try{
    unsigned k=argc>1?unsigned(std::stoul(argv[1])):6,threads=argc>2?unsigned(std::stoul(argv[2])):4;
    uint64_t budget=argc>3?std::stoull(argv[3]):12;
    check(k<=6&&threads>=1&&threads<=64&&budget>=1&&budget<=1024,"depth/threads/budget");
    const size_t n=size_t(64)<<(3*k),nd=4*bloom::D;
    const uint64_t bytes=uint64_t(n)*nd*2;
    // ring plus first-fold buffers, allocation margin; OS/cgroup preflight in workflow.
    check(bytes+bytes/8+(256ULL<<20)<=budget*(1ULL<<30),"packed memory budget");
    bloom::set_fold_threads(threads);Suite s(seed(1),true);
    // Actual split witness: use recipient and mask independently, as in reusable receiving.
    auto owner=s.coin(1000,seed(2),seed(3),{1});
    owner.secret=s.offline_recover(seed(20),seed(21));owner.coin.key=s.public_key(owner.secret);
    auto out=s.coin(990,seed(4),seed(5),{1});
    std::vector<Coin> outputs{out.coin};std::vector<Opening> openings{out.opening};
    auto tag=s.tag(owner.secret);auto a=Clock::now();
    bloom::Ring ring{nd,{}};ring.coeffs.resize(n*nd);
    uint64_t state=0x8a19c0e54471a21bULL;
    for(size_t i=0;i<n;++i){
        auto* col=ring.coeffs.data()+i*nd;
        // Synthetic, distinct public keys; first coefficient differs from owner.
        col[0]=uint16_t((owner.coin.key[0]+1)%bloom::P);
        col[1]=uint16_t(i%bloom::P);col[2]=uint16_t(i/bloom::P);
        for(size_t j=3;j<3*bloom::D;++j)col[j]=uint16_t(next(state)%bloom::P);
    }
    const size_t index=n/2+7;auto* col=ring.coeffs.data()+index*nd;
    std::copy(owner.coin.key.begin(),owner.coin.key.end(),col);
    for(size_t j=0;j<bloom::D;++j)col[2*bloom::D+j]=uint16_t(owner.coin.commitment[j]);
    check(ring.size()==n,"exact ring count");auto b=Clock::now();
    auto digest=bloom::ring_digest(ring);auto c=Clock::now();
    if(k==0){Bytes serialized{'r','i','n','g'};for(auto w:ring.coeffs){serialized.push_back(uint8_t(w));serialized.push_back(uint8_t(w>>8));}
        Seed old{};bloom::Shake128(serialized).squeeze(old);check(old==digest,"streaming digest mismatch");}
    if(argc>4&&std::string(argv[4])=="response"){
        check(argc==6,"response output path required");
        bloom::set_fold_backend("auto");bloom::set_fold_threads(threads);
        auto a=Clock::now();auto proof=s.prove_packed_lab(ring,digest,index,owner,outputs,openings,10,tag,seed(10),true,true);auto b=Clock::now();
        check(s.verify_packed_lab(ring,digest,outputs,10,tag,proof,true,true),"fixture verification");auto c=Clock::now();
        std::ofstream stream(argv[5]);check(bool(stream),"open response fixture");
        s.export_hinted_response_lab(k,outputs,10,proof,stream);stream.close();check(bool(stream),"write response fixture");
        std::cout<<"members,proof_bytes,prove_ms,verify_ms,verified\n"<<n<<","<<proof.size()<<","<<ms(a,b)<<","<<ms(b,c)<<",1\n";
        return 0;
    }
    if(argc>4&&std::string(argv[4])=="derived"){
        bloom::set_fold_backend("auto");bloom::set_fold_threads(threads);
        std::cout<<"members,backend,threads,derived,proof_bytes,encoded_bytes,prove_ms,verify_ms,encode_ms,decode_ms,verified\n";
        for(bool derived:{false,true})for(unsigned rep=0;rep<(k==6?1u:3u);++rep){
            auto a=Clock::now();auto proof=s.prove_packed_lab(ring,digest,index,owner,outputs,openings,10,tag,seed(10+rep),true,true,derived);auto b=Clock::now();
            auto encoded=s.pack_hinted_lab(k,outputs,10,proof,derived);auto c=Clock::now();
            auto decoded=s.unpack_hinted_lab(k,outputs,10,encoded,derived);auto d=Clock::now();
            check(decoded==proof,"hint codec roundtrip");
            check(s.verify_packed_lab(ring,digest,outputs,10,tag,decoded,true,true,derived),"derived proof");auto e=Clock::now();
            std::cout<<n<<","<<bloom::get_fold_backend()<<","<<threads<<","<<derived<<","<<proof.size()<<","<<encoded.size()<<","<<ms(a,b)<<","<<ms(d,e)<<","<<ms(b,c)<<","<<ms(c,d)<<",1"<<std::endl;
            if(rep==0){
                check(!s.verify_packed_lab(ring,digest,outputs,11,tag,decoded,true,true,derived),"fee tamper");
                check(!s.verify_packed_lab(ring,digest,outputs,10,tag,decoded,true,true,!derived),"wrong relation");
                auto bad=encoded;bad.pop_back();bool rejected=false;try{(void)s.unpack_hinted_lab(k,outputs,10,bad,derived);}catch(...){rejected=true;}check(rejected,"truncated encoding");
                if(k==0){
                    auto changed=outputs;changed[0].commitment[0]=(changed[0].commitment[0]+1)%bloom::P;
                    check(!s.verify_packed_lab(ring,digest,changed,10,tag,decoded,true,true,derived),"output tamper");
                    rejected=false;try{(void)s.prove_packed_lab(ring,digest,index,owner,outputs,openings,11,tag,seed(22),true,true,derived);}catch(...){rejected=true;}check(rejected,"unbalanced witness");
                }
            }
        }
        return 0;
    }
    const bool hint_test=argc>4&&std::string(argv[4])=="hint";
    if(hint_test){
        bloom::set_fold_backend("auto");bloom::set_fold_threads(threads);
        std::cout<<"members,backend,threads,hinted,proof_bytes,prove_ms,verify_ms,verified\n";
        for(bool hinted:{false,true})for(unsigned rep=0;rep<(k==6?1u:3u);++rep){
            auto a=Clock::now();auto proof=s.prove_packed_lab(ring,digest,index,owner,outputs,openings,10,tag,seed(10+rep),true,hinted);auto b=Clock::now();
            check(s.verify_packed_lab(ring,digest,outputs,10,tag,proof,true,hinted),"hint verification");auto c=Clock::now();
            std::cout<<n<<","<<bloom::get_fold_backend()<<","<<threads<<","<<hinted<<","<<proof.size()<<","<<ms(a,b)<<","<<ms(b,c)<<",1"<<std::endl;
            if(rep==0){
                check(!s.verify_packed_lab(ring,digest,outputs,11,tag,proof,true,hinted),"fee tamper");
                check(!s.verify_packed_lab(ring,digest,outputs,10,tag,proof,true,!hinted),"wrong format");
                auto bad=proof;bad.pop_back();check(!s.verify_packed_lab(ring,digest,outputs,10,tag,bad,true,hinted),"truncation");
                if(k==0){bad=proof;bad.back()^=1;check(!s.verify_packed_lab(ring,digest,outputs,10,tag,bad,true,hinted),"tail tamper");
                    bad=proof;bad[0]^=1;check(!s.verify_packed_lab(ring,digest,outputs,10,tag,bad,true,hinted),"commitment tamper");}
            }
        }
        return 0;
    }
    const bool compact_test=argc>4&&std::string(argv[4])=="compact";
    if(compact_test){
        bloom::set_fold_backend("auto");bloom::set_fold_threads(threads);
        std::cout<<"members,backend,threads,compact_relation,proof_bytes,encoded_bytes,prefix_bits,z1_bits,z2_bits,prove_ms,verify_ms,encode_ms,decode_ms,verified\n";
        const unsigned reps=k==6?1:3;
        for(bool compact:{false,true})for(unsigned rep=0;rep<reps;++rep){
            auto a=Clock::now();auto proof=s.prove_packed_lab(ring,digest,index,owner,outputs,openings,10,tag,seed(10+rep),compact);auto b=Clock::now();
            auto pack=s.pack_response_lab(k,outputs,10,proof,compact);auto c=Clock::now();
            auto unpack=s.unpack_response_lab(k,outputs,10,pack,compact);auto d=Clock::now();
            check(unpack==proof,"codec roundtrip");check(s.verify_packed_lab(ring,digest,outputs,10,tag,unpack,compact),"compact verification");auto e=Clock::now();
            auto bits=s.proof_bits_lab(k,outputs,10,proof,compact);
            std::cout<<n<<","<<bloom::get_fold_backend()<<","<<threads<<","<<compact<<","<<proof.size()<<","<<pack.size()<<","<<bits[0]<<","<<bits[1]<<","<<bits[2]<<","<<ms(a,b)<<","<<ms(d,e)<<","<<ms(b,c)<<","<<ms(c,d)<<",1"<<std::endl;
            if(rep==0){
                auto bad=pack;bad.pop_back();bool rejected=false;try{(void)s.unpack_response_lab(k,outputs,10,bad,compact);}catch(...){rejected=true;}check(rejected,"truncated compact accepted");
                if(k==0){bad=pack;bad.push_back(0);rejected=false;try{(void)s.unpack_response_lab(k,outputs,10,bad,compact);}catch(...){rejected=true;}check(rejected,"trailing compact accepted");}
                check(!s.verify_packed_lab(ring,digest,outputs,11,tag,unpack,compact),"fee tamper");
                check(!s.verify_packed_lab(ring,digest,outputs,10,tag,unpack,!compact),"wrong relation accepted");
                if(k==0){auto changed=outputs;changed[0].commitment[0]=(changed[0].commitment[0]+1)%bloom::P;
                    check(!s.verify_packed_lab(ring,digest,changed,10,tag,unpack,compact),"output tamper");}
            }
        }
        return 0;
    }
    const bool compare=argc>4&&std::string(argv[4])=="compare";
    if(compare){
        // Compare the exact same proof, ring, digest and transaction on one host.
        bloom::set_fold_backend("reference");bloom::set_fold_threads(threads);
        auto start=Clock::now();auto proof=s.prove_packed_lab(ring,digest,index,owner,outputs,openings,10,tag,seed(10));auto stop=Clock::now();
        std::cout<<"members,backend,threads,proof_bytes,repetition,verify_ms,fold_ms,verified\n";
        std::cerr<<"reference prove_ms="<<ms(start,stop)<<" proof_bytes="<<proof.size()<<"\n";
        const unsigned cpus=std::max(1u,std::thread::hardware_concurrency());
        for(const char* backend:{"reference","avx2","avx512"}){
            if(!bloom::set_fold_backend(backend)){std::cerr<<"unavailable "<<backend<<"\n";continue;}
            // Prove once on each backend, assert bit-identical serialization.
            bloom::set_fold_threads(threads);
            if(std::string(backend)!="reference"){
                auto st=Clock::now();auto other=s.prove_packed_lab(ring,digest,index,owner,outputs,openings,10,tag,seed(10));auto en=Clock::now();
                check(other==proof,"SIMD proof bytes differ");std::cerr<<backend<<" prove_ms="<<ms(st,en)<<" identical proof\n";
            }
            for(unsigned t:{1u,2u,4u,8u,16u,32u}){
                if(t>cpus || (std::string(backend)=="reference"&&t!=threads))continue;
                bloom::set_fold_threads(t);
                for(unsigned rep=1;rep<=3;++rep){
                    bloom::reset_fold_profile();auto st=Clock::now();
                    check(s.verify_packed_lab(ring,digest,outputs,10,tag,proof),"compare verification");
                    auto en=Clock::now();
                    std::cout<<n<<","<<bloom::get_fold_backend()<<","<<t<<","<<proof.size()<<","<<rep<<","<<ms(st,en)<<","<<double(bloom::fold_profile_ns())/1e6<<",1"<<std::endl;
                }
            }
            bloom::set_fold_threads(threads);
            check(!s.verify_packed_lab(ring,digest,outputs,11,tag,proof),"fee tamper");
            auto broken=proof;broken[broken.size()/2]^=1;check(!s.verify_packed_lab(ring,digest,outputs,10,tag,broken),"proof tamper");
        }
        std::cerr<<"digest_ms="<<ms(b,c)<<" ring_build_ms="<<ms(a,b)<<"\n";
        return 0;
    }
    std::cerr<<"generated and digested "<<n<<" columns; starting proof\n";
    auto proof=s.prove_packed_lab(ring,digest,index,owner,outputs,openings,10,tag,seed(10));auto d=Clock::now();
    std::cerr<<"proof generated: "<<proof.size()<<" bytes; verifying\n";
    check(s.verify_packed_lab(ring,digest,outputs,10,tag,proof),"proof verification");auto e=Clock::now();
    // Recompute digest independently (cold verification component, no assumed digest trust).
    auto fresh=bloom::ring_digest(ring);auto f=Clock::now();check(fresh==digest,"digest stability");
    check(!s.verify_packed_lab(ring,fresh,outputs,11,tag,proof),"public amount mutation accepted");
    auto corrupt=proof;corrupt.pop_back();check(!s.verify_packed_lab(ring,fresh,outputs,10,tag,corrupt),"truncated proof accepted");
    std::cout<<"members,depth,threads,packed_ring_bytes,proof_bytes,proof_and_tag_bytes,ring_build_ms,digest_ms,prove_cached_ms,verify_cached_ms,redigest_ms,cold_verify_ms,verified\n";
    std::cout<<n<<","<<k<<","<<threads<<","<<bytes<<","<<proof.size()<<","<<proof.size()+tag.size()*2<<","<<ms(a,b)<<","<<ms(b,c)<<","<<ms(c,d)<<","<<ms(d,e)<<","<<ms(e,f)<<","<<ms(d,e)+ms(e,f)<<",1"<<std::endl;
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<std::endl;return 1;}}
