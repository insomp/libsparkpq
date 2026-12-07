#include "native.hpp"
#include <bloom/shake.h>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
using namespace sparkpq::native_bloom;
namespace {
using Clock=std::chrono::steady_clock;
double ms(Clock::time_point a,Clock::time_point b){return std::chrono::duration<double,std::milli>(b-a).count();}
void check(bool b,const char* msg){if(!b)throw std::runtime_error(msg);}
Seed seed(unsigned x){Seed a{};a[0]=uint8_t(x);a[1]=uint8_t(x>>8);a[2]=1;return a;}
template<class F> void reject(F f,const char* msg){bool failed=false;try{f();}catch(...){failed=true;}check(failed,msg);}
void run(unsigned k,bool offline,bool redeem){
    Suite s(seed(1),offline);
    const std::size_t n=std::size_t(64)<<(3*k);
    const auto owner=s.coin(1000,seed(2),seed(3),{1});
    auto out=s.coin(990,seed(4),seed(5),{1});
    std::vector<Coin> outputs;std::vector<Opening> openings;
    if(!redeem){outputs.push_back(out.coin);openings.push_back(out.opening);}
    const Amount public_out=redeem?1000:10;
    const auto t=s.tag(owner.secret);
    std::vector<Coin> ring;ring.reserve(n);
    bloom::Shake128 rng(seed(6));
    for(std::size_t i=0;i<n;++i){Coin c;c.key.resize(2*bloom::D);for(auto& x:c.key)x=uint16_t(rng.uniform_mod(bloom::P));
        for(auto& x:c.commitment)x=rng.uniform_mod(bloom::P);c.note={1};ring.push_back(std::move(c));}
    ring[n/2]=owner.coin;const Bytes msg{1,2,3};
    auto refreshed=s.blind(owner.opening.amount,seed(7));Input in{t,s.commit(refreshed),{}};
    std::vector<Opening> old_openings{refreshed};old_openings.insert(old_openings.end(),openings.begin(),openings.end());
    auto a=Clock::now();
    in.proof=s.sign_member(ring,{n/2,owner,refreshed},in,msg,seed(8));
    auto values=s.prove_values({in.refreshed},outputs,0,public_out,old_openings,msg,seed(9));
    auto b=Clock::now();
    check(s.verify_member(ring,in,msg)&&s.verify_values({in.refreshed},outputs,0,public_out,msg,values),"baseline verification");
    auto c=Clock::now();
    auto u=s.prove_unified(ring,n/2,owner,outputs,openings,public_out,t,msg,seed(10));
    auto d=Clock::now();
    check(s.verify_unified(ring,outputs,public_out,t,msg,u),"unified verification");
    auto e=Clock::now();
    auto old=in.proof.size()+values.size(), fresh=u.size();
    std::cout<<n<<","<<offline<<","<<redeem<<","<<old<<","<<fresh<<","<<old+384<<","<<fresh+256<<","<<ms(a,b)<<","<<ms(b,c)<<","<<ms(c,d)<<","<<ms(d,e)<<std::endl;
    check(!s.verify_unified(ring,outputs,public_out+1,t,msg,u),"fee tamper");
    check(!s.verify_unified(ring,outputs,public_out,t,{9},u),"message tamper");
    auto bad=t;bad[0]=(bad[0]+1)%bloom::P;
    check(!s.verify_unified(ring,outputs,public_out,bad,msg,u),"tag tamper");
    auto broken=u;broken[broken.size()/2]^=1;
    check(!s.verify_unified(ring,outputs,public_out,t,msg,broken),"proof tamper");
    broken=u;broken.pop_back();check(!s.verify_unified(ring,outputs,public_out,t,msg,broken),"truncated proof");
    auto changed=ring;std::swap(changed[0],changed[1]);
    check(!s.verify_unified(changed,outputs,public_out,t,msg,u),"ring tamper");
    if(!redeem){auto altered=outputs;altered[0].commitment[0]=(altered[0].commitment[0]+1)%bloom::P;
       check(!s.verify_unified(ring,altered,public_out,t,msg,u),"output tamper");}
    reject([&]{(void)s.prove_unified(ring,n/2,owner,outputs,openings,public_out+1,t,msg,seed(11));},"unbalanced prover");
    check(!s.verify_unified(ring,outputs,public_out,t,msg,in.proof),"legacy proof rejected");
}
}
int main(int argc,char** argv){try{
    unsigned k=argc>1?unsigned(std::stoul(argv[1])):0;if(k>2)throw std::runtime_error("benchmark depth <=2");
    std::cout<<"ring,offline_suite,redemption,baseline_proofs_bytes,unified_proof_bytes,baseline_auth_payload_bytes,unified_auth_payload_bytes,baseline_prove_ms,baseline_verify_ms,unified_prove_ms,unified_verify_ms"<<std::endl;
    run(k,false,false);run(k,true,false);run(k,true,true);
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<std::endl;return 1;}}
